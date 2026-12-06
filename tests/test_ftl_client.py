#!/usr/bin/env python3
"""FTL client_info as a Resolver source (2026-12-06).

After the RA DNS advertisement moved from the router ULA to the
Pi-hole ULAs, clients started querying over SLAAC / privacy /
DHCPv6 ULAs that the DHCPv4 lease-feed cannot attribute, and the
main lane filled with unresolved-address reports. FTL's network
table knows the MAC for same-segment clients, so client_info
bindings become ftl_client observations.

Guards under test (incl. review R28-R34):
  - ULA bindings resolve to the device MAC.
  - Placeholder ("ip-...") and malformed MACs never resolve.
  - R28: with direct_networks configured, bindings outside the
    Pi-hole segment never resolve (even a single next-hop binding),
    and a normal device with 9+ addresses inside still resolves.
    Without configuration, the count threshold remains as fallback.
  - R29: dhcp_lease outranks ftl_client; conflicts logged.
  - R30: Pi-hole pair merge keeps (mac, last_seen) as one pair,
    independent of collection order.
  - R31: unknown last_seen is never used for identification.
  - Freshness: bindings expire FTL_BINDING_TTL after lastSeen and
    never paint events far older than the observation.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import resolver

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("ok  " if cond else "FAIL", name))


T0 = 1_800_000_000
ULA = "fd3c:5b49:b4ca:0:6df4:a5e1:6922:11a5"
MAC = "1c:bf:ce:81:7b:eb"

info = {ULA: {"name": "", "mac": MAC, "last_seen": T0 - 60}}
res = resolver.Resolver(observations=resolver.ftl_observations(info, T0))
check("ULA resolves via ftl_client", res.resolve(ULA, T0) == MAC)

info_bad = {
    "fd3c:5b49:b4ca::18a": {"mac": "ip-fd3c:5b49:b4ca::18a",
                             "last_seen": T0},
    "fd3c:5b49:b4ca::7ae": {"mac": "", "last_seen": T0},
    "fd3c:5b49:b4ca::808": {"mac": "00:00:00:00:00:00", "last_seen": T0},
}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_bad, T0))
check("placeholder/empty/null MACs never resolve",
      all(res.resolve(ip, T0) is None for ip in info_bad))

GW = "94:83:c4:ea:17:a4"
info_gw = {"192.168.10.%d" % i: {"mac": GW, "last_seen": T0}
           for i in range(20, 20 + resolver.FTL_NEXT_HOP_THRESHOLD + 5)}
info_gw[ULA] = {"mac": MAC, "last_seen": T0}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_gw, T0))
check("R28 fallback: next-hop MAC bindings dropped wholesale "
      "when direct_networks is unconfigured",
      res.resolve("192.168.10.20", T0) is None)
check("ordinary bindings survive next-hop filtering",
      res.resolve(ULA, T0) == MAC)

DIRECT = ["192.168.50.0/24", "fd3c:5b49:b4ca::/64"]
info_one = {"192.168.21.145": {"mac": GW, "last_seen": T0}}
res = resolver.Resolver(observations=resolver.ftl_observations(
    info_one, T0, direct_networks=DIRECT))
check("R28: a single routed binding outside direct_networks "
      "never resolves", res.resolve("192.168.21.145", T0) is None)

info_many = {"fd3c:5b49:b4ca::%x" % i: {"mac": MAC, "last_seen": T0}
             for i in range(0x100, 0x100 + 12)}
res = resolver.Resolver(observations=resolver.ftl_observations(
    info_many, T0, direct_networks=DIRECT))
check("R28: a normal device with 9+ addresses inside "
      "direct_networks still resolves",
      res.resolve("fd3c:5b49:b4ca::100", T0) == MAC)

info_nh = {"192.168.50.1": {"mac": GW, "last_seen": T0}}
res = resolver.Resolver(observations=resolver.ftl_observations(
    info_nh, T0, direct_networks=DIRECT, next_hop_macs=[GW]))
check("R28: configured next-hop MAC is always excluded",
      res.resolve("192.168.50.1", T0) is None)

info_nots = {ULA: {"mac": MAC, "last_seen": 0},
             "fd3c:5b49:b4ca::18a": {"mac": MAC}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_nots, T0))
check("R31: unknown last_seen is never used for identification",
      res.resolve(ULA, T0) is None
      and res.resolve("fd3c:5b49:b4ca::18a", T0) is None)

res = resolver.Resolver(observations=resolver.ftl_observations(
    info_one, T0, direct_networks=["192.168.50.0/99"]))
check("R36: all-invalid direct_networks disables the FTL source "
      "instead of weakening to the count fallback",
      res.resolve("192.168.21.145", T0) is None)

info_future = {ULA: {"mac": MAC, "last_seen": T0 + 10 * 86400}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_future, T0))
check("R37: far-future last_seen is not adopted",
      res.resolve(ULA, T0) is None)
info_skew = {ULA: {"mac": MAC, "last_seen": T0 + 120}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_skew, T0))
check("R37: small clock skew is still absorbed",
      res.resolve(ULA, T0) == MAC)

info_stale = {ULA: {"mac": MAC, "last_seen": T0 - 30 * 3600}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_stale, T0))
check("binding older than the window does not resolve now",
      res.resolve(ULA, T0) is None)
check("binding does not paint events far older than lastSeen",
      res.resolve(ULA, T0 - 60 * 3600) is None)

# R29 priority: dhcp_lease beats ftl_client; conflict is recorded.
import tempfile
store = resolver.SnapshotStore(tempfile.mkdtemp(), freshness_seconds=3600)
store.ingest_text("%d aa:bb:cc:dd:ee:01 192.168.50.231 host *\n"
                  % (T0 + 3600), T0)
info_v4 = {"192.168.50.231": {"mac": MAC, "last_seen": T0 - 24 * 3600}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_v4, T0), store=store)
check("R29: dhcp_lease outranks stale ftl_client",
      res.resolve("192.168.50.231", T0) == "aa:bb:cc:dd:ee:01")
check("the disagreement is recorded as a conflict",
      len(res.conflicts) == 1
      and res.conflicts[0]["rejected"]["source"] == "ftl_client")

# R30: pair merge keeps (mac, last_seen) together, order-independent.
import importlib.util
import json
TMP = tempfile.mkdtemp()
cfgpath = os.path.join(TMP, "config.json")
with open(cfgpath, "w") as f:
    json.dump({"nodes": ["a", "b"]}, f)
os.environ["DRIFT2ALERT_CONFIG"] = cfgpath
spec = importlib.util.spec_from_file_location(
    "drift2alert", os.path.join(
        str(Path(__file__).resolve().parent.parent), "drift2alert.py"))
dw = importlib.util.module_from_spec(spec)
sys.modules["drift2alert"] = dw
spec.loader.exec_module(dw)

NODE_A = {"pairs": [], "hourly": [], "client_info": {
    "192.168.50.99": {"name": "", "mac": "aa:aa:aa:aa:aa:aa",
                      "last_seen": T0}}}
NODE_B = {"pairs": [], "hourly": [], "client_info": {
    "192.168.50.99": {"name": "", "mac": "bb:bb:bb:bb:bb:bb",
                      "last_seen": T0 - 86400}}}
for order in ([NODE_A, NODE_B], [NODE_B, NODE_A]):
    seq = iter(order)
    dw.collect = lambda node, s, e: next(seq)
    merged = dw.collect_all(T0 - 3600, T0)["client_info"]["192.168.50.99"]
    check("R30: merge keeps the newer (mac, last_seen) pair "
          "regardless of order",
          merged["mac"] == "aa:aa:aa:aa:aa:aa"
          and merged["last_seen"] == T0)

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
