#!/usr/bin/env python3
"""FTL client_info as a Resolver source (2026-12-06).

After the RA DNS advertisement moved from the router ULA to the
Pi-hole ULAs, clients started querying over SLAAC / privacy /
DHCPv6 ULAs that the DHCPv4 lease-feed cannot attribute, and the
main lane filled with unresolved-address reports. FTL's network
table knows the MAC for same-segment clients, so client_info
bindings become ftl_client observations.

Guards under test:
  - ULA bindings resolve to the device MAC.
  - Placeholder ("ip-...") and malformed MACs never resolve.
  - A MAC bound to implausibly many IPs is a next hop (routed
    clients all wear the gateway MAC after VLAN segmentation);
    its bindings are dropped wholesale rather than misattributing
    every device to the gateway.
  - Freshness: bindings expire NEIGHBOR_WINDOW after lastSeen and
    never paint events far older than the observation.
  - Priority: neighbor > ftl_client > dhcp_lease, conflicts logged.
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
check("next-hop MAC bindings are dropped wholesale",
      res.resolve("192.168.10.20", T0) is None)
check("ordinary bindings survive next-hop filtering",
      res.resolve(ULA, T0) == MAC)

info_stale = {ULA: {"mac": MAC, "last_seen": T0 - 30 * 3600}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_stale, T0))
check("binding older than the window does not resolve now",
      res.resolve(ULA, T0) is None)
check("binding does not paint events far older than lastSeen",
      res.resolve(ULA, T0 - 60 * 3600) is None)

# Priority: ftl_client beats dhcp_lease; conflict is recorded.
import tempfile
store = resolver.SnapshotStore(tempfile.mkdtemp(), freshness_seconds=3600)
store.ingest_text("%d aa:bb:cc:dd:ee:01 192.168.50.231 host *\n"
                  % (T0 + 3600), T0)
info_v4 = {"192.168.50.231": {"mac": MAC, "last_seen": T0}}
res = resolver.Resolver(
    observations=resolver.ftl_observations(info_v4, T0), store=store)
check("ftl_client outranks dhcp_lease",
      res.resolve("192.168.50.231", T0) == MAC)
check("the disagreement is recorded as a conflict",
      len(res.conflicts) == 1
      and res.conflicts[0]["rejected"]["source"] == "dhcp_lease")

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
