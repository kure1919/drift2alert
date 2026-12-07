#!/usr/bin/env python3
"""Router neighbor-feed as a Resolver source (review R38-R41).

After VLAN segmentation, dynamic IPv6 addresses (SLAAC / privacy)
behind the router cannot be attributed: DHCPv4 leases do not carry
them and FTL only sees the gateway MAC for routed clients. The
router's own ARP/NDP table is the one place that knows the binding,
so an external collector drops `ip neigh show` output (JSON or text)
into a file whose mtime is the fetch time, same contract as the
lease feed.

Guards under test:
  - R39: only configured interfaces, and only addresses inside that
    interface's CIDRs, are adopted. WAN next-hops never resolve.
    Unconfigured / all-invalid interface map disables the source.
  - R40: link-local addresses are excluded (no scope in the resolver).
  - R41: a stalled collector drops the source; freshness is never
    extended by re-reading an old file. STALE never outranks a valid
    DHCP lease or static mapping.
  - FAILED / INCOMPLETE entries are never adopted.
  - Same device v4 + v6 (incl. rotated privacy address) merges to
    one MAC identity.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import resolver

T0 = 1_800_000_000
MAC = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
IFACES = {
    "br-lan.10": ["192.168.10.0/24", "fd3c:5b49:b4ca:10::/64"],
    "br-lan.20": ["192.168.20.0/24"],
    "br-lan.50": ["192.168.50.0/24", "fd3c:5b49:b4ca::/64"],
}

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL:", name)


def entry(dst, dev, mac, state):
    return {"dst": dst, "dev": dev, "lladdr": mac, "state": [state]}


def obs_of(entries, fetched_at=T0, now=T0, ifaces=IFACES):
    return resolver.router_neigh_observations(
        json.dumps(entries), fetched_at, now, ifaces)


# --- basic attribution across L3 -------------------------------------
entries = [
    entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE"),
    entry("fd3c:5b49:b4ca:10::1234", "br-lan.10", MAC, "REACHABLE"),
    entry("fd3c:5b49:b4ca:10::9876", "br-lan.10", MAC, "DELAY"),
    entry("192.168.20.145", "br-lan.20", MAC2, "REACHABLE"),
]
res = resolver.Resolver(observations=obs_of(entries))
check("VLAN10 ULA resolves to device MAC",
      res.resolve("fd3c:5b49:b4ca:10::1234", T0) == MAC)
check("same device v4 and v6 merge to one MAC",
      res.resolve("192.168.10.55", T0) == MAC)
check("rotated privacy address merges to same MAC",
      res.resolve("fd3c:5b49:b4ca:10::9876", T0) == MAC)
check("IoT VLAN v4 resolves", res.resolve("192.168.20.145", T0) == MAC2)

# --- R39: interface / CIDR constraints --------------------------------
entries = [
    entry("192.168.90.1", "wan", "11:22:33:44:55:66", "REACHABLE"),
    entry("192.168.20.99", "br-lan.10", MAC2, "REACHABLE"),  # wrong dev
    entry("fd3c:5b49:b4ca:20::1", "br-lan.20", MAC2, "REACHABLE"),
]
res = resolver.Resolver(observations=obs_of(entries))
check("R39: WAN next-hop never resolves",
      res.resolve("192.168.90.1", T0) is None)
check("R39: address outside its interface CIDR never resolves",
      res.resolve("192.168.20.99", T0) is None)
check("R39: v6 on v4-only interface never resolves",
      res.resolve("fd3c:5b49:b4ca:20::1", T0) is None)
check("R39: unconfigured interface map disables the source",
      obs_of(entries, ifaces={}) == [])
check("R39: all-invalid CIDRs disable the source",
      obs_of(entries, ifaces={"br-lan.10": ["192.168.10.0/99"]}) == [])

# --- R40: link-local exclusion -----------------------------------------
entries = [
    entry("fe80::1", "br-lan.10", MAC, "REACHABLE"),
    entry("fe80::1", "br-lan.20", MAC2, "REACHABLE"),
]
res = resolver.Resolver(observations=obs_of(entries))
check("R40: link-local never resolves (no cross-VLAN confusion)",
      res.resolve("fe80::1", T0) is None)

# --- dead states --------------------------------------------------------
entries = [
    entry("192.168.10.60", "br-lan.10", MAC, "FAILED"),
    entry("192.168.10.61", "br-lan.10", MAC, "INCOMPLETE"),
    {"dst": "192.168.10.62", "dev": "br-lan.10", "state": ["REACHABLE"]},
]
res = resolver.Resolver(observations=obs_of(entries))
check("FAILED / INCOMPLETE / lladdr-less never resolve",
      res.resolve("192.168.10.60", T0) is None
      and res.resolve("192.168.10.61", T0) is None
      and res.resolve("192.168.10.62", T0) is None)

# --- R41: freshness and STALE priority ----------------------------------
check("R41: stalled collector drops the source",
      obs_of([entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE")],
             fetched_at=T0 - 7200, now=T0) == [])
check("R41: fresh fetch is adopted",
      len(obs_of([entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE")],
                 fetched_at=T0 - 600, now=T0)) == 1)

dhcp_obs = resolver.AddressBindingObservation(
    "", "192.168.10.55", MAC2, "dhcp_lease", T0, T0 + 86400, "snap")
stale_obs = obs_of([entry("192.168.10.55", "br-lan.10", MAC, "STALE")])
res = resolver.Resolver(observations=stale_obs + [dhcp_obs])
check("R41: STALE does not override a valid DHCP lease",
      res.resolve("192.168.10.55", T0) == MAC2)
res = resolver.Resolver(observations=stale_obs,
                        static_map={"192.168.10.55": MAC2})
check("R41: STALE does not override static mapping",
      res.resolve("192.168.10.55", T0) == MAC2)
fresh_obs = obs_of([entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE")])
res = resolver.Resolver(observations=fresh_obs + [dhcp_obs])
check("fresh router neighbor outranks DHCP lease (real traffic)",
      res.resolve("192.168.10.55", T0) == MAC)

# --- text format (OpenWrt ip-tiny has no -j) ----------------------------
text = (
    "192.168.10.55 dev br-lan.10 lladdr %s REACHABLE\n"
    "fd3c:5b49:b4ca:10::1234 dev br-lan.10 lladdr %s router STALE\n"
    "192.168.90.1 dev wan lladdr 11:22:33:44:55:66 REACHABLE\n"
    "fe80::1 dev br-lan.10 lladdr %s REACHABLE\n"
) % (MAC, MAC, MAC)
res = resolver.Resolver(observations=resolver.router_neigh_observations(
    text, T0, T0, IFACES))
check("text format: v4 resolves", res.resolve("192.168.10.55", T0) == MAC)
check("text format: v6 STALE resolves as stale tier",
      res.resolve("fd3c:5b49:b4ca:10::1234", T0) == MAC)
check("text format: WAN and link-local excluded",
      res.resolve("192.168.90.1", T0) is None
      and res.resolve("fe80::1", T0) is None)

# --- window: current table does not repaint old events ------------------
res = resolver.Resolver(observations=fresh_obs)
check("old events beyond neighbor window are not repainted",
      res.resolve("192.168.10.55",
                  T0 - resolver.NEIGHBOR_WINDOW_SECONDS - 1) is None)

# --- R42: IPv6 notation normalization -----------------------------------
entries = [entry("fd3c:5b49:b4ca:0010:0000:0000:0000:0001",
                 "br-lan.10", MAC, "REACHABLE")]
res = resolver.Resolver(observations=obs_of(entries))
check("R42: expanded notation in table, compressed query resolves",
      res.resolve("fd3c:5b49:b4ca:10::1", T0) == MAC)
check("R42: expanded query also resolves",
      res.resolve("FD3C:5B49:B4CA:0010:0000:0000:0000:0001", T0) == MAC)
res = resolver.Resolver(
    static_map={"fd3c:5b49:b4ca:0010:0000:0000:0000:0001": MAC})
check("R42: static map keys normalized too",
      res.resolve("fd3c:5b49:b4ca:10::1", T0) == MAC)

# --- R43: future mtime ---------------------------------------------------
check("R43: far-future fetched_at drops the source",
      obs_of([entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE")],
             fetched_at=T0 + 10 * 86400, now=T0) == [])
check("R43: small clock skew is absorbed",
      len(obs_of([entry("192.168.10.55", "br-lan.10", MAC, "REACHABLE")],
                 fetched_at=T0 + 120, now=T0)) == 1)

print("%d/%d passed" % (passed, passed + failed))
sys.exit(1 if failed else 0)
