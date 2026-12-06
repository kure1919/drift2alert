#!/usr/bin/env python3
"""Regression tests for the 2026-12-06 re-review round 3 (R16-R19).

  R16 an aggregate (pair or hour) whose attribution at its start and
      at its end differs straddles the resolution boundary: it is
      excluded from identity learning AND from the unresolved bucket
      (never split, never attributed to either side). Existing tests
      missed this because their fixtures used different domains for
      the unresolved and resolved eras; here the SAME domain spans
      the boundary.
  R17 a recorded id_hourly identity is fixed: re-collecting the same
      hour with a different resolver verdict changes neither the
      recorded hour nor the pair learning for traffic in that hour.
      A genuinely new hour still learns under the new verdict.
  R18 fastlane with lease-feed enabled never falls back to the
      legacy ip_mac path when the resolver cannot be built: clients
      are treated as unresolved for that run. With lease-feed
      disabled the legacy path is simply the normal path.
  R19 neighbor observations may still decide first-time attribution
      inside their 25h window (best effort), but with R17's
      fixedness a changed neighbor verdict on re-collection cannot
      move already-fixed hours or pairs.
"""
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

TMP = tempfile.mkdtemp()
SNAPDIR = os.path.join(TMP, "snaps")
cfg = {
    "nodes": [],
    "state_path": os.path.join(TMP, "state.db"),
    "arp_learn": False,
    "network_scopes": [
        {"cidr": "192.168.21.0/24", "scope": "vlan21"},
        {"cidr": "192.168.20.0/24", "scope": "vlan20"},
    ],
    "default_scope": "default",
    "lease_feed": {"enabled": True, "snapshot_dir": SNAPDIR,
                   "freshness_seconds": 3600, "retention_hours": 48},
    "activeban": {"enabled": True, "ssh_host": "qdetect@192.0.2.1",
                  "report_kinds": ["NX_SPIKE", "NEW_PAIR_BURST", "INTEL"],
                  "canary": False, "ttl_seconds": 21600,
                  "canary_ttl_seconds": 300},
}
cfgpath = os.path.join(TMP, "config.json")
with open(cfgpath, "w") as f:
    json.dump(cfg, f)
os.environ["DRIFT2ALERT_CONFIG"] = cfgpath
os.environ["DRIFT2ALERT_STATE"] = os.path.join(TMP, "state.db")

_HERE = Path(__file__).resolve().parents[1]
LL = str(_HERE) if (_HERE / "drift2alert.py").exists() \
    else os.path.expanduser("~/workspace/lanlookout")


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(LL, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


dw = load("drift2alert")
R = dw.resolver

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("PASS" if cond else "FAIL", name))


DAY = 86400
HOUR = 3600
T0 = 1_800_000_000
conn = dw._open_state()


def combined(pairs, hourly=None):
    return {"pairs": pairs, "hourly": hourly or {}, "client_info": {}}


class StubResolver:
    """merge() 用の最小 resolver: 固定マッピングだけを返す。"""

    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, ip, ts):
        return self.mapping.get(ip)


class TimeStubResolver:
    """boundary 未満では引けず、boundary 以上で MAC を返す resolver。"""

    def __init__(self, ip, mac, boundary):
        self.ip, self.mac, self.boundary = ip, mac, boundary

    def resolve(self, ip, ts):
        if ip == self.ip and ts >= self.boundary:
            return self.mac
        return None


def bucket(scope, ip):
    return conn.execute(
        "SELECT first_seen, last_seen, query_count, domain_summary "
        "FROM unresolved_buckets WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()


def id_pair(identity, domain):
    return conn.execute(
        "SELECT first_seen, last_seen, recent_count FROM id_pairs "
        "WHERE identity = ? AND domain = ?", (identity, domain)).fetchone()


def id_hourly(client, hour):
    return conn.execute(
        "SELECT identity, count, nx FROM id_hourly "
        "WHERE client = ? AND hour = ?", (client, hour)).fetchone()


# ------------------------------------------------------------ R16 (pairs)
IP16, MAC16 = "192.168.20.51", "aa:bb:cc:dd:ee:51"
res16 = TimeStubResolver(IP16, MAC16, T0 + 3600)
# the SAME domain is queried before and after the IP becomes
# resolvable: one aggregate [T0+100, T0+5000] straddles the boundary
dw.merge(conn, combined({
    (IP16, "same.example.com"): (2, 0, T0 + 100, T0 + 5000),
}), {}, T0 + 5000, resolver=res16)
conn.commit()
check("R16: a spanning aggregate teaches the MAC nothing",
      id_pair("mac:" + MAC16, "same.example.com") is None
      and conn.execute("SELECT COUNT(*) FROM id_clients "
                       "WHERE identity = ?",
                       ("mac:" + MAC16,)).fetchone()[0] == 0)
check("R16: a spanning aggregate is not attributed to the bucket either",
      bucket("vlan20", IP16) is None)
# a later, fully post-resolution aggregate for the same domain
dw.merge(conn, combined({
    (IP16, "same.example.com"): (1, 0, T0 + 7200, T0 + 7300),
}), {}, T0 + 7300, resolver=res16)
conn.commit()
row = id_pair("mac:" + MAC16, "same.example.com")
check("R16: the MAC's learned count excludes the pre-resolution queries",
      row is not None and row[2] == 1)
check("R16: the MAC's first observation is at/after resolution",
      conn.execute("SELECT first_seen FROM id_clients WHERE identity = ?",
                   ("mac:" + MAC16,)).fetchone()[0] == T0 + 7200)
# a fully unresolved aggregate still lands in the bucket (normal case)
IP16B = "192.168.20.55"
dw.merge(conn, combined({
    (IP16B, "never.example.com"): (3, 0, T0, T0 + 100),
}), {}, T0 + 100, resolver=StubResolver({}))
conn.commit()
check("R16: a non-spanning unresolved aggregate still uses the bucket",
      bucket("vlan20", IP16B) is not None)

# ------------------------------------------------------------ R16 (hourly)
IP16H, MAC16H = "192.168.20.52", "aa:bb:cc:dd:ee:52"
HB = T0 + 50 * DAY
res16h = TimeStubResolver(IP16H, MAC16H, HB + 1800)
dw.merge(conn, combined(
    {(IP16H, "h.example.com"): (3, 0, HB + 1900, HB + 2000)},
    {(IP16H, HB): (3, 0)}), {}, HB + 2000, resolver=res16h)
conn.commit()
check("R16: an hour whose attribution changes mid-hour is not recorded",
      id_hourly(IP16H, HB) is None)
HB2 = HB + HOUR
dw.merge(conn, combined(
    {(IP16H, "h2.example.com"): (4, 0, HB2 + 10, HB2 + 100)},
    {(IP16H, HB2): (4, 0)}), {}, HB2 + 1000, resolver=res16h)
conn.commit()
row = id_hourly(IP16H, HB2)
check("R16: a clean hour is recorded under the MAC",
      row is not None and row[0] == "mac:" + MAC16H and row[1] == 4)

# ------------------------------------------------------------ R17
IP17 = "192.168.20.53"
MAC17A, MAC17B = "aa:bb:cc:dd:ee:53", "aa:bb:cc:dd:ee:54"
H7 = T0 + 60 * DAY
c17 = combined(
    {(IP17, "x.example.com"): (2, 0, H7 + 10, H7 + 100)},
    {(IP17, H7): (2, 0)})
dw.merge(conn, c17, {}, H7 + 1000, resolver=StubResolver({IP17: MAC17A}))
conn.commit()
row = id_hourly(IP17, H7)
check("R17: the first verdict records the hour",
      row is not None and row[0] == "mac:" + MAC17A and row[1] == 2)
# the SAME hour's log re-collected, the resolver now returns MAC-B
dw.merge(conn, c17, {}, H7 + 2000, resolver=StubResolver({IP17: MAC17B}))
conn.commit()
row = id_hourly(IP17, H7)
check("R17: re-collection never changes a recorded hour's identity",
      row is not None and row[0] == "mac:" + MAC17A and row[1] == 2)
check("R17: the contested hour teaches the new identity nothing",
      id_pair("mac:" + MAC17B, "x.example.com") is None
      and conn.execute("SELECT COUNT(*) FROM id_clients "
                       "WHERE identity = ?",
                       ("mac:" + MAC17B,)).fetchone()[0] == 0)
row = id_pair("mac:" + MAC17A, "x.example.com")
check("R17: the original identity keeps its pair learning",
      row is not None and row[2] == 2)
# a genuinely new hour under verdict B still learns normally
H8 = H7 + HOUR
dw.merge(conn, combined(
    {(IP17, "y.example.com"): (3, 0, H8 + 10, H8 + 100)},
    {(IP17, H8): (3, 0)}), {}, H8 + 1000,
    resolver=StubResolver({IP17: MAC17B}))
conn.commit()
row = id_hourly(IP17, H8)
check("R17: a new hour still learns under the new verdict",
      row is not None and row[0] == "mac:" + MAC17B
      and id_pair("mac:" + MAC17B, "y.example.com") is not None)

# ------------------------------------------------------------ R19
IP19 = "192.168.20.56"
MAC_L = "aa:bb:cc:dd:ee:56"
MAC_N1, MAC_N2 = "aa:bb:cc:dd:ee:57", "aa:bb:cc:dd:ee:58"
H9 = T0 + 200 * DAY
NOW19 = H9 + 3000
store19 = R.SnapshotStore(os.path.join(TMP, "r19"),
                          freshness_seconds=30 * DAY,
                          retention_seconds=300 * DAY)
store19.ingest_text("%d %s %s host -\n" % (NOW19 + 30 * DAY, MAC_L, IP19),
                    H9 - 100)


def resolver19(neigh_mac, obs_at):
    obs = [R.AddressBindingObservation("", IP19, neigh_mac, "neighbor",
                                       obs_at, None, "neigh")]
    return R.Resolver(observations=obs, store=store19,
                      scope_map=dw.CONFIG["network_scopes"],
                      default_scope=dw.CONFIG["default_scope"])


res19a = resolver19(MAC_N1, NOW19)
check("R19: setup - neighbor outranks the lease inside the window",
      res19a.resolve(IP19, H9 + 10) == MAC_N1)
c19 = combined(
    {(IP19, "n.example.com"): (2, 0, H9 + 10, H9 + 100)},
    {(IP19, H9): (2, 0)})
dw.merge(conn, c19, {}, NOW19, resolver=res19a)
conn.commit()
row = id_hourly(IP19, H9)
check("R19: first-time attribution inside the window uses the neighbor",
      row is not None and row[0] == "mac:" + MAC_N1)
res19b = resolver19(MAC_N2, NOW19 + 600)
check("R19: setup - the neighbor verdict really changed",
      res19b.resolve(IP19, H9 + 10) == MAC_N2)
dw.merge(conn, c19, {}, NOW19 + 600, resolver=res19b)
conn.commit()
row = id_hourly(IP19, H9)
check("R19: a changed neighbor verdict cannot move a fixed hour",
      row is not None and row[0] == "mac:" + MAC_N1 and row[1] == 2)
check("R19: a changed neighbor verdict cannot move fixed pairs either",
      id_pair("mac:" + MAC_N2, "n.example.com") is None
      and id_pair("mac:" + MAC_N1, "n.example.com") is not None)

# ------------------------------------------------------------ R18
fl = load("fastlane")
IP18, MAC18 = "192.168.20.59", "aa:bb:cc:dd:ee:59"
pairs18 = {(IP18, "nx%d.example.com" % i): (1, 1, T0 - 300, T0 - 60)
           for i in range(30)}
info18 = {IP18: {"mac": MAC18, "name": "dev"}}
ip_mac18 = {IP18: MAC18}
out = fl.find_nx_burst(pairs18, info18, ip_mac18, {}, T0)
check("R18: setup - the legacy path alone would report this device",
      [o[0] for o in out] == [MAC18])
orig_make = fl.dw._make_resolver


def boom(now, **kw):
    raise RuntimeError("feed store broken")


fl.dw._make_resolver = boom
try:
    r18 = fl._build_resolver(T0)
    check("R18: resolver failure with lease-feed on yields the null "
          "resolver (no legacy fallback)",
          isinstance(r18, fl._NullResolver)
          and r18.resolve(IP18, T0) is None)
    check("R18: legacy knowledge in ip_mac/info does not leak through",
          fl.find_nx_burst(pairs18, info18, ip_mac18, {}, T0,
                           resolver=r18) == [])
    fl.dw._make_resolver = lambda now, **kw: "sentinel"
    check("R18: a healthy build returns the real resolver",
          fl._build_resolver(T0) == "sentinel")
    fl.dw.CONFIG["lease_feed"]["enabled"] = False
    check("R18: lease-feed off means the legacy path (None) as usual",
          fl._build_resolver(T0) is None)
finally:
    fl.dw._make_resolver = orig_make
    fl.dw.CONFIG["lease_feed"]["enabled"] = True

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
