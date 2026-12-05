#!/usr/bin/env python3
"""Regression tests for the 2026-12-06 re-review round 4 (R21-R22).

Both defects were in the READ side (_id_hourly_series): the write side
(merge) had been fixed in R16/R17, but the reader quietly undid it.

  R21 the reader took only the identity from id_hourly and the counts
      from the IP-keyed hourly table, which re-collection overwrites.
      A fixed hour for MAC-A (2 queries, 0 NX) re-collected under
      verdict MAC-B (9 queries, 7 NX) made A's learning series report
      (9, 7). Fix: with lease-feed enabled, the series is built purely
      from id_hourly -- identity AND counts -- summed over the IPs an
      identity used; hourly never contributes counts.
  R22 the reader fell back to _identity_at_strict()/_identity_at()
      for (client, hour) pairs with no id_hourly row, resurrecting
      hours R16 deliberately excluded from learning (boundary hours
      were never recorded, but the fallback re-derived an identity
      from ip_mac history and counted their traffic anyway). Fix:
      with lease-feed enabled there is no fallback reconstruction in
      the reader; an hour with no id_hourly row contributes to no
      identity's series.

With lease-feed disabled, the legacy reading behavior (fixed map +
_identity_at fallback over hourly counts) is unchanged and pinned
here. R23 (an A->B->A flip inside one hour is undetectable with
start/end checks) is accepted per the reviewer; R24 (test files
calling sys.exit break unittest discover) is deferred to future CI
work per the reviewer.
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

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("PASS" if cond else "FAIL", name))


DAY = 86400
HOUR = 3600
T0 = 1_800_000_000
HB = T0 - (T0 % HOUR)
conn = dw._open_state()


def combined(pairs, hourly=None):
    return {"pairs": pairs, "hourly": hourly or {}, "client_info": {}}


class StubResolver:
    """Minimal resolver for merge(): a fixed {ip: mac} mapping."""

    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, ip, ts):
        return self.mapping.get(ip)


class TimeStubResolver:
    """Resolves to the MAC only at/after a boundary timestamp."""

    def __init__(self, ip, mac, boundary):
        self.ip, self.mac, self.boundary = ip, mac, boundary

    def resolve(self, ip, ts):
        if ip == self.ip and ts >= self.boundary:
            return self.mac
        return None


def id_hourly_row(client, hour):
    return conn.execute(
        "SELECT identity, count, nx FROM id_hourly "
        "WHERE client = ? AND hour = ?", (client, hour)).fetchone()


def hourly_row(client, hour):
    return conn.execute(
        "SELECT count, nx FROM hourly WHERE client = ? AND hour = ?",
        (client, hour)).fetchone()


# ------------------------------------------------------------ R21
IP21 = "192.168.20.91"
MAC_A, MAC_B = "aa:bb:cc:dd:ee:a1", "aa:bb:cc:dd:ee:b1"
H21 = HB + 200 * HOUR
dw.merge(conn, combined(
    {(IP21, "a.example.com"): (2, 0, H21 + 10, H21 + 100)},
    {(IP21, H21): (2, 0)}), {}, H21 + 1000,
    resolver=StubResolver({IP21: MAC_A}))
conn.commit()
check("R21: hour is recorded under MAC-A with its own counts",
      id_hourly_row(IP21, H21) == ("mac:" + MAC_A, 2, 0))
check("R21: series initially reports A: (2, 0)",
      dw._id_hourly_series(conn).get("mac:" + MAC_A, {}).get(H21)
      == [2, 0])
# Re-collect the SAME hour; the resolver now returns MAC-B and the
# freshly collected hourly values are (9, 7).
dw.merge(conn, combined(
    {(IP21, "b.example.com"): (9, 7, H21 + 10, H21 + 200)},
    {(IP21, H21): (9, 7)}), {}, H21 + 2000,
    resolver=StubResolver({IP21: MAC_B}))
conn.commit()
check("R21: hourly (observation) really was overwritten to (9, 7)",
      hourly_row(IP21, H21) == (9, 7))
check("R21: the recorded id_hourly row is untouched",
      id_hourly_row(IP21, H21) == ("mac:" + MAC_A, 2, 0))
series = dw._id_hourly_series(conn)
check("R21: series still reports A: (2, 0), not B's (9, 7)",
      series.get("mac:" + MAC_A, {}).get(H21) == [2, 0])
check("R21: nothing of that hour appears under MAC-B",
      H21 not in series.get("mac:" + MAC_B, {}))

# ------------------------------------------------------------ R22
IP22 = "192.168.20.92"
MAC_C = "aa:bb:cc:dd:ee:c2"
H22 = HB + 300 * HOUR
# ip_mac history says MAC-C owned this IP across the whole hour --
# exactly what the old strict fallback used to resurrect the hour.
dw._record_ip_mac(conn, IP22, MAC_C, H22 - 100)
conn.commit()
# But the resolver (the authority with lease-feed on) only resolves
# the IP from mid-hour on: the hour straddles the resolution boundary.
dw.merge(conn, combined(
    {(IP22, "c.example.com"): (5, 3, H22 + 900, H22 + 2000)},
    {(IP22, H22): (5, 3)}), {}, H22 + 3000,
    resolver=TimeStubResolver(IP22, MAC_C, H22 + 1800))
conn.commit()
check("R22: boundary hour is NOT recorded in id_hourly (write side)",
      id_hourly_row(IP22, H22) is None)
check("R22: the boundary pair is not learned under MAC-C either",
      conn.execute("SELECT COUNT(*) FROM id_pairs "
                   "WHERE identity = ? AND domain = 'c.example.com'",
                   ("mac:" + MAC_C,)).fetchone()[0] == 0)
check("R22: hourly (observation) still holds the (5, 3)",
      hourly_row(IP22, H22) == (5, 3))
series = dw._id_hourly_series(conn)
check("R22: the excluded hour does not reappear under MAC-C",
      H22 not in series.get("mac:" + MAC_C, {}))
check("R22: the excluded (5, 3) appears under no identity at all",
      all(per.get(H22) != [5, 3] for per in series.values())
      and IP22 not in series)

# --------------------------------------- normal hours still work
MAC_D = "aa:bb:cc:dd:ee:d3"
IP_D1, IP_D2 = "192.168.20.93", "192.168.20.94"
H23 = HB + 400 * HOUR
dw.merge(conn, combined(
    {(IP_D1, "d1.example.com"): (4, 1, H23 + 10, H23 + 100),
     (IP_D2, "d2.example.com"): (6, 2, H23 + 20, H23 + 200)},
    {(IP_D1, H23): (4, 1), (IP_D2, H23): (6, 2)}), {}, H23 + 1000,
    resolver=StubResolver({IP_D1: MAC_D, IP_D2: MAC_D}))
conn.commit()
series = dw._id_hourly_series(conn)
check("series: a recorded hour appears with its recorded counts",
      series.get("mac:" + MAC_A, {}).get(H21) == [2, 0])
check("series: hours of one MAC across two IPs are summed",
      series.get("mac:" + MAC_D, {}).get(H23) == [10, 3])

# --------------------------------------- legacy mode is unchanged
IP_L = "192.168.20.95"
MAC_L = "aa:bb:cc:dd:ee:e5"
H24 = HB + 500 * HOUR
H25 = H24 + HOUR
dw._record_ip_mac(conn, IP_L, MAC_L, H24 - 50)
# An hour that exists only in hourly (no id_hourly row): the legacy
# reader reconstructs it via _identity_at; the lease-feed reader
# (R22) must not.
conn.execute("INSERT INTO hourly (client, hour, count, nx) "
             "VALUES (?, ?, 8, 2)", (IP_L, H24))
# A recorded hour: both tables hold it, as a legacy merge writes.
conn.execute("INSERT INTO hourly (client, hour, count, nx) "
             "VALUES (?, ?, 3, 1)", (IP_L, H25))
conn.execute("INSERT INTO id_hourly (client, hour, identity, count, nx) "
             "VALUES (?, ?, ?, 3, 1)", (IP_L, H25, "mac:" + MAC_L))
conn.commit()
dw.CONFIG["lease_feed"]["enabled"] = False
try:
    legacy = dw._id_hourly_series(conn)
finally:
    dw.CONFIG["lease_feed"]["enabled"] = True
check("legacy: fallback still reconstructs an hourly-only hour",
      legacy.get("mac:" + MAC_L, {}).get(H24) == [8, 2])
check("legacy: a recorded hour still reads through",
      legacy.get("mac:" + MAC_L, {}).get(H25) == [3, 1])
series = dw._id_hourly_series(conn)
check("lease-feed: the same hourly-only hour stays invisible",
      H24 not in series.get("mac:" + MAC_L, {}))
check("lease-feed: the recorded hour is read from id_hourly",
      series.get("mac:" + MAC_L, {}).get(H25) == [3, 1])

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
