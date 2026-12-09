#!/usr/bin/env python3
"""Hourly bucket generation regression tests.

FTL timestamp is REAL in production. The old expression
(q.timestamp / 3600) * 3600 is the identity function for REAL
values in SQLite (no integer division), so hourly/id_hourly were
keyed by event time instead of hour buckets. That broke the R17
recorded-identity lookup (aligned hour key never matches) and
inflated both tables to one row per event.

Covers:
  - REAL and INTEGER timestamp columns both produce aligned buckets
  - multiple queries in one hour aggregate into a single bucket
  - hour-boundary queries land in the correct buckets
  - R17: an event recorded under a MAC identity is not re-registered
    into unresolved_buckets when re-collected after the resolver can
    no longer resolve it
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

TMP = tempfile.mkdtemp()
cfg = {
    "nodes": [],
    "state_path": os.path.join(TMP, "state.db"),
    "arp_learn": False,
    "network_scopes": [{"cidr": "192.168.10.0/24", "scope": "human"}],
    "default_scope": "default",
    "lease_feed": {"enabled": True,
                   "snapshot_dir": os.path.join(TMP, "snaps"),
                   "freshness_seconds": 3600, "retention_hours": 48},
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


pc = load("pihole_collect")
dw = load("drift2alert")

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("PASS" if cond else "FAIL", name))


HOUR = 3600
# An aligned hour boundary well inside a day.
H0 = 1_800_000_000 - (1_800_000_000 % HOUR)


def make_ftl(ts_type, rows):
    db = sqlite3.connect(":memory:")
    db.execute(
        "CREATE TABLE queries (timestamp %s, domain TEXT, client TEXT, "
        "reply_type INTEGER)" % ts_type)
    db.executemany("INSERT INTO queries VALUES (?, ?, ?, ?)", rows)
    return db


ROWS = [
    (H0 + 10, "a.example.com", "192.168.10.50", 1),
    (H0 + 20, "a.example.com", "192.168.10.50", 2),   # NXDOMAIN
    (H0 + 3599, "b.example.com", "192.168.10.50", 1),  # end of hour
    (H0 + 3600, "a.example.com", "192.168.10.50", 1),  # next hour start
    (H0 + 3601, "a.example.com", "192.168.10.51", 1),
]

for ts_type in ("REAL", "INTEGER"):
    rows = [(float(ts) if ts_type == "REAL" else ts, d, c, r)
            for ts, d, c, r in ROWS]
    out = pc.collect(make_ftl(ts_type, rows), H0, H0 + 2 * HOUR)
    hourly = {(c, int(h)): (n, nx) for c, h, n, nx in out["hourly"]}
    check("%s: buckets are hour-aligned" % ts_type,
          all(h % HOUR == 0 for _c, h in hourly))
    check("%s: same-hour queries aggregate into one bucket" % ts_type,
          hourly.get(("192.168.10.50", H0)) == (3, 1))
    check("%s: boundary query lands in next bucket" % ts_type,
          hourly.get(("192.168.10.50", H0 + HOUR)) == (1, 0)
          and hourly.get(("192.168.10.51", H0 + HOUR)) == (1, 0))
    check("%s: no per-event rows" % ts_type, len(hourly) == 3)

# ------------------------------------------------------------ R17
# First collection resolves the client to a MAC; the hour is recorded
# in id_hourly under that identity. On re-collection the resolver can
# no longer resolve it. The recorded hour must be found by the R17
# lookup so the pair is excluded from learning instead of being
# re-registered as unresolved.
conn = dw._open_state()
IP = "192.168.10.60"
MAC = "aa:bb:cc:dd:ee:60"


class StubResolver:
    def __init__(self, mac):
        self.mac = mac

    def resolve(self, ip, ts):
        return self.mac


combined = {
    "pairs": {(IP, "x.example.com"): (3, 0, H0 + 10, H0 + 100)},
    "hourly": {(IP, H0): (3, 0)},
    "client_info": {},
}
dw.merge(conn, combined, now=H0 + 200, resolver=StubResolver(MAC))
conn.commit()
rec = conn.execute(
    "SELECT identity FROM id_hourly WHERE client = ? AND hour = ?",
    (IP, H0)).fetchone()
check("R17 setup: hour recorded under MAC identity",
      rec is not None and rec[0] == "mac:" + MAC)

dw.merge(conn, combined, now=H0 + 300, resolver=StubResolver(None))
conn.commit()
buckets = conn.execute(
    "SELECT COUNT(*) FROM unresolved_buckets WHERE ip_address = ?",
    (IP,)).fetchone()[0]
check("R17: recorded event not re-registered as unresolved",
      buckets == 0)
rec2 = conn.execute(
    "SELECT identity FROM id_hourly WHERE client = ? AND hour = ?",
    (IP, H0)).fetchone()
check("R17: recorded identity unchanged after re-collection",
      rec2 is not None and rec2[0] == "mac:" + MAC)

passed = sum(1 for _n, ok in results if ok)
print("%d/%d passed" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
