#!/usr/bin/env python3
"""NX_SPIKE evidence fetch tests (R30: detection-time FTL extra query).

Covers:
  - distinct is the union of domain sets, top-10 is taken after the
    global aggregation (a domain ranked 11th on every node can still
    be the global #1)
  - attribution segments come from the recorded client/hour
    attribution (id_hourly), merged per client, clipped to the
    detection window; hours attributed to another identity and hours
    outside the window are excluded
  - partial node failure: evidence from the surviving node is used
    and marked query_complete=false
  - total failure / timeout: no top_nx_domains is fabricated, and the
    REPORT event is still built and queued (BAN firing is not blocked
    by the extra query)
  - truncated node results mark the aggregation incomplete
  - collector --nx-segments mode honours client+time segments and
    counts NXDOMAIN replies only; a DB without reply_type raises
    instead of reporting zero
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time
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
    "activeban": {"enabled": True, "ssh_host": "qdetect@192.0.2.1",
                  "report_kinds": ["NX_SPIKE"], "canary": False,
                  "ttl_seconds": 21600, "canary_ttl_seconds": 300,
                  "nx_evidence_timeout_seconds": 5},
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
DAY = 86400
NOW = 1_800_000_000 - (1_800_000_000 % HOUR)  # hour-aligned
IDENT = "mac:aa:bb:cc:dd:ee:01"
IP1 = "192.168.10.51"
IP2 = "fd00::51"

# ------------------------------------------- aggregation: union + global top
node_a = {"nx_domains": [["a%d.example" % i, 10] for i in range(10)]
          + [["shared.example", 9]], "truncated": False}
node_b = {"nx_domains": [["b%d.example" % i, 10] for i in range(10)]
          + [["shared.example", 9]], "truncated": False}
agg = dw._aggregate_nx_results([node_a, node_b])
check("distinct is the union, not the sum of per-node distincts",
      agg["nx_distinct_domains"] == 21)
check("top is extracted after global aggregation (11th+11th -> 1st)",
      agg["top_nx_domains"][0] == {"domain": "shared.example", "nx": 18}
      and len(agg["top_nx_domains"]) == 10)

# ------------------------------------------- attribution segments
conn = dw._open_state()
rows = [
    # (client, hour, identity, count, nx)
    (IP1, NOW - DAY, IDENT, 10, 9),            # window start: included
    (IP1, NOW - DAY - HOUR, IDENT, 10, 9),     # before window: excluded
    (IP1, NOW - 2 * HOUR, IDENT, 10, 9),
    (IP1, NOW - HOUR, IDENT, 10, 9),           # contiguous with previous
    (IP1, NOW - 3 * HOUR, "mac:aa:bb:cc:dd:ee:02", 10, 9),  # other owner
    (IP2, NOW - HOUR, IDENT, 5, 5),
    (IP2, NOW, IDENT, 5, 5),                   # hour == end: excluded
]
conn.executemany("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)", rows)
conn.execute("INSERT INTO id_clients VALUES (?, ?)", (IDENT, NOW - 30 * DAY))
conn.commit()
segs = dw._nx_attribution_segments(conn, IDENT, NOW - DAY, NOW)
check("segments merge contiguous hours per client",
      [IP1, NOW - 2 * HOUR, NOW] in segs)
check("segments keep the window-start hour, clipped to the window",
      [IP1, NOW - DAY, NOW - DAY + HOUR] in segs)
check("segments exclude other-identity hours and out-of-window hours",
      all(s[1] >= NOW - DAY and s[2] <= NOW for s in segs)
      and [IP1, NOW - 3 * HOUR, NOW - 2 * HOUR] not in segs
      and len(segs) == 3)

# ------------------------------------------- fetch: partial / total / timeout
def fetch_partial(node, segments):
    if node == "n2":
        raise RuntimeError("ssh failed")
    return {"nx_domains": [["x.example", 7], ["y.example", 3]],
            "truncated": False}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_partial,
                          nodes=["n1", "n2"], timeout=5)
check("partial failure keeps surviving evidence, marked incomplete",
      ev["top_nx_domains"][0] == {"domain": "x.example", "nx": 7}
      and ev["nx_distinct_domains"] == 2
      and ev["nx_query"]["query_complete"] is False
      and ev["nx_query"]["nodes_queried"] == 2
      and ev["nx_query"]["nodes_succeeded"] == 1
      and ev["nx_query"]["window_start"] == NOW - DAY
      and ev["nx_query"]["window_end"] == NOW
      and ev["nx_query"]["attributed_clients"] == 2)


def fetch_fail(node, segments):
    raise RuntimeError("node down")


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_fail,
                          nodes=["n1", "n2"], timeout=5)
check("total failure fabricates no domain list",
      "top_nx_domains" not in ev and "nx_distinct_domains" not in ev
      and ev["nx_query"]["query_complete"] is False
      and ev["nx_query"]["nodes_succeeded"] == 0)


def fetch_slow(node, segments):
    time.sleep(2)
    return {"nx_domains": [["slow.example", 1]], "truncated": False}


t0 = time.time()
ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_slow,
                          nodes=["n1"], timeout=0.3)
check("timeout bounds the wait and yields no fabricated list",
      time.time() - t0 < 1.5 and "top_nx_domains" not in ev
      and ev["nx_query"]["query_complete"] is False)


def fetch_truncated(node, segments):
    return {"nx_domains": [["x.example", 7]], "truncated": True}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_truncated,
                          nodes=["n1"], timeout=5)
check("truncated result is not treated as complete",
      ev["nx_query"]["query_complete"] is False
      and ev["nx_query"]["truncated"] is True
      and ev["top_nx_domains"] == [{"domain": "x.example", "nx": 7}])

ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_partial,
                          nodes=[], timeout=5)
check("no nodes configured: incomplete, no list, no crash",
      "top_nx_domains" not in ev
      and ev["nx_query"]["nodes_queried"] == 0)

# ------------------------------------------- event building / queueing
# CONFIG nodes is empty here: the extra query cannot run, yet the
# event must still be built and queued with the existing evidence.
event = dw.build_activeban_event(conn, IDENT, "NX_SPIKE", NOW)
check("NX event still built when the extra query cannot run",
      event is not None and event["trigger"] == "behavior"
      and "counts" in event["evidence"]["recent"]
      and event["evidence"]["recent"]["nx_query"]["query_complete"]
      is False
      and "top_nx_domains" not in event["evidence"]["recent"])
queued = dw.queue_bridge_events(
    conn, [(IDENT, "NX_SPIKE", ["k"], "text")], NOW)
check("NX event still queued for REPORT on query failure", queued == 1)
conn.execute("DELETE FROM bridge_outbox")
conn.commit()

# Even an unexpected exception in the evidence fetch must not lose
# the report.
orig_fetch = dw.fetch_nx_evidence
dw.fetch_nx_evidence = lambda *a, **k: (_ for _ in ()).throw(
    RuntimeError("boom"))
try:
    event = dw.build_activeban_event(conn, IDENT, "NX_SPIKE", NOW)
finally:
    dw.fetch_nx_evidence = orig_fetch
check("unexpected evidence failure still yields a REPORT event",
      event is not None
      and event["evidence"]["recent"]["nx_query"]["query_complete"]
      is False)

# Full path with both nodes answering (collect_nx stubbed).
orig_collect_nx = dw.collect_nx
orig_nodes = dw.CONFIG["nodes"]
dw.CONFIG["nodes"] = ["n1", "n2"]
dw.collect_nx = lambda node, segments, timeout: {
    "nx_domains": [["shared.example", 9],
                   ["only-%s.example" % node, 4]],
    "truncated": False}
try:
    event = dw.build_activeban_event(conn, IDENT, "NX_SPIKE", NOW)
finally:
    dw.collect_nx = orig_collect_nx
    dw.CONFIG["nodes"] = orig_nodes
recent = event["evidence"]["recent"]
check("complete fetch lands top/distinct/status in recent (fastlane shape)",
      recent["top_nx_domains"][0] == {"domain": "shared.example", "nx": 18}
      and recent["nx_distinct_domains"] == 3
      and recent["nx_query"]["query_complete"] is True
      and recent["nx_query"]["nodes_succeeded"] == 2)

# ------------------------------------------- collector segment mode
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE queries (timestamp REAL, domain TEXT, "
           "client TEXT, reply_type INTEGER)")
db.executemany("INSERT INTO queries VALUES (?, ?, ?, ?)", [
    (NOW - 100, "nx1.example", IP1, 2),
    (NOW - 90, "nx1.example", IP1, 2),
    (NOW - 80, "ok.example", IP1, 1),          # not NX: excluded
    (NOW - 70, "nx2.example", "192.168.10.99", 2),  # other client
    (NOW - DAY - 70, "old.example", IP1, 2),   # outside segment
    (NOW - 60, "nx2.example", IP2, 2),
])
out = pc.nx_domains(db, [[IP1, NOW - DAY, NOW], [IP2, NOW - HOUR, NOW]])
check("collector counts NX only, inside the given segments",
      dict(out["nx_domains"]) == {"nx1.example": 2, "nx2.example": 1}
      and out["nx_total"] == 3 and out["truncated"] is False)

db2 = sqlite3.connect(":memory:")
db2.execute("CREATE TABLE queries (timestamp REAL, domain TEXT, "
            "client TEXT)")
try:
    pc.nx_domains(db2, [[IP1, NOW - DAY, NOW]])
    raised = False
except RuntimeError:
    raised = True
check("collector without reply_type raises instead of reporting zero",
      raised)

try:
    pc.nx_domains(db, [["x" * 65, 0, 1]])
    raised = False
except ValueError:
    raised = True
check("collector rejects malformed segments", raised)

passed = sum(1 for _n, ok in results if ok)
print("%d/%d passed" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
