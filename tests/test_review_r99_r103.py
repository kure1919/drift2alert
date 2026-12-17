#!/usr/bin/env python3
"""Review R99 + R103 regression tests.

R99: a retryable refusal, a malformed/unknown response, or a
transport failure must not be recorded as delivered -- the main
lane keeps the bridge_outbox row, fastlane records no suppression
-- and retries resend the same report_id. A definitive refusal is
terminal but never counted as sent. Covers NIGHT outbox rows, a
legacy row without report_id, fastlane canary + NX burst, and
ACK-loss resend with the same id. Follow-up R99-1/R99-2: a real
activeban daemon whose state commit is unconfirmed must answer
retryable (outbox row kept, fastlane unsuppressed, same report_id
accepted after recovery), and the fastlane pending id's reuse
window is measured from first generation, not latest resend.

R103: NIGHT evidence names its missing-domain count
(unnamed_queries). A matching total with unnamed queries is not
complete; an excess total is inconsistency, not a lower bound;
partial-node and malformed-unnamed cases stay marked incomplete.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

TMP = tempfile.mkdtemp()
cfg = {
    "nodes": ["n1"],
    "state_path": os.path.join(TMP, "state.db"),
    "arp_learn": False,
    "lease_feed": {"enabled": False},
    "activeban": {"enabled": True, "ssh_host": "qdetect@192.0.2.1",
                  "report_kinds": ["NX_SPIKE", "NIGHT"],
                  "canary": True,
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
fl = load("fastlane")

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("PASS" if cond else "FAIL", name))


JST = timezone(timedelta(hours=9))
HOUR = 3600
DAY = 86400
NOW = int(datetime(2026, 12, 17, 7, 0, tzinfo=JST).timestamp())
START = int(datetime(2026, 12, 17, 0, 0, tzinfo=JST).timestamp())
END = START + 5 * HOUR
IDENT = "mac:aa:bb:cc:dd:ee:01"
IP1 = "192.168.10.51"

conn = dw._open_state()
conn.execute("INSERT INTO id_clients VALUES (?, ?)", (IDENT, NOW - 60 * DAY))
conn.execute("INSERT INTO ip_mac VALUES (?, ?, ?, ?)",
             (IP1, "aa:bb:cc:dd:ee:01", NOW - 60 * DAY, NOW))
# Detection counted 2 queries in the night window for IDENT.
conn.execute("INSERT INTO hourly VALUES (?, ?, ?, ?)", (IP1, START, 2, 0))
conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
             (IP1, START, IDENT, 2, 0))
conn.commit()

# ------------------------------------------------------- R99 classify
check("classify accepted / refused / retryable",
      dw.classify_activeban_response({"ok": True}) == "accepted"
      and dw.classify_activeban_response(
          {"ok": True, "duplicate": True}) == "accepted"
      and dw.classify_activeban_response(
          {"ok": False, "error": "protected"}) == "refused"
      and dw.classify_activeban_response(
          {"ok": False, "duplicate": True,
           "original_result": "refused"}) == "refused"
      and dw.classify_activeban_response(
          {"ok": False, "retryable": True,
           "error": "state save failed"}) == "retryable")
check("classify malformed/unknown as retryable, never delivered",
      all(dw.classify_activeban_response(r) == "retryable"
          for r in (None, [], "ok", {}, {"ok": "yes"}, {"ok": 1},
                    {"error": "boom"})))

# ------------------------------------------- R99 main lane outbox
orig_send = dw.send_activeban


def queue_row(event, kind="NIGHT"):
    conn.execute(
        "INSERT INTO bridge_outbox (queued_at, identity, kind, event) "
        "VALUES (?, ?, ?, ?)",
        (NOW, IDENT, kind, json.dumps(event, ensure_ascii=False)))
    conn.commit()


def outbox_rows():
    return conn.execute(
        "SELECT event, attempts FROM bridge_outbox ORDER BY id"
    ).fetchall()


# NIGHT: retryable refusal keeps the row; resend is verbatim.
night_event = {"device": {"mac": "AA:BB:CC:DD:EE:01"},
               "trigger": "night", "reason": "night deviation",
               "report_id": "rpt-night-1", "evidence": {}}
queue_row(night_event)
sent_events = []
responses = iter([
    {"ok": False, "retryable": True,
     "error": "state save failed; observation not accepted"},
    {"ok": True},
])
dw.send_activeban = lambda e: (sent_events.append(dict(e)),
                               next(responses))[1]
try:
    first = dw.flush_bridge_outbox(conn)
    rows = outbox_rows()
    check("NIGHT retryable refusal keeps outbox row, not sent",
          first == (0, 1) and len(rows) == 1 and rows[0][1] == 1
          and json.loads(rows[0][0]) == night_event)
    second = dw.flush_bridge_outbox(conn)
finally:
    dw.send_activeban = orig_send
check("NIGHT retry succeeds with the same report_id and event",
      second == (1, 0) and outbox_rows() == []
      and [e["report_id"] for e in sent_events]
          == ["rpt-night-1", "rpt-night-1"]
      and sent_events[0] == sent_events[1] == night_event)

# Definitive refusal: terminal, row deleted, not counted as sent.
queue_row(dict(night_event, report_id="rpt-refused"))
dw.send_activeban = lambda e: {"ok": False, "error": "protected target"}
try:
    refused = dw.flush_bridge_outbox(conn)
finally:
    dw.send_activeban = orig_send
check("definitive refusal is terminal but not sent",
      refused == (0, 0) and outbox_rows() == [])

# Malformed response, then transport failure, then duplicate-accepted
# (the ACK-loss shape: receiver already has this report_id).
queue_row(dict(night_event, report_id="rpt-unknown"))
attempts = iter([
    lambda e: {"unexpected": 1},
    lambda e: (_ for _ in ()).throw(RuntimeError("ssh failed")),
    lambda e: {"ok": True, "duplicate": True},
])
dw.send_activeban = lambda e: next(attempts)(e)
try:
    r1 = dw.flush_bridge_outbox(conn)
    r2 = dw.flush_bridge_outbox(conn)
    rows = outbox_rows()
    r3 = dw.flush_bridge_outbox(conn)
finally:
    dw.send_activeban = orig_send
check("malformed + transport failure keep row; duplicate accepted",
      r1 == (0, 1) and r2 == (0, 1) and rows[0][1] == 2
      and r3 == (1, 0) and outbox_rows() == [])

# Legacy row without report_id: one is assigned and persisted
# before the first send, then reused on retry.
queue_row({k: v for k, v in night_event.items() if k != "report_id"})
legacy_ids = []
responses = iter([{"ok": False, "retryable": True}, {"ok": True}])
dw.send_activeban = lambda e: (legacy_ids.append(e.get("report_id")),
                               next(responses))[1]
try:
    dw.flush_bridge_outbox(conn)
    stored = json.loads(outbox_rows()[0][0])
    dw.flush_bridge_outbox(conn)
finally:
    dw.send_activeban = orig_send
check("legacy row gets a persisted report_id reused on retry",
      legacy_ids[0] and legacy_ids[0] == legacy_ids[1]
      and stored["report_id"] == legacy_ids[0]
      and outbox_rows() == [])

# Generated reports carry report_id; canary id is query-derived.
orig_collect = dw.collect_domains
dw.collect_domains = lambda node, segs, timeout: {
    "domains": [["known.example", 2, 0]], "total": 2, "nx_total": 0,
    "reply_types": {"1": 2}, "distinct_domains": 1,
    "truncated": False, "unnamed_total": 0}
try:
    ev1 = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
    ev2 = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
finally:
    dw.collect_domains = orig_collect
check("NIGHT event generation assigns distinct report_ids",
      ev1["report_id"] and ev2["report_id"]
      and ev1["report_id"] != ev2["report_id"])

conn.execute(
    "INSERT INTO id_pairs VALUES (?, ?, ?, ?, ?)",
    (IDENT, dw.CANARY_DOMAIN, NOW - 600, NOW - 600, 2))
conn.commit()
queued = dw.queue_bridge_events(conn, [], NOW)
canary_row = json.loads(outbox_rows()[0][0])
check("queued canary carries the deterministic query report_id",
      queued == 1
      and canary_row["report_id"] == dw.canary_report_id(
          IDENT, dw.CANARY_DOMAIN, NOW - 600)
      and dw.canary_report_id(IDENT, dw.CANARY_DOMAIN, NOW - 600)
          == dw.canary_report_id("aa:bb:cc:dd:ee:01",
                                 dw.CANARY_DOMAIN, NOW - 600)
          != dw.canary_report_id(IDENT, dw.CANARY_DOMAIN, NOW - 540))
conn.execute("DELETE FROM bridge_outbox")
conn.execute("DELETE FROM alerts")
conn.commit()

# ---------------------------------------------------- R99 fastlane
CANARY_IP, NX_IP = "192.168.10.51", "192.168.10.52"
CANARY_MAC, NX_MAC = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
PAIRS = {
    (CANARY_IP, dw.CANARY_DOMAIN): (2, 0, NOW - 600, NOW - 600),
    (NX_IP, "a.example"): (15, 13, NOW - 600, NOW - 60),
    (NX_IP, "b.example"): (15, 12, NOW - 600, NOW - 60),
}
fl.dw.collect_all = lambda start, end: {
    "pairs": PAIRS, "hourly": {}, "client_info": {}}
fl.load_ip_mac = lambda: {CANARY_IP: CANARY_MAC, NX_IP: NX_MAC}
STATE_FILE = os.path.join(TMP, "fastlane_state.json")


def reset_fastlane():
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)
    conn.execute("DELETE FROM alerts")
    conn.commit()


def suppression():
    if not os.path.exists(STATE_FILE):
        return {}
    with open(STATE_FILE) as f:
        return json.load(f)


def canary_alerts():
    return conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE kind = 'CANARY'"
    ).fetchone()[0]


# Retryable: no suppression, pending id persisted; retry reuses ids.
reset_fastlane()
fl_sent = []
fl.dw.send_activeban = lambda e: (
    fl_sent.append(dict(e)),
    {"ok": False, "retryable": True, "error": "state save failed"})[1]
check("fastlane retryable sends count as not sent",
      fl.run(NOW) == 0 and len(fl_sent) == 2)
supp = suppression()
nx_first = [e for e in fl_sent if e["trigger"] == "behavior"][0]
canary_first = [e for e in fl_sent if e["trigger"] == "canary"][0]
check("fastlane retryable records no suppression, keeps pending id",
      "nx|" + NX_MAC not in supp
      and supp.get("pending|nx|" + NX_MAC, {}).get("report_id")
          == nx_first["report_id"]
      and canary_alerts() == 0
      and canary_first["report_id"] == dw.canary_report_id(
          CANARY_MAC, dw.CANARY_DOMAIN, NOW - 600))

fl_sent.clear()
fl.dw.send_activeban = lambda e: (fl_sent.append(dict(e)),
                                  {"ok": True})[1]
check("fastlane retry succeeds", fl.run(NOW + 300) == 2)
supp = suppression()
check("fastlane retry resends same report_ids, then suppresses",
      [e["report_id"] for e in fl_sent if e["trigger"] == "behavior"]
          == [nx_first["report_id"]]
      and [e["report_id"] for e in fl_sent
           if e["trigger"] == "canary"]
          == [canary_first["report_id"]]
      and "nx|" + NX_MAC in supp
      and "pending|nx|" + NX_MAC not in supp
      and canary_alerts() == 1)
fl_sent.clear()
check("fastlane terminal outcome suppresses re-report",
      fl.run(NOW + 600) == 0 and fl_sent == [])

# Definitive refusal: terminal suppression, not counted as sent.
reset_fastlane()
fl.dw.send_activeban = lambda e: {"ok": False, "error": "cooldown"}
check("fastlane refused is not sent but is terminal",
      fl.run(NOW) == 0
      and "nx|" + NX_MAC in suppression()
      and "pending|nx|" + NX_MAC not in suppression()
      and canary_alerts() == 1)

# Transport failure and malformed response: no suppression either,
# and the pending NX id survives both.
reset_fastlane()
fl_sent.clear()


def boom(event):
    fl_sent.append(dict(event))
    raise RuntimeError("ssh failed")


fl.dw.send_activeban = boom
check("fastlane transport failure records no suppression",
      fl.run(NOW) == 0 and "nx|" + NX_MAC not in suppression()
      and canary_alerts() == 0)
nx_pending = [e["report_id"] for e in fl_sent
              if e["trigger"] == "behavior"]
fl_sent.clear()
fl.dw.send_activeban = lambda e: (fl_sent.append(dict(e)),
                                  {"unexpected": 1})[1]
check("fastlane malformed response records no suppression, same id",
      fl.run(NOW + 300) == 0
      and "nx|" + NX_MAC not in suppression()
      and canary_alerts() == 0
      and [e["report_id"] for e in fl_sent
           if e["trigger"] == "behavior"] == nx_pending)

# ------------------------------------------- R99-2 pending id window
# Continuous failure: same id inside the first hour, ts pinned at
# first generation; at 1h a fresh detection gets a new id.
reset_fastlane()
fl_sent.clear()
fl.dw.send_activeban = lambda e: (
    fl_sent.append(dict(e)),
    {"ok": False, "retryable": True, "error": "state save failed"})[1]
for offset in (0, 1800, 3599):
    fl.run(NOW + offset)
nx_ids = [e["report_id"] for e in fl_sent
          if e["trigger"] == "behavior"]
pend = suppression().get("pending|nx|" + NX_MAC, {})
check("R99-2 resends keep id and first-generation ts within 1h",
      len(nx_ids) == 3 and len(set(nx_ids)) == 1
      and pend.get("report_id") == nx_ids[0]
      and pend.get("ts") == NOW
      and "nx|" + NX_MAC not in suppression())
fl_sent.clear()
fl.run(NOW + 3600)
nx_ids2 = [e["report_id"] for e in fl_sent
           if e["trigger"] == "behavior"]
pend = suppression().get("pending|nx|" + NX_MAC, {})
check("R99-2 detection at 1h gets a new pending id and ts",
      len(nx_ids2) == 1 and nx_ids2[0] != nx_ids[0]
      and pend.get("report_id") == nx_ids2[0]
      and pend.get("ts") == NOW + 3600)
# Duplicate (receiver already accepted, ACK was lost) is terminal:
# suppression recorded as before, pending cleared.
fl_sent.clear()
fl.dw.send_activeban = lambda e: (
    fl_sent.append(dict(e)),
    {"ok": True, "duplicate": True, "retryable": False})[1]
fl.run(NOW + 3900)
supp = suppression()
check("R99-2 duplicate answer suppresses and clears pending",
      [e["report_id"] for e in fl_sent if e["trigger"] == "behavior"]
          == nx_ids2
      and supp.get("nx|" + NX_MAC) == NOW + 3900
      and "pending|nx|" + NX_MAC not in supp)

# --------------------------------- R99-1 real daemon, halted state
# Cross-repo contract: only the transport is stubbed; the response
# comes from an actual activeban Daemon with an unconfirmed state
# commit. Skipped (not failed) when no activeban checkout is near.
_ab_candidates = [
    os.environ.get("ACTIVEBAN_REPO", ""),
    os.path.join(os.path.dirname(LL), "activeban-oss"),
    os.path.expanduser("~/workspace/activeban-oss"),
]
_ab_dir = next((p for p in _ab_candidates
                if p and os.path.exists(os.path.join(p, "activeban.py"))),
               None)
if _ab_dir is None:
    print("SKIP R99-1 real-daemon checks (no activeban checkout)")
else:
    sys.path.insert(0, _ab_dir)
    _spec = importlib.util.spec_from_file_location(
        "activeban_r99", os.path.join(_ab_dir, "activeban.py"))
    ab = importlib.util.module_from_spec(_spec)
    sys.modules["activeban_r99"] = ab
    _spec.loader.exec_module(ab)
    _ab_tmp = tempfile.mkdtemp()
    ab.STATE_PATH = os.path.join(_ab_tmp, "state.json")
    ab.LOG_PATH = os.path.join(_ab_tmp, "activeban.log")
    ab.SPOOL_PATH = os.path.join(_ab_tmp, "spool.jsonl")
    ab.NC_CONF = os.path.join(_ab_tmp, "no-nc.json")
    ab.NOTE_PATH = os.path.join(_ab_tmp, "no-note.txt")
    _neigh = os.path.join(_ab_tmp, "neigh.txt")
    with open(_neigh, "w") as f:
        f.write("192.168.10.1 dev br-lan.10 lladdr "
                "aa:bb:cc:dd:ee:50 REACHABLE\n")
    daemon = ab.Daemon({
        "lang": "en", "cooldown_hours": 24, "flap_threshold": 2,
        "default_ttl_seconds": 21600, "min_ttl_seconds": 60,
        "max_ttl_seconds": 604800, "do_not_block": [],
        "detectors": {"qdetect": "drift2alert"},
        "trigger_classes": {"canary": "test", "behavior": "normal",
                            "night": "normal"},
        "executors": {"pihole": {"enabled": True,
                                 "command": "/bin/true",
                                 "release_unowned": True}},
        "collector": {"neigh_path": _neigh,
                      "interfaces": {"br-lan.10": ["192.168.10.0/24"]},
                      "freshness_seconds": 900,
                      "allowed_cidrs": ["192.168.10.0/24"],
                      "static_protected_ips": ["192.168.10.1"]},
    })
    _saved_state = json.dumps(daemon.state.data)
    with open(ab.STATE_PATH, "w") as f:
        f.write("{corrupt")
    daemon._halted = True

    def daemon_send(event):
        msg = dict(event)
        msg["cmd"] = "report"
        return daemon.handle("machine", msg,
                             detector_id="drift2alert")

    halted_event = {
        "device": {"mac": "AA:BB:CC:DD:EE:01", "ip": IP1,
                   "name": "sensor"},
        "trigger": "night", "reason": "night deviation",
        "ttl": 21600, "report_id": "rpt-night-halted",
        "evidence": {}}
    queue_row(halted_event)
    dw.send_activeban = daemon_send
    try:
        halted_flush = dw.flush_bridge_outbox(conn)
    finally:
        dw.send_activeban = orig_send
    rows = outbox_rows()
    check("R99-1 halted daemon: outbox row kept, nothing banned",
          halted_flush == (0, 1) and len(rows) == 1
          and json.loads(rows[0][0]) == halted_event
          and daemon.state.data["bans"] == {})

    reset_fastlane()
    fl_sent.clear()
    fl.dw.send_activeban = lambda e: (fl_sent.append(dict(e)),
                                      daemon_send(e))[1]
    fl.run(NOW)
    supp = suppression()
    check("R99-1 halted daemon: fastlane records no suppression",
          len(fl_sent) == 2
          and "nx|" + NX_MAC not in supp
          and "pending|nx|" + NX_MAC in supp
          and canary_alerts() == 0)

    # State confirmed again: the same report_id is accepted.
    with open(ab.STATE_PATH, "w") as f:
        f.write(_saved_state)
    dw.send_activeban = daemon_send
    try:
        recovered_flush = dw.flush_bridge_outbox(conn)
    finally:
        dw.send_activeban = orig_send
    check("R99-1 recovered daemon accepts same report_id",
          recovered_flush == (1, 0) and outbox_rows() == []
          and not daemon._halted
          and "AA:BB:CC:DD:EE:01" in daemon.state.data["bans"])

# --------------------------------------------------------- R103
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE queries (timestamp REAL, domain TEXT, "
           "client TEXT, reply_type INTEGER)")
db.executemany("INSERT INTO queries VALUES (?, ?, ?, ?)", [
    (START + 60, "known.example", IP1, 1),
    (START + 120, None, IP1, 1),
    (START + 180, "", IP1, 2),
])
out = pc.domain_domains(db, [[IP1, START, END]])
check("collector reports unnamed_total explicitly",
      out["domains"] == [["known.example", 1, 0]]
      and out["total"] == 3 and out["unnamed_total"] == 2
      and out["distinct_domains"] == 1)


def fetch_with(response, nodes=("n1",)):
    def fetch(node, segs):
        if isinstance(response, dict) and node in response \
                and callable(response[node]):
            return response[node]()
        return response
    return dw.fetch_night_evidence(
        conn, IDENT, NOW, START, END, fetch=fetch,
        nodes=list(nodes), timeout=5)


# Matching total but one unnamed query: not complete.
recent = fetch_with({
    "domains": [["known.example", 1, 0]], "total": 2, "nx_total": 0,
    "reply_types": {"1": 2}, "distinct_domains": 1,
    "truncated": False, "unnamed_total": 1})
dq = recent["domain_query"]
check("unnamed queries: total matches yet breakdown incomplete",
      recent["unnamed_queries"] == 1 and dq["unnamed_queries"] == 1
      and dq["query_complete"] is False
      and dq["count_match"] is True and dq["count_delta"] == 0
      and recent["unique_domains_exact"] is False
      and recent["omitted_queries"] == 1
      and recent["domain_classes"]["unknown"]["queries"] == 1)

# Same shape from a collector without unnamed_total: derived.
recent = fetch_with({
    "domains": [["known.example", 1, 0]], "total": 2, "nx_total": 0,
    "reply_types": {"1": 2}, "distinct_domains": 1,
    "truncated": False})
check("missing unnamed_total is derived when consistent",
      recent["unnamed_queries"] == 1
      and recent["domain_query"]["query_complete"] is False
      and recent["domain_query"]["count_match"] is True)

# Excess total: inconsistency, not a lower bound.
recent = fetch_with({
    "domains": [["known.example", 5, 0]], "total": 5, "nx_total": 0,
    "reply_types": {"1": 5}, "distinct_domains": 1,
    "truncated": False, "unnamed_total": 0})
dq = recent["domain_query"]
check("excess total is count mismatch with positive delta",
      dq["query_complete"] is True and dq["count_match"] is False
      and dq["count_delta"] == 3 and recent["unnamed_queries"] == 0)

# Partial node failure with unnamed on the answering node.
recent = fetch_with(
    {"n1": lambda: {
        "domains": [["known.example", 1, 0]], "total": 2,
        "nx_total": 0, "reply_types": {"1": 2},
        "distinct_domains": 1, "truncated": False,
        "unnamed_total": 1},
     "n2": lambda: (_ for _ in ()).throw(RuntimeError("ssh failed"))},
    nodes=("n1", "n2"))
dq = recent["domain_query"]
check("partial nodes: unnamed kept, consistency unknown",
      dq["nodes_succeeded"] == 1 and dq["query_complete"] is False
      and dq["count_match"] is None
      and recent["unnamed_queries"] == 1
      and recent["unique_domains_exact"] is False
      and recent["reply_types_complete"] is False)

# Inconsistent unnamed count: malformed, missing count unknown.
recent = fetch_with({
    "domains": [["known.example", 1, 0]], "total": 2, "nx_total": 0,
    "reply_types": {"1": 2}, "distinct_domains": 1,
    "truncated": False, "unnamed_total": 5})
dq = recent["domain_query"]
check("inconsistent unnamed_total is malformed and unknown",
      dq["malformed"] is True and dq["query_complete"] is False
      and dq["count_match"] is None
      and recent["unnamed_queries"] is None)

# Prompt must not call mismatch a lower bound.
prompt = Path(LL, "prompts",
              "activeban-verify-drift2alert.md").read_text(
                  encoding="utf-8")
check("prompt explains unnamed and excess/inconsistency",
      "unnamed_queries" in prompt
      and "not automatically a lower" in prompt
      and "MORE queries than detection" in prompt
      and "otherwise\n  it is a lower bound" not in prompt)

passed = sum(1 for _n, ok in results if ok)
print("%d/%d passed" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
