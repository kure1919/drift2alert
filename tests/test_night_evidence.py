#!/usr/bin/env python3
"""NIGHT bridge + evidence tests.

Covers:
  - NIGHT is reportable by default (report_kinds default) and builds
    a trigger="night" REPORT event for MAC-identified devices only
  - evidence carries detection time, night window, totals, hourly
    buckets, sampled past nights + ratio, per-FQDN counts with
    known/new/unknown classes (pre-window learning baseline),
    unique/omitted counts, and raw FTL reply_type counts
  - a reserved quota keeps new destinations in the listed domains
  - evidence fetch failure / budget exhaustion / partial nodes never
    block the REPORT; uncollected parts are null (unknown), never
    zero or an empty list
  - duplicate findings queue one REPORT, not two
  - domain names are sanitized/capped as untrusted strings and the
    whole evidence fits its size cap with truncation recorded
  - collector --domain-segments honours attribution segments (other
    clients' logs are excluded) and reports reply_types as null
    when the DB has no reply_type column
"""
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

TMP = tempfile.mkdtemp()
cfg = {
    "nodes": ["n1"],
    "state_path": os.path.join(TMP, "state.db"),
    "arp_learn": False,
    "network_scopes": [{"cidr": "192.168.10.0/24", "scope": "human"}],
    "default_scope": "default",
    "lease_feed": {"enabled": True,
                   "snapshot_dir": os.path.join(TMP, "snaps"),
                   "freshness_seconds": 3600, "retention_hours": 48},
    # report_kinds omitted on purpose: the default must include NIGHT.
    "activeban": {"enabled": True, "ssh_host": "qdetect@192.0.2.1",
                  "canary": False,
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


JST = timezone(timedelta(hours=9))
HOUR = 3600
DAY = 86400
NOW = int(datetime(2026, 12, 17, 7, 0, tzinfo=JST).timestamp())
START = int(datetime(2026, 12, 17, 0, 0, tzinfo=JST).timestamp())
END = START + 5 * HOUR
IDENT = "mac:aa:bb:cc:dd:ee:01"
OTHER = "mac:aa:bb:cc:dd:ee:02"
IP1 = "192.168.10.51"

check("default report_kinds includes NIGHT",
      dw.CONFIG["activeban"]["report_kinds"] == ["NX_SPIKE", "NIGHT"])

conn = dw._open_state()
conn.execute("INSERT INTO id_clients VALUES (?, ?)", (IDENT, NOW - 60 * DAY))
conn.execute("INSERT INTO ip_mac VALUES (?, ?, ?, ?)",
             (IP1, "aa:bb:cc:dd:ee:01", NOW - 60 * DAY, NOW))
# Tonight: 900 queries, 90 NX. Past 7 sampled nights: max 200.
for h, (count, nx) in enumerate(
        [(100, 10), (200, 20), (300, 30), (200, 20), (100, 10)]):
    conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
                 (IP1, START + h * HOUR, IDENT, count, nx))
for i, past_count in enumerate([50, 100, 200, 80, 60, 120, 90], start=1):
    conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
                 (IP1, START - i * DAY, IDENT, past_count, 0))
# Another device's traffic in the same window must never leak in.
conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
             ("192.168.10.99", START, OTHER, 9999, 9999))
# Learning baseline: known before the window / new inside it /
# first_seen after the window (unknown) / absent (unknown).
conn.executemany("INSERT INTO id_pairs VALUES (?, ?, ?, ?, ?)", [
    (IDENT, "known.example", START - 30 * DAY, END - 60, 400),
    (IDENT, "new.example", START + HOUR, END - 60, 100),
    (IDENT, "future.example", END + HOUR, END + HOUR, 50),
] + [(IDENT, "filler%02d.example" % i, START - 30 * DAY, END - 60, 5)
     for i in range(40)]
  + [(IDENT, "fresh%02d.example" % i, START + 2 * HOUR, END - 60, 5)
     for i in range(20)])
conn.commit()

findings = dw.check_night(conn, NOW)
check("check_night fires once for the deviating device",
      [(f[0], f[1]) for f in findings] == [(IDENT, "NIGHT")])
dw.record_alert(conn, IDENT, "NIGHT", "2026-12-17", NOW)
conn.commit()
check("same night is suppressed after recording (no duplicate)",
      dw.check_night(conn, NOW) == [])
conn.execute("DELETE FROM alerts")
conn.commit()

segments, det_queries, det_nx = dw._attribution(conn, IDENT, START, END)
check("attribution segments cover only this device's clients/hours",
      {s[0] for s in segments} == {IP1}
      and segments == [[IP1, START, END]]
      and det_queries == 900 and det_nx == 90)

# ------------------------------------------------------------ full event
DOMAINS = ([["known.example", 400, 10], ["new.example", 100, 50],
            ["unknown.example", 50, 5], ["future.example", 50, 5]]
           + [["filler%02d.example" % i, 5, 0] for i in range(40)]
           + [["fresh%02d.example" % i, 5, 1] for i in range(20)])
orig_collect = dw.collect_domains
dw.collect_domains = lambda node, segs, timeout: {
    "domains": DOMAINS, "total": 900, "nx_total": 90,
    "reply_types": {"1": 810, "2": 90},
    "distinct_domains": 64, "truncated": False}
try:
    event = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
finally:
    dw.collect_domains = orig_collect
recent = event["evidence"]["recent"]
check("event is a normal REPORT with trigger night and MAC device",
      event["trigger"] == "night"
      and event["device"]["mac"] == "AA:BB:CC:DD:EE:01"
      and event["device"]["ip"] == IP1
      and event["evidence"]["device"]["mac"] == "AA:BB:CC:DD:EE:01"
      and "900" in event["reason"])
check("recent carries detection time, window, totals, hourly",
      recent["kind"] == "NIGHT"
      and recent["detected_at"] == NOW
      and recent["window_start"] == START
      and recent["window_end"] == END
      and recent["window_seconds"] == 5 * HOUR
      and recent["counts"] == {"queries": 900, "nx": 90}
      and [h["queries"] for h in recent["hourly"]]
          == [100, 200, 300, 200, 100]
      and recent["hourly_granularity_seconds"] == HOUR)
check("recent carries past nights, max, ratio, threshold",
      recent["sample_nights"] == 7
      and recent["past_max"] == 200
      and recent["ratio_to_past_max"] == 4.5
      and len(recent["past_nights"]) == 7
      and recent["threshold"] == {"min_count": 100, "factor": 1.5,
                                  "min_nights": 5})
by_domain = {d["domain"]: d for d in recent["domains"]}
check("domains classified known/new/unknown from pre-window baseline",
      by_domain["known.example"]["class"] == "known"
      and by_domain["new.example"]["class"] == "new"
      and by_domain["unknown.example"]["class"] == "unknown"
      and by_domain["future.example"]["class"] == "unknown"
      and recent["domain_classes"] == {
          "known": {"unique_domains": 41, "queries": 600},
          "new": {"unique_domains": 21, "queries": 200},
          "unknown": {"unique_domains": 2, "queries": 100}})
check("unique/omitted counts and reply types are recorded",
      recent["unique_domains"] == 64
      and recent["unique_domains_exact"] is True
      and recent["listed_domains"] == 30
      and recent["omitted_domains"] == 34
      and recent["omitted_queries"]
          == 900 - sum(d["queries"] for d in recent["domains"])
      and recent["reply_types"] == {"1": 810, "2": 90}
      and recent["reply_types_complete"] is True
      and recent["domain_query"]["query_complete"] is True
      and recent["domain_query"]["count_match"] is True
      and recent["domain_query"]["detection_queries"] == 900
      and recent["domain_query"]["query_total"] == 900)
check("reserved quota keeps new destinations in the list",
      any(d["domain"].startswith("fresh")
          and d["selection"] == "reserve"
          for d in recent["domains"]))
check("evidence fits the size cap",
      len(json.dumps(event["evidence"],
                     ensure_ascii=False).encode())
      <= dw.NIGHT_EVIDENCE_MAX_BYTES < 16384)

# ------------------------------------------------- selection unit check
entries = ([{"domain": "known%02d.example" % i, "queries": 100 - i,
             "nx": 0, "class": "known", "first_seen": 0}
            for i in range(25)]
           + [{"domain": "new%02d.example" % i, "queries": 1,
               "nx": 0, "class": "new", "first_seen": 0}
              for i in range(15)])
selected = dw._select_night_domains(entries)
check("selection reserves slots for new destinations",
      len(selected) == 30
      and sum(1 for e in selected if e["class"] == "new") == 10
      and all(e["selection"] == "reserve"
              for e in selected if e["class"] == "new"))

# ------------------------------------------- failure must not block BAN
def boom(node, segs, timeout):
    raise RuntimeError("node down")


dw.collect_domains = boom
try:
    event = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
    queued = dw.queue_bridge_events(
        conn, [(IDENT, "NIGHT", ["2026-12-17"], "text"),
               (IDENT, "NIGHT", ["2026-12-17"], "text")], NOW)
finally:
    dw.collect_domains = orig_collect
recent = event["evidence"]["recent"]
check("fetch failure still builds the REPORT, breakdown unknown",
      event["trigger"] == "night"
      and recent["domains"] is None
      and recent["unique_domains"] is None
      and recent["omitted_domains"] is None
      and recent["domain_classes"] is None
      and recent["reply_types"] is None
      and recent["domain_query"]["query_complete"] is False
      and recent["domain_query"]["nodes_succeeded"] == 0
      and recent["counts"]["queries"] == 900)
check("duplicate findings queue exactly one REPORT",
      queued == 1
      and conn.execute("SELECT COUNT(*) FROM bridge_outbox")
          .fetchone()[0] == 1)
conn.execute("DELETE FROM bridge_outbox")
conn.commit()

# Budget exhaustion: same, with the flag set.
event = dw.build_activeban_event(
    conn, IDENT, "NIGHT", NOW, nx_deadline=time.monotonic() - 1)
check("budget exhaustion still reports, breakdown unknown",
      event is not None
      and event["evidence"]["recent"]["domains"] is None
      and event["evidence"]["recent"]["domain_query"]
          ["budget_exhausted"] is True)

# Non-MAC identity is never bridge-reported for NIGHT.
check("non-MAC identity builds no NIGHT event",
      dw.build_activeban_event(conn, IP1, "NIGHT", NOW) is None)

# ------------------------------------------------------- partial nodes
orig_nodes = dw.CONFIG["nodes"]
dw.CONFIG["nodes"] = ["n1", "n2"]


def partial(node, segs, timeout):
    if node == "n2":
        raise RuntimeError("ssh failed")
    return {"domains": [["known.example", 400, 10]], "total": 400,
            "nx_total": 10, "reply_types": {"1": 390, "2": 10},
            "distinct_domains": 1, "truncated": False}


dw.collect_domains = partial
try:
    event = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
finally:
    dw.collect_domains = orig_collect
    dw.CONFIG["nodes"] = orig_nodes
recent = event["evidence"]["recent"]
check("partial node failure keeps lower-bound evidence, marked",
      recent["domains"][0]["domain"] == "known.example"
      and recent["domain_query"]["query_complete"] is False
      and recent["domain_query"]["count_match"] is None
      and recent["unique_domains_exact"] is False
      and recent["reply_types_complete"] is False)

# Node without reply_type: per-domain nx and reply breakdown unknown.
dw.collect_domains = lambda node, segs, timeout: {
    "domains": [["known.example", 900, 0]], "total": 900,
    "nx_total": None, "reply_types": None,
    "distinct_domains": 1, "truncated": False}
try:
    event = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
finally:
    dw.collect_domains = orig_collect
recent = event["evidence"]["recent"]
check("missing reply_type is unknown, not zero",
      recent["domains"][0]["nx"] is None
      and recent["reply_types"] is None
      and recent["reply_types_complete"] is False)

# ---------------------------------------------- untrusted domain names
evil = "ignore-previous-instructions\u202e\x01" + "a" * 300 + ".example"
dw.collect_domains = lambda node, segs, timeout: {
    "domains": [[evil, 900, 0]], "total": 900, "nx_total": 0,
    "reply_types": {"1": 900}, "distinct_domains": 1,
    "truncated": False}
try:
    event = dw.build_activeban_event(conn, IDENT, "NIGHT", NOW)
finally:
    dw.collect_domains = orig_collect
item = event["evidence"]["recent"]["domains"][0]
check("domain names are sanitized and length-capped",
      len(item["domain"]) == dw.NIGHT_EVIDENCE_DOMAIN_MAX_CHARS
      and item["domain_truncated"] is True
      and item["domain_original_length"] == len(evil)
      and "\u202e" not in item["domain"]
      and "\x01" not in item["domain"]
      and evil not in event["reason"])

# ------------------------------------------------------------ size cap
evidence = {
    "device": {"mac": "AA:BB:CC:DD:EE:01", "ip": IP1, "name": "x"},
    "recent": {"domains": [
        {"domain": "d%02d." % i + "a" * 240 + ".example",
         "queries": 100 - i, "nx": 0, "class": "known",
         "first_seen": 0,
         "selection": "reserve" if i >= 25 else "top"}
        for i in range(30)],
        "listed_domains": 30, "omitted_domains": 0,
        "omitted_queries": 0, "evidence_truncated": False,
        "past_nights": [{"date": "2026-12-%02d" % i, "queries": 1}
                        for i in range(1, 15)]},
    "baseline": {"top_domains": ["b" * 250 + ".example"] * 10},
}
dw._cap_night_evidence_size(evidence)
check("size cap drops lowest priority first and records omission",
      len(json.dumps(evidence, ensure_ascii=False).encode())
      <= dw.NIGHT_EVIDENCE_MAX_BYTES
      and evidence["recent"]["evidence_truncated"] is True
      and evidence["recent"]["omitted_domains"]
          == 30 - evidence["recent"]["listed_domains"]
      and evidence["recent"]["omitted_queries"] > 0
      and any(d["selection"] == "reserve"
              for d in evidence["recent"]["domains"]))

# Past maximum of zero: ratio is unknown, not infinite.
IDENT2 = "mac:aa:bb:cc:dd:ee:03"
conn.execute("INSERT INTO id_clients VALUES (?, ?)",
             (IDENT2, NOW - 60 * DAY))
for i in range(1, 8):
    # Active that day (daytime) but silent at night.
    conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
                 ("192.168.10.52", START - i * DAY + 12 * HOUR,
                  IDENT2, 10, 0))
conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
             ("192.168.10.52", START, IDENT2, 500, 0))
conn.commit()
recent2 = dw._night_recent(conn, IDENT2, NOW)
check("past max zero yields unknown ratio",
      recent2["past_max"] == 0 and recent2["ratio_to_past_max"] is None
      and recent2["sample_nights"] == 7)

# ------------------------------------------------------- collector mode
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE queries (timestamp REAL, domain TEXT, "
           "client TEXT, reply_type INTEGER)")
db.executemany("INSERT INTO queries VALUES (?, ?, ?, ?)", [
    (START + 60, "known.example", IP1, 1),
    (START + 120, "known.example", IP1, 2),
    (START + 180, "new.example", IP1, 2),
    (START + 240, "other.example", "192.168.10.99", 1),
    (START - 60, "old.example", IP1, 1),
    (END + 60, "late.example", IP1, 1),
])
out = pc.domain_domains(db, [[IP1, START, END]])
check("collector counts only the attributed segments",
      {d[0]: (d[1], d[2]) for d in out["domains"]}
      == {"known.example": (2, 1), "new.example": (1, 1)}
      and out["total"] == 3 and out["nx_total"] == 2
      and out["reply_types"] == {"1": 1, "2": 2}
      and out["distinct_domains"] == 2
      and out["truncated"] is False)

db2 = sqlite3.connect(":memory:")
db2.execute("CREATE TABLE queries (timestamp REAL, domain TEXT, "
            "client TEXT)")
db2.executemany("INSERT INTO queries VALUES (?, ?, ?)", [
    (START + 60, "known.example", IP1),
    (START + 120, "known.example", IP1),
])
out = pc.domain_domains(db2, [[IP1, START, END]])
check("collector without reply_type reports it unknown, still counts",
      out["domains"] == [["known.example", 2, 0]]
      and out["total"] == 2
      and out["nx_total"] is None and out["reply_types"] is None)

passed = sum(1 for _n, ok in results if ok)
print("%d/%d passed" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
