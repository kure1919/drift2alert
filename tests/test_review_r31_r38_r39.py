#!/usr/bin/env python3
"""Review fixes R31 / R38 / R39 acceptance tests.

R31: the SSH remote command must survive OpenSSH joining its argv
     with spaces and the remote shell re-interpreting the result.
     Simulated faithfully: the fake ssh joins everything after the
     host with spaces and runs it through a real `sh -c`, with stub
     `python3`/`sudo` executables that report the argv they received
     and the stdin they were fed. The --nx-segments JSON (multiple
     IPs, multiple segments) and a DB path with spaces/quotes must
     arrive byte-for-byte, and the collector script must still be
     transferred over stdin.
R38: retrieval success (query_complete) and aggregation consistency
     (nx_count_match against the comparable detection NX count) are
     recorded separately; all-nodes-answering with a mismatched
     total is explicit and distinguishable from an exact match, and
     a partial result never claims a match.
R39: one detection run's extra NX queries share a total time
     budget; with many devices and all nodes failing slowly, the
     wait does not grow with the device count and every REPORT is
     still queued (budget-exhausted devices with the prior evidence).
"""
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

TMP = tempfile.mkdtemp()
cfg = {
    "nodes": ["n1", "n2"],
    "state_path": os.path.join(TMP, "state.db"),
    "arp_learn": False,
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


dw = load("drift2alert")

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("PASS" if cond else "FAIL", name))


HOUR = 3600
DAY = 86400
NOW = 1_800_000_000 - (1_800_000_000 % HOUR)
IDENT = "mac:aa:bb:cc:dd:ee:01"
IP1 = "192.168.10.51"
IP2 = "fd00::51"

# --------------------------------------------------------------- R31
# Stub executables for the "remote" side. python3 reports argv+stdin;
# sudo just execs its arguments (skipping -n).
stub_dir = os.path.join(TMP, "stubbin")
os.makedirs(stub_dir)
with open(os.path.join(stub_dir, "python3"), "w") as f:
    # Absolute interpreter path: `env python3` would find this stub
    # itself first on the PATH we hand to the fake remote shell.
    f.write("#!%s\n" % sys.executable
            + "import hashlib, json, sys\n"
            "data = sys.stdin.buffer.read()\n"
            "print(json.dumps({'argv': sys.argv[1:],\n"
            "                  'stdin_sha256': hashlib.sha256(data).hexdigest(),\n"
            "                  'stdin_len': len(data)}))\n")
with open(os.path.join(stub_dir, "sudo"), "w") as f:
    f.write("#!/bin/sh\n"
            "while [ \"$1\" = \"-n\" ]; do shift; done\n"
            "exec \"$@\"\n")
for name in ("python3", "sudo"):
    p = os.path.join(stub_dir, name)
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)

with open(dw.COLLECTOR, "rb") as f:
    collector_src = f.read()
collector_sha = hashlib.sha256(collector_src).hexdigest()

seen_cmds = []


def fake_ssh_run(cmd, input=None, capture_output=None, timeout=None):
    """Emulate OpenSSH + remote shell: everything after the host is
    joined with spaces and handed to the remote user's shell."""
    seen_cmds.append(list(cmd))
    host_idx = next(i for i, a in enumerate(cmd) if "@" in a)
    remote_string = " ".join(cmd[host_idx + 1:])
    env = dict(os.environ)
    env["PATH"] = stub_dir + os.pathsep + env["PATH"]
    return subprocess.run(["sh", "-c", remote_string], input=input,
                          capture_output=True, timeout=timeout, env=env)


orig_subprocess = dw.subprocess
orig_ftl_db = dw.CONFIG["ftl_db"]
orig_sudo = dw.CONFIG["use_sudo"]
dw.subprocess = SimpleNamespace(run=fake_ssh_run)
try:
    segments = [[IP1, NOW - DAY, NOW - DAY + HOUR],
                [IP1, NOW - 2 * HOUR, NOW],
                [IP2, NOW - HOUR, NOW],
                ["fd00::52", NOW - 3 * HOUR, NOW - 2 * HOUR]]
    out = dw.collect_nx("n1", segments, 5)
    check("R31: multi-IP multi-segment JSON survives remote shell intact",
          out["argv"] == ["-", "--db", orig_ftl_db, "--nx-segments",
                          json.dumps(segments)]
          and json.loads(out["argv"][4]) == segments)
    check("R31: collector script still transferred over stdin",
          out["stdin_sha256"] == collector_sha
          and out["stdin_len"] == len(collector_src))

    # Shell metacharacters in an argument must stay inert data.
    marker = os.path.join(TMP, "pwned")
    evil = [["a'b $(touch %s) `touch %s`" % (marker, marker),
             NOW - HOUR, NOW]]
    out = dw.collect_nx("n1", evil, 5)
    check("R31: quotes/$(...) in JSON are data, not shell syntax",
          json.loads(out["argv"][4]) == evil
          and not os.path.exists(marker))

    # Normal collection path: a DB path with spaces and a quote.
    weird_db = "/tmp/my db's/ftl db.db"
    dw.CONFIG["ftl_db"] = weird_db
    out = dw.collect("n1", NOW - DAY, NOW)
    check("R31: normal collect argv survives remote shell (spaced DB path)",
          out["argv"] == ["-", "--db", weird_db,
                          "--start", str(NOW - DAY), "--end", str(NOW)]
          and out["stdin_sha256"] == collector_sha)

    # sudo prefix goes through the same quoting.
    dw.CONFIG["use_sudo"] = True
    out = dw.collect_nx("n1", segments, 5)
    check("R31: sudo-prefixed remote command also intact",
          json.loads(out["argv"][4]) == segments
          and out["argv"][2] == weird_db)
finally:
    dw.subprocess = orig_subprocess
    dw.CONFIG["ftl_db"] = orig_ftl_db
    dw.CONFIG["use_sudo"] = orig_sudo

check("R31: remote command is a single quoted string after the host",
      all(len([a for a in cmd if "@" in a]) == 1
          and cmd[-1].startswith(("python3", "sudo"))
          and cmd.index(cmd[-1]) == len(cmd) - 1
          for cmd in seen_cmds))

# --------------------------------------------------------------- R38
conn = dw._open_state()
conn.execute("INSERT INTO id_clients VALUES (?, ?)",
             (IDENT, NOW - 30 * DAY))
conn.executemany("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)", [
    (IP1, NOW - 2 * HOUR, IDENT, 25, 20),
    (IP1, NOW - HOUR, IDENT, 15, 7),
    (IP2, NOW - HOUR, IDENT, 10, 5),
    # Outside the window / other identity: not part of detection_nx.
    (IP1, NOW - DAY - HOUR, IDENT, 99, 99),
    (IP1, NOW - 3 * HOUR, "mac:aa:bb:cc:dd:ee:02", 99, 99),
])
conn.commit()
DETECTION_NX = 32  # 20 + 7 + 5, same rows that build the segments

captured_segments = []


def fetch_mismatch(node, segments):
    captured_segments.append(segments)
    return {"nx_domains": [["x.example", 10], ["y.example", 3]],
            "nx_total": 13, "truncated": False}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_mismatch,
                          nodes=["n1", "n2"], timeout=5)
q = ev["nx_query"]
check("R38: all nodes answer but total mismatches -> explicit, not complete",
      q["query_complete"] is True
      and q["nodes_succeeded"] == 2
      and q["detection_nx"] == DETECTION_NX
      and q["nx_total"] == 26
      and q["nx_count_delta"] == -6
      and q["nx_count_match"] is False
      and ev["top_nx_domains"][0] == {"domain": "x.example", "nx": 20})
check("R38: segments are the detection attribution (same window/clients)",
      captured_segments[0] == [[IP1, NOW - 2 * HOUR, NOW],
                               [IP2, NOW - HOUR, NOW]]
      and q["attributed_clients"] == 2)


def fetch_exact(node, segments):
    return {"nx_domains": [["x.example", 16]],
            "nx_total": 16, "truncated": False}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_exact,
                          nodes=["n1", "n2"], timeout=5)
q = ev["nx_query"]
check("R38: exact match is distinguishable from mismatch",
      q["query_complete"] is True and q["nx_count_match"] is True
      and q["nx_total"] == DETECTION_NX and q["nx_count_delta"] == 0)


def fetch_partial_exact(node, segments):
    if node == "n2":
        raise RuntimeError("node down")
    return {"nx_domains": [["x.example", DETECTION_NX]],
            "nx_total": DETECTION_NX, "truncated": False}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_partial_exact,
                          nodes=["n1", "n2"], timeout=5)
q = ev["nx_query"]
check("R38: partial sum equalling detection never claims a match",
      q["query_complete"] is False and q["nx_count_match"] is None
      and q["nx_total"] == DETECTION_NX and q["nx_count_delta"] == 0)


def fetch_truncated(node, segments):
    # Listed domains sum to 5; collector nx_total is pre-truncation.
    return {"nx_domains": [["x.example", 5]],
            "nx_total": DETECTION_NX, "truncated": True}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_truncated,
                          nodes=["n1"], timeout=5)
q = ev["nx_query"]
check("R38: truncated uses collector nx_total, match stays unknown",
      q["query_complete"] is False and q["truncated"] is True
      and q["nx_total"] == DETECTION_NX and q["nx_count_match"] is None)


def fetch_fail(node, segments):
    raise RuntimeError("node down")


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_fail,
                          nodes=["n1", "n2"], timeout=5)
q = ev["nx_query"]
check("R38: total failure records detection_nx, no fabricated total",
      "top_nx_domains" not in ev
      and q["detection_nx"] == DETECTION_NX
      and q["nx_total"] is None and q["nx_count_delta"] is None
      and q["nx_count_match"] is None)

# Full event path: counts.nx and detection_nx are the comparable pair.
orig_collect_nx = dw.collect_nx
dw.collect_nx = lambda node, segments, timeout: {
    "nx_domains": [["x.example", 10], ["y.example", 3]],
    "nx_total": 13, "truncated": False}
try:
    event = dw.build_activeban_event(conn, IDENT, "NX_SPIKE", NOW)
finally:
    dw.collect_nx = orig_collect_nx
recent = event["evidence"]["recent"]
check("R38: event carries mismatch beside the detection count",
      recent["counts"]["nx"] == DETECTION_NX
      and recent["nx_query"]["detection_nx"] == DETECTION_NX
      and recent["nx_query"]["nx_count_match"] is False
      and recent["nx_query"]["query_complete"] is True)

with open(os.path.join(LL, "prompts",
                       "activeban-verify-drift2alert.md")) as f:
    prompt = f.read()
check("R38: detector prompt forbids treating inconsistent material "
      "as complete",
      "nx_count_match" in prompt and "budget_exhausted" in prompt
      and "do not treat it as complete" in prompt
      and "never be treated as complete" in prompt)

# --------------------------------------------------------------- R39
check("R39: total budget config has a default and honours override",
      dw.CONFIG["activeban"]["nx_evidence_total_timeout_seconds"] == 60
      and dw._activeban_config(
          {"nx_evidence_total_timeout_seconds": 7}
      )["nx_evidence_total_timeout_seconds"] == 7)

calls = []


def fetch_never(node, segments):
    calls.append(node)
    return {"nx_domains": [], "nx_total": 0, "truncated": False}


ev = dw.fetch_nx_evidence(conn, IDENT, NOW, fetch=fetch_never,
                          nodes=["n1", "n2"], timeout=5,
                          deadline=time.monotonic() - 1)
check("R39: expired deadline skips the query entirely",
      calls == [] and ev["nx_query"]["budget_exhausted"] is True
      and ev["nx_query"]["nodes_queried"] == 0
      and "top_nx_domains" not in ev)

# Many devices, every node failing slowly: without a total budget
# this is devices x per-device timeout of serial waiting.
idents = []
for i in range(8):
    ident = "mac:aa:bb:cc:dd:ee:%02x" % (0x10 + i)
    idents.append(ident)
    conn.execute("INSERT INTO id_clients VALUES (?, ?)",
                 (ident, NOW - 30 * DAY))
    conn.execute("INSERT INTO id_hourly VALUES (?, ?, ?, ?, ?)",
                 ("192.168.10.%d" % (60 + i), NOW - HOUR, ident, 40, 30))
conn.commit()
findings = [(ident, "NX_SPIKE", ["k"], "text") for ident in idents]


def collect_slow_fail(node, segments, timeout):
    time.sleep(1.2)
    raise RuntimeError("node down")


dw.collect_nx = collect_slow_fail
try:
    t0 = time.monotonic()
    queued = dw.queue_bridge_events(
        conn, findings, NOW, nx_total_timeout_seconds=0.5)
    elapsed = time.monotonic() - t0
finally:
    dw.collect_nx = orig_collect_nx
rows = conn.execute(
    "SELECT event FROM bridge_outbox ORDER BY id").fetchall()
events = [json.loads(r[0]) for r in rows]
check("R39: wait is bounded by the total budget, not device count",
      elapsed < 1.5)
check("R39: every REPORT is still queued under total node failure",
      queued == len(idents) and len(events) == len(idents)
      and all(e["trigger"] == "behavior" for e in events)
      and all(e["evidence"]["recent"]["counts"]["nx"] == 30
              for e in events))
check("R39: budget-exhausted devices carry prior evidence, marked so",
      all(e["evidence"]["recent"]["nx_query"]["budget_exhausted"]
          is True for e in events)
      and all("top_nx_domains" not in e["evidence"]["recent"]
              for e in events)
      and all(e["evidence"]["recent"]["nx_query"]["nodes_queried"] == 0
              for e in events[1:]))
conn.execute("DELETE FROM bridge_outbox")
conn.commit()

# Within budget, every device still gets its extra evidence.
dw.collect_nx = lambda node, segments, timeout: {
    "nx_domains": [["x.example", 15]], "nx_total": 15,
    "truncated": False}
try:
    queued = dw.queue_bridge_events(
        conn, findings, NOW, nx_total_timeout_seconds=30)
finally:
    dw.collect_nx = orig_collect_nx
rows = conn.execute(
    "SELECT event FROM bridge_outbox ORDER BY id").fetchall()
events = [json.loads(r[0]) for r in rows]
check("R39: within budget all devices get NX evidence, none exhausted",
      queued == len(idents) and len(events) == len(idents)
      and all(e["evidence"]["recent"]["top_nx_domains"]
              == [{"domain": "x.example", "nx": 30}] for e in events)
      and all(e["evidence"]["recent"]["nx_query"]["budget_exhausted"]
              is False for e in events)
      and all(e["evidence"]["recent"]["nx_query"]["nx_count_match"]
              is True for e in events))
conn.execute("DELETE FROM bridge_outbox")
conn.commit()

passed = sum(1 for _n, ok in results if ok)
print("%d/%d passed" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
