#!/usr/bin/env python3
"""Canary duplicate-report dedupe (2026-12-06).

One canary probe used to be reported up to three times: fastlane
(5-min) once and the main lane (30-min, 1-hour lookback, 10-minute
suppression) up to twice. Because the canary TTL is 300 s, the main
lane's re-report landed after expiry and re-fired as a fresh ban
(duplicate Talk notification + LLM verification). The fix dedupes by
query identity (MAC + domain + last_seen) through the shared alerts
table, so whichever lane reports first suppresses the other, while a
deliberate re-probe (new last_seen) still reports.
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
    "lease_feed": {"enabled": False},
    "activeban": {"enabled": True, "ssh_host": "qdetect@192.0.2.1",
                  "report_kinds": ["NX_SPIKE"],
                  "canary": True, "ttl_seconds": 21600,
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
fl = load("fastlane")

results = []


def check(name, cond):
    results.append((name, bool(cond)))
    print("%s %s" % ("ok  " if cond else "FAIL", name))


DOM = "canary.activeban.invalid"
MAC_UP = "1C:BF:CE:81:7B:EB"
MAC_LO = MAC_UP.lower()
T0 = 1_800_000_000

conn = sqlite3.connect(cfg["state_path"])
conn.executescript(dw.SCHEMA)
conn.commit()

# ------------------------------------------------------------ key shape
check("key: identity form and bare MAC normalize to the same key",
      dw.canary_alert_key("mac:" + MAC_UP, DOM, T0)
      == dw.canary_alert_key(MAC_LO, DOM, T0)
      == ("mac:" + MAC_LO, "%s@%d" % (DOM, T0)))
check("key: non-MAC identity passes through unchanged",
      dw.canary_alert_key("192.168.50.99", DOM, T0)[0]
      == "192.168.50.99")
check("key: different last_seen is a different query",
      dw.canary_alert_key(MAC_LO, DOM, T0)
      != dw.canary_alert_key(MAC_LO, DOM, T0 + 60))

# ------------------------------------------- main lane: same query once
conn.execute(
    "INSERT INTO id_pairs (identity, domain, first_seen, last_seen,"
    " recent_count) VALUES (?, ?, ?, ?, ?)",
    ("mac:" + MAC_UP, DOM, T0, T0, 2))
conn.commit()

out = dw.check_canary(conn, T0 + 1200)
check("main: probe inside 1h lookback is reported",
      len(out) == 1 and out[0][3] == T0)

# Simulate the queue path recording the alert.
client, akey = dw.canary_alert_key(out[0][0], out[0][1], out[0][3])
dw.record_alert(conn, client, "CANARY", akey, T0 + 1200)
conn.commit()

check("main: same query 30 min later is suppressed (regression:"
      " old 10-min suppression re-reported it)",
      dw.check_canary(conn, T0 + 1800) == [])

# Deliberate re-probe: last_seen moves, report again.
conn.execute("UPDATE id_pairs SET last_seen = ? WHERE identity = ?",
             (T0 + 2400, "mac:" + MAC_UP))
conn.commit()
out = dw.check_canary(conn, T0 + 2500)
check("main: re-probe with new last_seen reports again",
      len(out) == 1 and out[0][3] == T0 + 2400)

# --------------------------------------- cross-lane: fastlane -> main
conn.execute("UPDATE id_pairs SET last_seen = ? WHERE identity = ?",
             (T0 + 3000, "mac:" + MAC_UP))
conn.commit()
fl._record_canary(MAC_LO, DOM, T0 + 3000, T0 + 3050)
check("cross: fastlane's record suppresses the main lane",
      dw.check_canary(conn, T0 + 3600) == [])

# --------------------------------------- cross-lane: main -> fastlane
client, akey = dw.canary_alert_key("mac:" + MAC_UP, DOM, T0 + 4000)
dw.record_alert(conn, client, "CANARY", akey, T0 + 4050)
conn.commit()
check("cross: main lane's record suppresses fastlane",
      fl._canary_reported(MAC_LO, DOM, T0 + 4000, T0 + 4100))
check("cross: a different query is not suppressed",
      not fl._canary_reported(MAC_LO, DOM, T0 + 4300, T0 + 4400))

# --------------------------------------------- fastlane find_canary
pairs = {("192.168.50.160", DOM): (2, 0, T0 + 5000, T0 + 5005),
         ("192.168.50.160", "example.com"): (5, 0, T0, T0 + 5005)}
found = fl.find_canary(pairs, {}, {"192.168.50.160": MAC_LO},
                       T0 + 5100, resolver=None)
check("fastlane: find_canary carries last_seen, no time suppression",
      found == [(MAC_LO, "192.168.50.160", "", DOM, 2, T0 + 5005)]
      and fl.find_canary(pairs, {}, {"192.168.50.160": MAC_LO},
                         T0 + 5200, resolver=None) == found)

# --------------------------------------------- unreadable DB: report
# fastlane loads its own drift2alert instance, so mutate its CONFIG.
real_path = fl.dw.CONFIG["state_path"]
fl.dw.CONFIG["state_path"] = os.path.join(TMP, "does-not-exist.db")
try:
    check("fastlane: unreadable state DB means report anyway",
          not fl._canary_reported(MAC_LO, DOM, T0, T0 + 60))
finally:
    fl.dw.CONFIG["state_path"] = real_path

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
