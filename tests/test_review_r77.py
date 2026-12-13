#!/usr/bin/env python3
"""Review R77 regression tests: fractional observation timestamps.

Pi-hole FTL timestamps are REAL. The retired-bucket boundary must
keep the same precision: truncating retired_last_seen to int made a
cleaned observation at T+30.7 look newer than the retired boundary
T+30, resurrecting the bucket (and first_seen > last_seen via the
+1s clamp) once identification went stale.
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
        {"cidr": "192.168.20.0/24", "scope": "vlan20"},
    ],
    "default_scope": "default",
    "lease_feed": {"enabled": True, "snapshot_dir": SNAPDIR,
                   "freshness_seconds": 3600, "retention_hours": 48},
    "activeban": {"enabled": False},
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
T0 = 1_800_000_000
conn = dw._open_state()


def combined(pairs):
    return {"pairs": pairs, "hourly": {}, "client_info": {}}


def bucket(scope, ip):
    return conn.execute(
        "SELECT first_seen, last_seen, query_count, domain_summary "
        "FROM unresolved_buckets WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()


def retired(scope, ip):
    return conn.execute(
        "SELECT retired_last_seen FROM unresolved_retired "
        "WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()


def make_resolver(store=None):
    return R.Resolver(observations=[], store=store,
                      scope_map=dw.CONFIG["network_scopes"],
                      default_scope=dw.CONFIG["default_scope"])


def lease_store(name, ip, mac, fetched_at, freshness=100):
    store = R.SnapshotStore(os.path.join(TMP, name),
                            freshness_seconds=freshness,
                            retention_seconds=30 * DAY)
    store.ingest_text("%d %s %s host -\n" % (fetched_at + 7 * DAY, mac, ip),
                      fetched_at)
    return store


MAC_A = "aa:bb:cc:dd:ee:01"
empty_res = make_resolver()

# --- レビュー再現: 小数時刻の観測 -> 掃除 -> 鮮度切れ -> 再収集
IP1 = "192.168.20.226"
old_pairs = {(IP1, "wpad.lan"): (3, 0, T0 + 0.1, T0 + 30.7)}
dw.merge(conn, combined(old_pairs), {}, T0 + 30.7, resolver=empty_res)
conn.commit()
b = bucket("vlan20", IP1)
check("R77 fractional bucket created while unresolved",
      b is not None and abs(b[1] - (T0 + 30.7)) < 1e-6)
store1 = lease_store("s1", IP1, MAC_A, T0 + 60, freshness=100)
res1 = make_resolver(store=store1)
dw.merge(conn, combined({}), {}, T0 + 120, resolver=res1)
conn.commit()
check("R77 bucket cleaned by current identification",
      bucket("vlan20", IP1) is None)
r = retired("vlan20", IP1)
check("R77 retired last-seen keeps fractional part",
      r is not None and abs(r[0] - (T0 + 30.7)) < 1e-6)
check("R77 identification stale at replay time",
      res1.resolve_current(IP1, T0 + 161) is None)
dw.merge(conn, combined(old_pairs), {}, T0 + 161, resolver=res1)
conn.commit()
check("R77 fractional replay does not resurrect bucket",
      bucket("vlan20", IP1) is None)
findings = dw.check_unresolved_buckets(conn, T0 + 161)
check("R77 no UNRESOLVED_NEW finding from fractional replay",
      all(f[0] != "unresolved:vlan20:" + IP1 for f in findings))

# --- 再起動後も小数精度を維持
conn.close()
conn = dw._open_state()
r = retired("vlan20", IP1)
check("R77 retired precision survives restart",
      r is not None and abs(r[0] - (T0 + 30.7)) < 1e-6)
dw.merge(conn, combined(old_pairs), {}, T0 + 200, resolver=res1)
conn.commit()
check("R77 still no resurrection after restart",
      bucket("vlan20", IP1) is None)

# --- 同一秒内の新しい観測は正常に検知する
dw.merge(conn, combined({
    (IP1, "wpad.lan"): (3, 0, T0 + 0.1, T0 + 30.7),
    (IP1, "new.example.com"): (1, 0, T0 + 30.9, T0 + 30.9),
}), {}, T0 + 300, resolver=empty_res)
conn.commit()
b1 = bucket("vlan20", IP1)
check("R77 new observation within same second creates bucket",
      b1 is not None and abs(b1[1] - (T0 + 30.9)) < 1e-6)
check("R77 same-second bucket first_seen <= last_seen",
      b1 is not None and b1[0] <= b1[1])
check("R77 same-second bucket first_seen past retired boundary",
      b1 is not None and b1[0] > T0 + 30.7)

# --- 境界をまたぐ集約（小数）: first_seen <= last_seen
IP2 = "192.168.20.99"
dw.merge(conn, combined({
    (IP2, "span.example.com"): (2, 0, T0 + 0.1, T0 + 10.5)}),
    {}, T0 + 10.5, resolver=empty_res)
store2 = lease_store("s2", IP2, MAC_A, T0 + 20)
dw.merge(conn, combined({}), {}, T0 + 30,
         resolver=make_resolver(store=store2))
conn.commit()
check("R77 span setup retired with fraction",
      retired("vlan20", IP2) is not None
      and abs(retired("vlan20", IP2)[0] - (T0 + 10.5)) < 1e-6)
dw.merge(conn, combined({
    (IP2, "span.example.com"): (5, 0, T0 + 0.1, T0 + 10.6)}),
    {}, T0 + 500, resolver=empty_res)
conn.commit()
b2 = bucket("vlan20", IP2)
check("R77 fractional spanning aggregate creates bucket",
      b2 is not None and abs(b2[1] - (T0 + 10.6)) < 1e-6)
check("R77 spanning bucket first_seen <= last_seen",
      b2 is not None and b2[0] <= b2[1])
check("R77 spanning bucket first_seen past retired boundary",
      b2 is not None and b2[0] > T0 + 10.5)

# --- 整数時刻の再収集も従来通り復活しない
IP3 = "192.168.20.77"
int_pairs = {(IP3, "x.example.com"): (2, 0, T0, T0 + 30)}
dw.merge(conn, combined(int_pairs), {}, T0 + 30, resolver=empty_res)
store3 = lease_store("s3", IP3, MAC_A, T0 + 60, freshness=100)
res3 = make_resolver(store=store3)
dw.merge(conn, combined({}), {}, T0 + 120, resolver=res3)
conn.commit()
dw.merge(conn, combined(int_pairs), {}, T0 + 161, resolver=res3)
conn.commit()
check("R77 integer replay still does not resurrect bucket",
      bucket("vlan20", IP3) is None)

failed = [n for n, ok in results if not ok]
print("R77: %d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
