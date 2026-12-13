#!/usr/bin/env python3
"""Review R75 regression tests: retired unresolved buckets.

After a bucket is cleaned by current identification, re-collecting
the same old DNS observations must not resurrect it once the
identification information goes stale. Only the retired last-seen
time is kept, bounded by retention and count caps; a genuinely new
unresolved observation still creates a bucket, and no MAC/learning
is inherited across IP reassignment.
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
MAC_B = "aa:bb:cc:dd:ee:02"
empty_res = make_resolver()

# --- レビュー再現: 掃除 -> 鮮度切れ -> 同じログ再収集で復活しない
IP1 = "192.168.20.226"
old_pairs = {(IP1, "wpad.lan"): (3, 0, T0, T0 + 30)}
dw.merge(conn, combined(old_pairs), {}, T0 + 30, resolver=empty_res)
conn.commit()
check("R75 bucket created while unresolved",
      bucket("vlan20", IP1) is not None)
store1 = lease_store("s1", IP1, MAC_A, T0 + 60, freshness=100)
res1 = make_resolver(store=store1)
dw.merge(conn, combined({}), {}, T0 + 120, resolver=res1)
conn.commit()
check("R75 bucket cleaned by current identification",
      bucket("vlan20", IP1) is None)
check("R75 retired last-seen recorded",
      retired("vlan20", IP1) == (T0 + 30,))
check("R75 identification stale at replay time",
      res1.resolve_current(IP1, T0 + 161) is None)
dw.merge(conn, combined(old_pairs), {}, T0 + 161, resolver=res1)
conn.commit()
check("R75 cleaned bucket does not resurrect on replay",
      bucket("vlan20", IP1) is None)
findings = dw.check_unresolved_buckets(conn, T0 + 161)
check("R75 no UNRESOLVED_NEW finding from replayed log",
      all(f[0] != "unresolved:vlan20:" + IP1 for f in findings))

# --- 再起動後（DB 再オープン）も同様
conn.close()
conn = dw._open_state()
dw.merge(conn, combined(old_pairs), {}, T0 + 200, resolver=res1)
conn.commit()
check("R75 retired record survives restart, still no resurrection",
      bucket("vlan20", IP1) is None
      and retired("vlan20", IP1) == (T0 + 30,))

# --- 新しい未同定観測では正常にバケット生成
dw.merge(conn, combined({
    (IP1, "wpad.lan"): (3, 0, T0, T0 + 30),
    (IP1, "new.example.com"): (2, 0, T0 + 300, T0 + 310),
}), {}, T0 + 310, resolver=empty_res)
conn.commit()
b1 = bucket("vlan20", IP1)
check("R75 new unresolved observation creates bucket again",
      b1 is not None and b1[1] == T0 + 310)
check("R75 new bucket first_seen is not backdated to retired log",
      b1 is not None and b1[0] >= T0 + 30)
summary = json.loads(b1[3]) if b1 else {}
check("R75 retired domain does not re-enter summary",
      "wpad.lan" not in summary and "new.example.com" in summary)

# --- 境界をまたぐ集約: 新観測があれば生成、開始は境界直後
IP2 = "192.168.20.99"
dw.merge(conn, combined({
    (IP2, "span.example.com"): (2, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
store2 = lease_store("s2", IP2, MAC_A, T0 + 20)
dw.merge(conn, combined({}), {}, T0 + 30,
         resolver=make_resolver(store=store2))
conn.commit()
check("R75 span setup retired", retired("vlan20", IP2) == (T0 + 10,))
dw.merge(conn, combined({
    (IP2, "span.example.com"): (5, 0, T0, T0 + 500)}), {}, T0 + 500,
    resolver=empty_res)
conn.commit()
b2 = bucket("vlan20", IP2)
check("R75 aggregate spanning retired boundary creates bucket",
      b2 is not None and b2[1] == T0 + 500)
check("R75 spanning bucket first_seen clamped past retired",
      b2 is not None and T0 + 10 < b2[0] <= b2[1])

# --- IP再割当: 過去MAC・学習を継承しない
IP3 = "192.168.20.77"
dw.merge(conn, combined({
    (IP3, "before.example.com"): (2, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
store3 = lease_store("s3", IP3, MAC_B, T0 + 60)
dw.merge(conn, combined({}), {}, T0 + 120,
         resolver=make_resolver(store=store3))
conn.commit()
check("R75 reassigned IP cleaned, no learning inherited",
      bucket("vlan20", IP3) is None
      and conn.execute(
          "SELECT COUNT(*) FROM id_pairs WHERE identity = ?",
          ("mac:" + MAC_B,)).fetchone()[0] == 0)
# 再割当先が未同定に戻り新しい観測が出たら、新規バケットとして始まる
dw.merge(conn, combined({
    (IP3, "after.example.com"): (1, 0, T0 + 400, T0 + 410)}), {},
    T0 + 410, resolver=empty_res)
conn.commit()
b3 = bucket("vlan20", IP3)
check("R75 post-reassignment new observation starts fresh bucket",
      b3 is not None and b3[0] == T0 + 400
      and "after.example.com" in json.loads(b3[3]))

# --- scope分離: 別scopeのretiredで抑止しない
IP4 = "192.168.20.88"
dw._retire_unresolved_bucket(conn, "vlan30", IP4, T0 + 1000)
conn.commit()
dw.merge(conn, combined({
    (IP4, "x.example.com"): (1, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
conn.commit()
check("R75 retired record in other scope does not suppress bucket",
      bucket("vlan20", IP4) is not None)

# --- 期限と件数上限で有限化
retention_h = dw.CONFIG["unresolved"]["retired_retention_hours"]
check("R75 retired retention covers recollection window",
      retention_h >= dw.RECENT_HOURS + 1)
dw.prune_state(conn, T0 + retention_h * 3600 + 1000)
conn.commit()
check("R75 retired records expire after retention",
      conn.execute("SELECT COUNT(*) FROM unresolved_retired "
                   "WHERE retired_last_seen < ?",
                   (T0 + 1000,)).fetchone()[0] == 0)
saved = dict(dw.CONFIG["unresolved"])
try:
    dw.CONFIG["unresolved"]["max_per_scope"] = 2
    dw.CONFIG["unresolved"]["max_total"] = 3
    for i in range(5):
        dw._retire_unresolved_bucket(
            conn, "vlan20", "192.168.20.%d" % (150 + i),
            T0 + 2000 + i)
    dw._enforce_retired_caps(conn)
    conn.commit()
    per_scope = conn.execute(
        "SELECT COUNT(*) FROM unresolved_retired "
        "WHERE network_scope = 'vlan20'").fetchone()[0]
    total = conn.execute(
        "SELECT COUNT(*) FROM unresolved_retired").fetchone()[0]
    check("R75 retired caps enforced (per-scope and total)",
          per_scope <= 2 and total <= 3)
    newest = conn.execute(
        "SELECT MAX(retired_last_seen) FROM unresolved_retired"
    ).fetchone()[0]
    check("R75 caps keep newest retired records",
          newest == T0 + 2004)
finally:
    dw.CONFIG["unresolved"].update(saved)

failed = [n for n, ok in results if not ok]
print("R75: %d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
