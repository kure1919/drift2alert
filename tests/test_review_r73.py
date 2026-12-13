#!/usr/bin/env python3
"""Review R73 regression tests: unresolved-bucket cleanup.

The bucket end-of-life decision uses CURRENT identification
(resolve_current), while past DNS attribution stays event-time based.
Cleanup must work with no new DNS observation, must not delete a
newer unresolved observation on the strength of a past resolved one,
and must not fire on stale/freshness-expired identification.
Bucket history never transfers to the MAC identity.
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
                  "report_kinds": ["NX_SPIKE"], "canary": False,
                  "ttl_seconds": 21600, "canary_ttl_seconds": 300},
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


def make_resolver(store=None, observations=()):
    return R.Resolver(observations=list(observations), store=store,
                      scope_map=dw.CONFIG["network_scopes"],
                      default_scope=dw.CONFIG["default_scope"])


def lease_store(name, ip, mac, fetched_at, freshness=3600):
    store = R.SnapshotStore(os.path.join(TMP, name),
                            freshness_seconds=freshness,
                            retention_seconds=30 * DAY)
    store.ingest_text("%d %s %s host -\n" % (fetched_at + 7 * DAY, mac, ip),
                      fetched_at)
    return store


MAC_A = "aa:bb:cc:dd:ee:01"

# --- DNS観測なし・現在MAC判明で削除 / 学習継承なし / 再収集で復活しない
IP1 = "192.168.20.226"
empty_res = make_resolver()
dw.merge(conn, combined({
    (IP1, "wpad.lan"): (3, 0, T0, T0 + 30)}), {}, T0 + 30,
    resolver=empty_res)
conn.commit()
check("R73 unresolved bucket created at event time",
      bucket("vlan20", IP1) is not None)
store1 = lease_store("s1", IP1, MAC_A, T0 + 60)
res1 = make_resolver(store=store1)
check("R73 event-time resolution still unresolved (no re-attribution)",
      res1.resolve(IP1, T0) is None)
check("R73 current resolution finds MAC",
      res1.resolve_current(IP1, T0 + 120) == MAC_A)
dw.merge(conn, combined({}), {}, T0 + 120, resolver=res1)
conn.commit()
check("R73 bucket cleaned with no DNS observation",
      bucket("vlan20", IP1) is None)
check("R73 bucket history not inherited by MAC identity",
      conn.execute("SELECT COUNT(*) FROM id_pairs WHERE identity = ?",
                   ("mac:" + MAC_A,)).fetchone()[0] == 0
      and conn.execute("SELECT COUNT(*) FROM id_clients WHERE identity = ?",
                       ("mac:" + MAC_A,)).fetchone()[0] == 0)
# 過去未同定ログの再収集でも、現在判明していれば残らない・再通知なし
dw.merge(conn, combined({
    (IP1, "wpad.lan"): (3, 0, T0, T0 + 30)}), {}, T0 + 180,
    resolver=res1)
conn.commit()
check("R73 re-collected old log does not resurrect bucket",
      bucket("vlan20", IP1) is None)
findings = dw.check_unresolved_buckets(conn, T0 + 180)
check("R73 no re-notification after cleanup",
      all(f[0] != "unresolved:vlan20:" + IP1 for f in findings))

# --- 過去MAC判明・現在未同定（リース鮮度切れ）: 新しい未同定を保持
IP2 = "192.168.20.99"
store2 = lease_store("s2", IP2, MAC_A, T0, freshness=100)
res2 = make_resolver(store=store2)
dw.merge(conn, combined({
    (IP2, "old.example.com"): (2, 0, T0 + 10, T0 + 20),
    (IP2, "new.example.com"): (2, 0, T0 + 1000, T0 + 1010),
}), {}, T0 + 1010, resolver=res2)
conn.commit()
check("R73 past resolved observation learned under MAC",
      conn.execute("SELECT COUNT(*) FROM id_pairs WHERE identity = ? "
                   "AND domain = 'old.example.com'",
                   ("mac:" + MAC_A,)).fetchone()[0] == 1)
b2 = bucket("vlan20", IP2)
check("R73 newer unresolved observation kept (freshness expired)",
      b2 is not None and "new.example.com" in json.loads(b2[3]))
check("R73 freshness-expired lease is not a cleanup basis",
      res2.resolve_current(IP2, T0 + 1010) is None)

# --- IP再割当: 別MACに変わっても過去学習を継承しない
IP3 = "192.168.20.77"
dw.merge(conn, combined({
    (IP3, "before.example.com"): (2, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
MAC_B = "aa:bb:cc:dd:ee:02"
store3 = lease_store("s3", IP3, MAC_B, T0 + 60)
dw.merge(conn, combined({}), {}, T0 + 120,
         resolver=make_resolver(store=store3))
conn.commit()
check("R73 reassigned IP bucket cleaned by current MAC",
      bucket("vlan20", IP3) is None)
check("R73 reassignment inherits no bucket learning",
      conn.execute("SELECT COUNT(*) FROM id_pairs WHERE identity = ?",
                   ("mac:" + MAC_B,)).fetchone()[0] == 0)

# --- scope分離: 同じIP・異なるscopeを誤削除しない
IP4 = "192.168.20.88"
dw._replace_unresolved_bucket(conn, "vlan20", IP4,
                              {"x.example.com": [1, T0]}, T0, T0)
dw._replace_unresolved_bucket(conn, "vlan30", IP4,
                              {"x.example.com": [1, T0]}, T0, T0)
conn.commit()
store4 = lease_store("s4", IP4, MAC_A, T0 + 60)
dw.merge(conn, combined({}), {}, T0 + 120,
         resolver=make_resolver(store=store4))
conn.commit()
check("R73 cleanup deletes only the matching scope bucket",
      bucket("vlan20", IP4) is None
      and bucket("vlan30", IP4) is not None)

# --- last_seen 24時間ゲート
IP5 = "192.168.20.55"
dw._replace_unresolved_bucket(conn, "vlan20", IP5,
                              {"y.example.com": [1, T0]}, T0, T0)
conn.commit()
fresh_findings = dw.check_unresolved_buckets(conn, T0 + 3600)
check("R73 recent bucket still notifies",
      any(f[0] == "unresolved:vlan20:" + IP5 for f in fresh_findings))
old_findings = dw.check_unresolved_buckets(conn, T0 + DAY + 1)
check("R73 no notification after last_seen + 24h",
      all(f[0] != "unresolved:vlan20:" + IP5 for f in old_findings))

# --- 同定供給停止: 未解決観測を維持
IP6 = "192.168.20.66"
dw.merge(conn, combined({
    (IP6, "z.example.com"): (1, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
dw.merge(conn, combined({}), {}, T0 + 3600, resolver=empty_res)
conn.commit()
check("R73 bucket kept while identification supply is down",
      bucket("vlan20", IP6) is not None)

# --- STALEのみでは削除しない
IP7 = "192.168.20.44"
dw.merge(conn, combined({
    (IP7, "stale.example.com"): (1, 0, T0, T0 + 10)}), {}, T0 + 10,
    resolver=empty_res)
stale_obs = R.AddressBindingObservation(
    "vlan20", IP7, MAC_A, "neighbor_stale", T0 + 120, None, "neigh")
res7 = make_resolver(observations=[stale_obs])
check("R73 stale-only candidate excluded from current resolution",
      res7.resolve_current(IP7, T0 + 120) is None)
dw.merge(conn, combined({}), {}, T0 + 120, resolver=res7)
conn.commit()
check("R73 stale-only information does not clean bucket",
      bucket("vlan20", IP7) is not None)

# --- MAC側ベースライン不変: 既存id_pairsが掃除で変わらない
before = conn.execute(
    "SELECT identity, domain, first_seen, last_seen, recent_count "
    "FROM id_pairs ORDER BY identity, domain").fetchall()
dw.merge(conn, combined({}), {}, T0 + 200, resolver=res1)
conn.commit()
after = conn.execute(
    "SELECT identity, domain, first_seen, last_seen, recent_count "
    "FROM id_pairs ORDER BY identity, domain").fetchall()
check("R73 cleanup does not change MAC baseline", before == after)

failed = [n for n, ok in results if not ok]
print("R73: %d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
