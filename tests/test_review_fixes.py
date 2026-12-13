#!/usr/bin/env python3
"""Regression tests for the 2026-12-05 code review items R01-R10.

  R01 multiple leases in one scope resolve to their own MACs;
      unregistered IPs stay unresolved, no phantom conflicts.
  R02 with lease-feed enabled the resolver verdict is authoritative:
      expired leases / stale feed / stale ip_mac rows in the old DB
      never resurrect a binding. Legacy (resolver=None) attribution
      is unchanged.
  R03 fastlane resolves through the same resolver as the main lane
      (parity on the same inputs); without it, it keeps the legacy
      learned-table behaviour.
  R04 unresolved-era traffic is never re-attributed to a MAC learned
      later (duplicate log re-collection included); the MAC's age
      starts at its own first observation, also across an IP
      reassignment (ip_mac first_seen / _identity_known_since).
  R05 bucket counts use window-replacement semantics: re-processing
      the same log does not inflate them.
  R06 peripheral tables (alerts / clients) have a retention story;
      repeated merges of one unresolved IP do not grow row counts.
  R07 snapshot freshness follows the source file's mtime (the last
      successful fetch), never the run time; re-ingesting an
      unchanged file does not extend freshness or pile up files.
  R08 per-hour attribution is fixed at merge time (id_hourly): a
      later binding change does not move an earlier identity's
      already-fixed baseline hours.
  R09 partially malformed lease files are accepted but the bad-line
      count is surfaced; an empty file is a legitimate zero-lease
      snapshot.
  R10 snapshot index/JSON loads are cached within a run.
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

# リポジトリの場所はこのファイルの位置から決める（R20: clone 先の
# ディレクトリ名に依存しない）。隠しコピー（hidden_files 配下）から
# 実行した場合は従来の場所へフォールバックする。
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
HOUR = 3600
T0 = 1_800_000_000
conn = dw._open_state()


def combined(pairs, hourly=None):
    return {"pairs": pairs, "hourly": hourly or {}, "client_info": {}}


def resolver_for(store):
    return R.Resolver(store=store, scope_map=dw.CONFIG["network_scopes"],
                      default_scope=dw.CONFIG["default_scope"])


def bucket(scope, ip):
    return conn.execute(
        "SELECT first_seen, last_seen, query_count, domain_summary "
        "FROM unresolved_buckets WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()


def id_doms(identity):
    return {r[0] for r in conn.execute(
        "SELECT domain FROM id_pairs WHERE identity = ?", (identity,))}


# ------------------------------------------------------------ R01
s = R.SnapshotStore(os.path.join(TMP, "r01"), freshness_seconds=100000,
                    retention_seconds=30 * DAY)
leases = "".join(
    "%d %s 192.168.20.%d host%d -\n" % (T0 + 100000, mac, n, n)
    for n, mac in ((11, "aa:bb:cc:dd:ee:11"), (12, "aa:bb:cc:dd:ee:12"),
                   (13, "aa:bb:cc:dd:ee:13")))
s.ingest_text(leases, T0)
res = resolver_for(s)
check("R01: lease 1 resolves to its own MAC",
      res.resolve("192.168.20.11", T0 + 10) == "aa:bb:cc:dd:ee:11")
check("R01: lease 2 resolves to its own MAC",
      res.resolve("192.168.20.12", T0 + 10) == "aa:bb:cc:dd:ee:12")
check("R01: lease 3 resolves to its own MAC",
      res.resolve("192.168.20.13", T0 + 10) == "aa:bb:cc:dd:ee:13")
check("R01: unregistered IP stays unresolved",
      res.resolve("192.168.20.99", T0 + 10) is None)
check("R01: no phantom conflicts from other IPs' leases",
      res.conflicts == [])

# ------------------------------------------------------------ R02
IP_X, MAC_OLD = "192.168.20.71", "aa:bb:cc:dd:ee:71"
dw._record_ip_mac(conn, IP_X, MAC_OLD, T0 - 30 * DAY)   # stale DB residue
conn.commit()
s_exp = R.SnapshotStore(os.path.join(TMP, "r02a"), freshness_seconds=3600,
                        retention_seconds=30 * DAY)
# snapshot is fresh, but the lease itself expired before the event
s_exp.ingest_text("%d %s %s host -\n" % (T0 - 500, MAC_OLD, IP_X), T0 - 1000)
dw.merge(conn, combined({
    (IP_X, "expired.example.com"): (5, 0, T0 - 100, T0 - 50),
}), {}, T0, resolver=resolver_for(s_exp))
conn.commit()
check("R02: expired lease does not resurrect the stale DB binding",
      "expired.example.com" not in id_doms("mac:" + MAC_OLD)
      and bucket("vlan20", IP_X) is not None)

IP_Y, MAC_Y = "192.168.20.72", "aa:bb:cc:dd:ee:72"
s_stale = R.SnapshotStore(os.path.join(TMP, "r02b"), freshness_seconds=3600,
                          retention_seconds=30 * DAY)
s_stale.ingest_text("%d %s %s host -\n" % (T0 + 100000, MAC_Y, IP_Y), T0 - 7200)
dw.merge(conn, combined({
    (IP_Y, "stalefeed.example.com"): (5, 0, T0 - 100, T0 - 50),
}), {}, T0, resolver=resolver_for(s_stale))
conn.commit()
check("R02: stale feed does not resolve (freshness exceeded)",
      "stalefeed.example.com" not in id_doms("mac:" + MAC_Y)
      and bucket("vlan20", IP_Y) is not None)

# legacy contrast on a separate DB: same residue, no resolver -> the
# interval model attributes as before (legacy behaviour preserved).
saved_path = dw.CONFIG["state_path"]
dw.CONFIG["state_path"] = os.path.join(TMP, "legacy.db")
conn2 = dw._open_state()
dw._record_ip_mac(conn2, IP_X, MAC_OLD, T0 - 30 * DAY)
dw.merge(conn2, combined({
    (IP_X, "expired.example.com"): (5, 0, T0 - 100, T0 - 50),
}), {}, T0)
conn2.commit()
check("R02: legacy path (no resolver) still uses the interval model",
      "expired.example.com" in {r[0] for r in conn2.execute(
          "SELECT domain FROM id_pairs WHERE identity = ?",
          ("mac:" + MAC_OLD,))})
conn2.close()
dw.CONFIG["state_path"] = saved_path

# ------------------------------------------------------------ R04
IP_U, MAC_N = "192.168.20.73", "aa:bb:cc:dd:ee:73"
res_empty = R.Resolver(scope_map=dw.CONFIG["network_scopes"],
                       default_scope=dw.CONFIG["default_scope"])
old_pairs = {(IP_U, "old.example.com"): (3, 0, T0, T0 + 100)}
dw.merge(conn, combined(old_pairs), {}, T0, resolver=res_empty)
conn.commit()
check("R04: unresolved-era traffic goes to the bucket only",
      bucket("vlan20", IP_U) is not None
      and conn.execute("SELECT COUNT(*) FROM id_clients").fetchone()[0] == 0)
s_new = R.SnapshotStore(os.path.join(TMP, "r04"), freshness_seconds=3600,
                        retention_seconds=30 * DAY)
s_new.ingest_text("%d %s %s host -\n" % (T0 + 38 * DAY, MAC_N, IP_U),
                  T0 + 8 * DAY)
res_new = resolver_for(s_new)
# duplicate re-collection of the SAME old window, now with the MAC known
dw.merge(conn, combined(old_pairs), {}, T0 + 8 * DAY, resolver=res_new)
conn.commit()
# R73: bucket end-of-life uses current identification, so the bucket
# is cleaned on re-collection; the old traffic itself is still never
# re-attributed to the new MAC (event-time attribution unchanged).
check("R04/R73: re-collected old traffic is not re-attributed, "
      "bucket cleaned by current identification",
      "old.example.com" not in id_doms("mac:" + MAC_N)
      and bucket("vlan20", IP_U) is None)
dw.merge(conn, combined({
    (IP_U, "new.example.com"): (2, 0, T0 + 8 * DAY, T0 + 8 * DAY + 50),
}), {}, T0 + 8 * DAY, resolver=res_new)
conn.commit()
row = conn.execute("SELECT first_seen FROM id_clients WHERE identity = ?",
                   ("mac:" + MAC_N,)).fetchone()
check("R04: the MAC identity's age starts at its own first observation",
      row is not None and row[0] == T0 + 8 * DAY)

IP_R, MAC_RA, MAC_RB = "192.168.20.74", "aa:bb:cc:dd:ee:7a", "aa:bb:cc:dd:ee:7b"
T1 = T0 + 50 * DAY
dw._record_ip_mac(conn, IP_R, MAC_RA, T1)
dw._record_ip_mac(conn, "192.168.20.84", MAC_RA, T1)  # RA also lives here
dw._record_ip_mac(conn, IP_R, MAC_RB, T1 + 10 * DAY)
conn.commit()
check("R04: reassignment does not backdate the new MAC's known-since",
      dw._identity_known_since(conn, "mac:" + MAC_RB) == T1 + 10 * DAY)
check("R04: the old MAC's known-since is unchanged",
      dw._identity_known_since(conn, "mac:" + MAC_RA) == T1)

# ------------------------------------------------------------ R08
IP_S, MAC_SA, MAC_SB = "192.168.20.75", "aa:bb:cc:dd:ee:75", "aa:bb:cc:dd:ee:76"
hour0 = T0 - (T0 % HOUR)
hour1 = hour0 + HOUR
s_a = R.SnapshotStore(os.path.join(TMP, "r08a"), freshness_seconds=7200,
                      retention_seconds=30 * DAY)
s_a.ingest_text("%d %s %s host -\n" % (hour0 + 30 * DAY, MAC_SA, IP_S),
                hour0 - 100)
dw.merge(conn, combined(
    {(IP_S, "a.example.com"): (10, 2, hour0 + 10, hour0 + 100)},
    {(IP_S, hour0): (10, 2)}), {}, hour0 + 1000, resolver=resolver_for(s_a))
conn.commit()
series1 = dw._id_hourly_series(conn)
check("R08: hour attributed to the first owner at merge time",
      series1.get("mac:" + MAC_SA, {}).get(hour0) == [10, 2])
s_b = R.SnapshotStore(os.path.join(TMP, "r08b"), freshness_seconds=7200,
                      retention_seconds=30 * DAY)
s_b.ingest_text("%d %s %s host -\n" % (hour1 + 30 * DAY, MAC_SB, IP_S),
                hour1 - 100)
dw.merge(conn, combined(
    {(IP_S, "b.example.com"): (7, 1, hour1 + 10, hour1 + 100)},
    {(IP_S, hour1): (7, 1)}), {}, hour1 + 1000, resolver=resolver_for(s_b))
conn.commit()
series2 = dw._id_hourly_series(conn)
check("R08: the first owner's fixed hours do not move after reassignment",
      series2.get("mac:" + MAC_SA, {}).get(hour0) == [10, 2]
      and hour0 not in series2.get("mac:" + MAC_SB, {}))
check("R08: the new owner's hours are recorded under the new MAC",
      series2.get("mac:" + MAC_SB, {}).get(hour1) == [7, 1])

# ------------------------------------------------------------ R07
src = os.path.join(TMP, "dhcp.leases")
with open(src, "w") as f:
    f.write("%d %s 192.168.20.76 host -\n" % (T0 + 30 * DAY, "aa:bb:cc:dd:ee:77"))
st = R.SnapshotStore(os.path.join(TMP, "r07"), freshness_seconds=3600,
                     retention_seconds=30 * DAY)
sid1 = st.ingest_file(src, T0)
sid2 = st.ingest_file(src, T0)
check("R07: re-ingesting an unchanged file keeps one snapshot",
      sid1 == sid2 and len(os.listdir(st.dir)) == 1)
check("R07: freshness is not extended by repeated runs",
      len(st.observations_at(T0 + 1800, "vlan20")) == 1
      and st.observations_at(T0 + 3601, "vlan20") == [])

IP_M, MAC_M = "192.168.20.76", "aa:bb:cc:dd:ee:77"
lf_dir = os.path.join(TMP, "r07snaps")
saved_lf = dict(dw.CONFIG["lease_feed"])
dw.CONFIG["lease_feed"]["source_path"] = src
dw.CONFIG["lease_feed"]["snapshot_dir"] = lf_dir
os.utime(src, (T0 - 7200, T0 - 7200))   # collector died 2h ago
res_old = dw._make_resolver(T0)
check("R07: stale source mtime means the feed is stale at run time",
      res_old.resolve(IP_M, T0) is None)
os.utime(src, (T0, T0))                  # fresh successful fetch
res_fresh = dw._make_resolver(T0)
check("R07: fresh source mtime resolves again",
      res_fresh.resolve(IP_M, T0) == MAC_M)
dw.CONFIG["lease_feed"].update(saved_lf)

# ------------------------------------------------------------ R03
IP_C, MAC_C = "192.168.20.78", "aa:bb:cc:dd:ee:78"
s_c = R.SnapshotStore(os.path.join(TMP, "r03"), freshness_seconds=3600,
                      retention_seconds=30 * DAY)
# R16 以降、集約の開始・終了で帰属が違うペアは学習対象外になる。
# このフィクスチャは「feed が既に知っている対応」を意図している
# （リース満了は T0+30日）ため、スナップショットの取得時刻は
# トラフィック（T0-300..T0-60）より前に置く。旧値 T0-100 は集約の
# 区間の内側にあり、全ペアが境界またぎになってしまう。
s_c.ingest_text("%d %s %s host -\n" % (T0 + 30 * DAY, MAC_C, IP_C), T0 - 400)
res_c = resolver_for(s_c)
fl = load("fastlane")
pairs_fl = {(IP_C, "nx%d.example.com" % i): (1, 1, T0 - 300, T0 - 60)
            for i in range(30)}
out = fl.find_nx_burst(pairs_fl, {}, {}, {}, T0, resolver=res_c)
check("R03: fastlane resolves a cross-VLAN device via the lease feed",
      [o[0] for o in out] == [MAC_C])
check("R03: fastlane legacy path alone cannot see that device",
      fl.find_nx_burst(pairs_fl, {}, {}, {}, T0) == [])
dw.merge(conn, combined(pairs_fl), {}, T0, resolver=res_c)
conn.commit()
check("R03: main lane attributes the same input to the same MAC",
      len(id_doms("mac:" + MAC_C)) == 30)

# ------------------------------------------------------------ R05
IP_B2 = "192.168.20.79"
w1 = {(IP_B2, "d1.example.com"): (10, 0, T0, T0 + 100),
      (IP_B2, "d2.example.com"): (5, 0, T0, T0 + 100)}
dw.merge(conn, combined(w1), {}, T0, resolver=res_empty)
dw.merge(conn, combined(w1), {}, T0, resolver=res_empty)   # same log again
conn.commit()
b = bucket("vlan20", IP_B2)
summ = json.loads(b[3]) if b else {}
check("R05: re-processing the same log does not inflate bucket counts",
      b is not None and b[2] == 15 and summ.get("d1.example.com", [0])[0] == 10)
w2 = {(IP_B2, "d1.example.com"): (12, 0, T0 + 200, T0 + 300),
      (IP_B2, "d2.example.com"): (5, 0, T0 + 200, T0 + 300)}
dw.merge(conn, combined(w2), {}, T0 + 300, resolver=res_empty)
conn.commit()
b = bucket("vlan20", IP_B2)
summ = json.loads(b[3]) if b else {}
check("R05: counts follow the newest window (replace, not accumulate)",
      b is not None and b[2] == 17 and summ.get("d1.example.com", [0])[0] == 12)

# ------------------------------------------------------------ R06
n_pairs = conn.execute("SELECT COUNT(*) FROM pairs WHERE client = ?",
                       (IP_B2,)).fetchone()[0]
n_clients = conn.execute("SELECT COUNT(*) FROM clients WHERE client = ?",
                         (IP_B2,)).fetchone()[0]
dw.merge(conn, combined(w2), {}, T0 + 300, resolver=res_empty)
conn.commit()
check("R06: repeated merges do not grow per-IP peripheral rows",
      conn.execute("SELECT COUNT(*) FROM pairs WHERE client = ?",
                   (IP_B2,)).fetchone()[0] == n_pairs
      and conn.execute("SELECT COUNT(*) FROM clients WHERE client = ?",
                       (IP_B2,)).fetchone()[0] == n_clients)
conn.execute("INSERT INTO alerts VALUES (?, 'KIND', 'old', ?)",
             (IP_B2, T0 - 100 * DAY))
conn.execute("INSERT INTO alerts VALUES (?, 'KIND', 'new', ?)",
             (IP_B2, T0 - DAY))
conn.execute("INSERT INTO clients (client, first_seen) VALUES (?, ?)",
             ("192.168.20.80", T0 - 200 * DAY))
conn.execute("INSERT INTO clients (client, first_seen) VALUES (?, ?)",
             ("192.168.20.81", T0 - 200 * DAY))
conn.execute("INSERT INTO pairs VALUES (?, 'keep.example.com', ?, ?, 1)",
             ("192.168.20.81", T0 - 200 * DAY, T0 - 100, ))
conn.commit()
dw.prune_state(conn, T0)
conn.commit()
check("R06: alerts older than the suppression horizon are pruned",
      conn.execute("SELECT COUNT(*) FROM alerts WHERE akey = 'old'")
      .fetchone()[0] == 0
      and conn.execute("SELECT COUNT(*) FROM alerts WHERE akey = 'new'")
      .fetchone()[0] == 1)
check("R06: orphaned client rows are pruned, live ones kept",
      conn.execute("SELECT COUNT(*) FROM clients WHERE client = ?",
                   ("192.168.20.80",)).fetchone()[0] == 0
      and conn.execute("SELECT COUNT(*) FROM clients WHERE client = ?",
                       ("192.168.20.81",)).fetchone()[0] == 1)

# ------------------------------------------------------------ R09
st9 = R.SnapshotStore(os.path.join(TMP, "r09"), freshness_seconds=3600,
                      retention_seconds=30 * DAY)
good = "%d %s 192.168.20.90 host -\n" % (T0 + 10000, "aa:bb:cc:dd:ee:90")
st9.ingest_text(good + "garbage line\n@@@ ###\n", T0)
check("R09: partially malformed file is accepted, bad lines surfaced",
      st9.last_bad_lines == 2
      and len(st9.observations_at(T0 + 10, "vlan20")) == 1)
st9.ingest_text("", T0 + 100)
check("R09: an empty file is a legitimate zero-lease snapshot",
      st9.observations_at(T0 + 110, "vlan20") == [])

# ------------------------------------------------------------ R10
calls = []
real_listdir = R.os.listdir


def counting_listdir(p):
    calls.append(p)
    return real_listdir(p)


R.os.listdir = counting_listdir
try:
    res10 = resolver_for(s)
    res10.resolve_many({"192.168.20.1%d" % i: T0 + 10 for i in range(1, 6)})
    n_first = len(calls)
    res10.resolve("192.168.20.11", T0 + 10)
    check("R10: snapshot index is cached within a run",
          n_first <= 1 and len(calls) == n_first)
finally:
    R.os.listdir = real_listdir

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
