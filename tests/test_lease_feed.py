#!/usr/bin/env python3
"""Lease-feed P0 acceptance tests (design v2, 2026-12-05).

Covers:
  (a) Eufy HomeBase: DNS events from 192.168.21.145 with a lease
      snapshot binding that IP to its MAC attribute to the existing
      MAC identity; no new identity, no bucket.
  (b) One unresolved IP active over 8 simulated days stays exactly
      one bucket row.
  (c) Inactivity TTL deletes the bucket; reappearance starts a fresh
      bucket with no history growth (no tombstone).
  (d) Same IP in two network_scopes = two separate buckets.
  (e) Corrupt snapshot ingest leaves last-good intact; an expired-
      freshness snapshot stops resolving; resolution uses the newest
      snapshot at-or-before the event time (old-log guard).
  (f) Unresolved observations never satisfy the 7-day identity-age
      gate and never emit bridge events; bucket age does not transfer
      to a MAC identity resolved later.
  (g) No inheritance: when a MAC is resolved later, the bucket's
      domains do NOT move into the MAC identity, and the retired
      ip->mac promotion merge in _record_ip_mac is gone.
  (h) Neighbor validity filtering (FAILED/INCOMPLETE excluded, STALE
      demoted, off-segment entries excluded) and conflict recording.
  (i) Bucket capacity caps and bounded domain summary.
  (j) State-DB migration backs up before adding tables, keeps MAC
      identities, and the provenance scan flags a planted merged
      identity.
"""
import glob
import importlib.util
import json
import os
import sqlite3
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
T0 = 1_800_000_000
conn = dw._open_state()


def combined(pairs):
    return {"pairs": pairs, "hourly": {}, "client_info": {}}


def bucket_rows(scope=None, ip=None):
    q = "SELECT network_scope, ip_address, first_seen, last_seen, " \
        "query_count, domain_summary FROM unresolved_buckets"
    cond, args = [], []
    if scope:
        cond.append("network_scope = ?")
        args.append(scope)
    if ip:
        cond.append("ip_address = ?")
        args.append(ip)
    if cond:
        q += " WHERE " + " AND ".join(cond)
    return conn.execute(q, args).fetchall()


# ------------------------------------------------------------ (a) Eufy
EUFY_IP = "192.168.21.145"
EUFY_MAC = "10:2c:b1:fc:3f:e9"
dw._record_ip_mac(conn, EUFY_IP, EUFY_MAC, T0 - 30 * DAY)
conn.execute("INSERT INTO id_clients VALUES (?, ?)",
             ("mac:" + EUFY_MAC, T0 - 30 * DAY))
conn.execute("INSERT INTO id_pairs VALUES (?, ?, ?, ?, ?)",
             ("mac:" + EUFY_MAC, "established.example.com",
              T0 - 30 * DAY, T0 - DAY, 5))
conn.commit()
n_ids_before = conn.execute("SELECT COUNT(*) FROM id_clients").fetchone()[0]

store = R.SnapshotStore(SNAPDIR, freshness_seconds=3600,
                        retention_seconds=48 * 3600)
lease = "%d %s %s %s %s\n" % (T0 + 7 * DAY, EUFY_MAC.upper(), EUFY_IP,
                              "homebase", "01:" + EUFY_MAC)
store.ingest_text(lease, T0 - 600)
res = R.Resolver(store=store, scope_map=dw.CONFIG["network_scopes"],
                 default_scope=dw.CONFIG["default_scope"])
learned = res.resolve_many({EUFY_IP: T0 - 60})
check("a: lease snapshot resolves Eufy IP to its MAC",
      learned == {EUFY_IP: EUFY_MAC})
check("a: scope of camera VLAN IP is vlan21",
      dw._scope_for_ip(EUFY_IP) == "vlan21")
dw.merge(conn, combined({
    (EUFY_IP, "api.eufy.com"): (5, 0, T0 - 300, T0 - 60),
    (EUFY_IP, "established.example.com"): (2, 0, T0 - 300, T0 - 60),
}), learned, T0)
conn.commit()
doms = {r[0] for r in conn.execute(
    "SELECT domain FROM id_pairs WHERE identity = ?",
    ("mac:" + EUFY_MAC,))}
check("a: events attributed to existing MAC identity",
      "api.eufy.com" in doms)
check("a: no bare-IP identity created",
      conn.execute("SELECT COUNT(*) FROM id_clients WHERE identity = ?",
                   (EUFY_IP,)).fetchone()[0] == 0)
check("a: identity count unchanged",
      conn.execute("SELECT COUNT(*) FROM id_clients").fetchone()[0]
      == n_ids_before)
check("a: no bucket for the resolved IP",
      bucket_rows(ip=EUFY_IP) == [])

# ------------------------------------------------- (b) one bucket row
IP_B = "192.168.20.50"
for off, cnt in ((0, 3), (3 * DAY, 4), (8 * DAY, 5)):
    dw.merge(conn, combined({
        (IP_B, "iot%d.example.com" % off): (cnt, 0, T0 + off, T0 + off + 100),
    }), {}, T0 + off)
conn.commit()
rows = bucket_rows("vlan20", IP_B)
check("b: 8 days of activity stay one bucket row", len(rows) == 1)
# R12: the summary is replaced wholesale by the newest window, so
# after the day-8 merge only that window's domain and count remain
# (the pre-R12 accumulation expectation was superseded on purpose).
check("b: summary follows the latest window (R12 wholesale replace)",
      rows and rows[0][4] == 5
      and set(json.loads(rows[0][5])) == {"iot%d.example.com" % (8 * DAY)})
check("b: first/last seen span the activity",
      rows and rows[0][2] == T0 and rows[0][3] == T0 + 8 * DAY + 100)

# --------------------------------------- (d) same IP, two scopes (pre-c)
dw._replace_unresolved_bucket(conn, "vlan20", "192.168.1.50",
                              {"x.example.com": [1, T0]}, T0, T0)
dw._replace_unresolved_bucket(conn, "vlan30", "192.168.1.50",
                              {"x.example.com": [1, T0]}, T0, T0)
conn.commit()
check("d: same IP in two scopes is two buckets",
      len(bucket_rows(ip="192.168.1.50")) == 2)

# ------------------------------------------------------- (c) TTL death
dw.prune_state(conn, T0 + 8 * DAY + 7 * DAY + 3600)
conn.commit()
check("c: inactivity TTL deletes the bucket",
      bucket_rows("vlan20", IP_B) == [])
T1 = T0 + 16 * DAY
dw.merge(conn, combined({
    (IP_B, "back.example.com"): (3, 0, T1, T1 + 50),
}), {}, T1)
conn.commit()
rows = bucket_rows("vlan20", IP_B)
check("c: reappearance is a fresh bucket (no tombstone growth)",
      len(rows) == 1 and rows[0][2] == T1 and rows[0][4] == 3)

# ------------------------------------------------- (e) snapshot safety
F0 = T0 + 100 * DAY
MAC1, MAC2 = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"
s2 = R.SnapshotStore(os.path.join(TMP, "s2"), freshness_seconds=100,
                     retention_seconds=30 * DAY)
s2.ingest_text("%d %s 192.168.20.99 host -\n" % (F0 + 100000, MAC1), F0)
obs = s2.observations_at(F0 + 10, "vlan20")
check("e: fresh snapshot resolves", len(obs) == 1 and obs[0].mac_address == MAC1)
try:
    s2.ingest_text("garbage line\n@@@ ###\n", F0 + 20)
    rejected = False
except ValueError:
    rejected = True
check("e: corrupt ingest is rejected", rejected)
obs = s2.observations_at(F0 + 30, "vlan20")
check("e: last-good snapshot survives a corrupt ingest",
      len(obs) == 1 and obs[0].mac_address == MAC1)
check("e: expired freshness stops resolving",
      s2.observations_at(F0 + 200, "vlan20") == [])

s3 = R.SnapshotStore(os.path.join(TMP, "s3"), freshness_seconds=100000,
                     retention_seconds=30 * DAY)
s3.ingest_text("%d %s 192.168.20.98 host -\n" % (F0 + 100000, MAC1), F0)
s3.ingest_text("%d %s 192.168.20.98 host -\n" % (F0 + 100000, MAC2), F0 + 1000)
o_old = s3.observations_at(F0 + 500, "vlan20")
o_new = s3.observations_at(F0 + 1500, "vlan20")
check("e: old events use the snapshot at-or-before their time",
      len(o_old) == 1 and o_old[0].mac_address == MAC1
      and len(o_new) == 1 and o_new[0].mac_address == MAC2)
check("e: events before the first snapshot stay unresolved",
      s3.observations_at(F0 - 10, "vlan20") == [])

# ------------------------------- (f) no gate, no bridge from buckets
NOW = T0 + 40 * DAY
IP_F = "192.168.20.60"
dw.merge(conn, combined({
    (IP_F, "burst%d.example.com" % i): (1, 0, NOW - 3600, NOW - 60)
    for i in range(40)
}), {}, NOW)
conn.commit()
burst = dw.check_new_pair_burst(conn, NOW)
check("f: unresolved burst produces no NEW_PAIR_BURST finding",
      all(f[0] not in (IP_F, "unresolved:vlan20:" + IP_F) for f in burst))
bfind = dw.check_unresolved_buckets(conn, NOW)
mine = [f for f in bfind if f[0] == "unresolved:vlan20:" + IP_F]
check("f: bucket finding is phrased as an address appearance",
      len(mine) == 1 and mine[0][1] == "UNRESOLVED_NEW"
      and "端末未同定" in mine[0][3])
queued = dw.queue_bridge_events(conn, bfind, NOW)
outbox = conn.execute("SELECT COUNT(*) FROM bridge_outbox").fetchone()[0]
check("f: bucket findings never reach the bridge outbox",
      queued == 0 and outbox == 0)
check("f: no activeban event can be built for a bucket",
      dw.build_activeban_event(
          conn, "unresolved:vlan20:" + IP_F, "NEW_PAIR_BURST", NOW) is None)

IP_G = "192.168.20.61"
MAC_G = "aa:bb:cc:dd:ee:61"
dw.merge(conn, combined({
    (IP_G, "early.example.com"): (2, 0, NOW - 10 * DAY, NOW - 10 * DAY + 60),
}), {}, NOW - 10 * DAY)
dw.merge(conn, combined({
    (IP_G, "burst%d.example.com" % i): (1, 0, NOW - 3600, NOW - 60)
    for i in range(40)
}), {IP_G: MAC_G}, NOW)
conn.commit()
fs = conn.execute("SELECT first_seen FROM id_clients WHERE identity = ?",
                  ("mac:" + MAC_G,)).fetchone()[0]
check("f: bucket age does not transfer to the MAC identity",
      fs >= NOW - 3600)
check("f: young MAC identity (bucket-aged IP) is NOT bridged",
      dw.build_activeban_event(conn, "mac:" + MAC_G, "NEW_PAIR_BURST",
                               NOW) is None)
check("f: bucket is deleted once the MAC resolves",
      bucket_rows(ip=IP_G) == [])

# ------------------------------------------------- (g) no inheritance
IP_H = "192.168.20.70"
MAC_H = "aa:bb:cc:dd:ee:70"
dw.merge(conn, combined({
    (IP_H, "old.example.com"): (3, 0, T0 + 100, T0 + 200),
}), {}, T0 + 200)
dw.merge(conn, combined({
    (IP_H, "new.example.com"): (2, 0, T0 + 7200, T0 + 7300),
}), {IP_H: MAC_H}, T0 + 7300)
conn.commit()
doms_h = {r[0] for r in conn.execute(
    "SELECT domain FROM id_pairs WHERE identity = ?", ("mac:" + MAC_H,))}
check("g: resolved identity starts from its own observations only",
      doms_h == {"new.example.com"})
check("g: bucket is gone after resolution", bucket_rows(ip=IP_H) == [])
fs_h = conn.execute("SELECT first_seen FROM id_clients WHERE identity = ?",
                    ("mac:" + MAC_H,)).fetchone()[0]
check("g: identity age starts at resolution, not at bucket birth",
      fs_h == T0 + 7200)
# unit level: _record_ip_mac must not move legacy bare-IP history either
conn.execute("INSERT INTO id_pairs VALUES (?, ?, ?, ?, ?)",
             ("192.168.20.80", "legacy.example.com", T0, T0, 1))
dw._record_ip_mac(conn, "192.168.20.80", "aa:bb:cc:dd:ee:80", T0 + 100)
conn.commit()
check("g: _record_ip_mac performs no promotion merge",
      conn.execute("SELECT COUNT(*) FROM id_pairs WHERE identity = ?",
                   ("192.168.20.80",)).fetchone()[0] == 1
      and conn.execute("SELECT COUNT(*) FROM id_pairs WHERE identity = ?",
                       ("mac:aa:bb:cc:dd:ee:80",)).fetchone()[0] == 0)

# ------------------------------------------- (h) neighbor validity etc.
neigh = json.dumps([
    {"dst": "192.168.50.10", "lladdr": "AA:BB:CC:DD:EE:01",
     "state": ["REACHABLE"]},
    {"dst": "192.168.50.11", "lladdr": "AA:BB:CC:DD:EE:02",
     "state": ["FAILED"]},
    {"dst": "192.168.50.12", "lladdr": "AA:BB:CC:DD:EE:03",
     "state": ["INCOMPLETE"]},
    {"dst": "192.168.50.13", "lladdr": "AA:BB:CC:DD:EE:04",
     "state": ["STALE"]},
    {"dst": "10.9.9.9", "lladdr": "AA:BB:CC:DD:EE:05",
     "state": ["REACHABLE"]},
    {"dst": "192.168.50.1", "lladdr": "AA:BB:CC:DD:EE:06",
     "state": ["REACHABLE"]},
])
fresh, stale = R.parse_neigh_json(neigh, ["192.168.50.0/24"])
check("h: FAILED/INCOMPLETE excluded, off-segment excluded",
      fresh == {"192.168.50.10": "aa:bb:cc:dd:ee:01",
                "192.168.50.1": "aa:bb:cc:dd:ee:06"})
check("h: STALE is kept separate from fresh",
      stale == {"192.168.50.13": "aa:bb:cc:dd:ee:04"})

IP_X = "192.168.20.99"
obs_neigh = [R.AddressBindingObservation("", IP_X, MAC1, "neighbor",
                                         F0, None, "t")]
res_c = R.Resolver(observations=obs_neigh, store=s2)
# s2's snapshot (fetched F0, freshness 100) is stale at F0+5000; use a
# fresh store for the conflict case instead.
s4 = R.SnapshotStore(os.path.join(TMP, "s4"), freshness_seconds=100000,
                     retention_seconds=30 * DAY)
s4.ingest_text("%d %s %s host -\n" % (F0 + 100000, MAC2, IP_X), F0)
res_c = R.Resolver(observations=obs_neigh, store=s4)
check("h: neighbor wins over lease on conflict",
      res_c.resolve(IP_X, F0 + 10) == MAC1)
check("h: conflict is recorded",
      len(res_c.conflicts) == 1
      and res_c.conflicts[0]["rejected"]["source"] == "dhcp_lease")
obs_stale = [R.AddressBindingObservation("", IP_X, MAC1, "neighbor_stale",
                                         F0, None, "t")]
res_s = R.Resolver(observations=obs_stale, store=s4)
check("h: STALE neighbor loses to a lease binding",
      res_s.resolve(IP_X, F0 + 10) == MAC2)
res_s2 = R.Resolver(observations=obs_stale)
check("h: STALE neighbor still resolves when nothing else can",
      res_s2.resolve(IP_X, F0 + 10) == MAC1)
check("h: unknown IP stays unresolved (no fabricated MAC)",
      res_s2.resolve("192.168.20.200", F0 + 10) is None)

# ------------------------------------------------------- (i) caps
saved_cap = dw.CONFIG["unresolved"]["max_per_scope"]
dw.CONFIG["unresolved"]["max_per_scope"] = 3
for i in range(5):
    dw._replace_unresolved_bucket(conn, "captest", "10.0.0.%d" % (i + 1),
                                  {"d.example.com": [1, NOW - i * 3600]},
                                  NOW - i * 3600, NOW - i * 3600)
conn.commit()
dw.prune_state(conn, NOW)
conn.commit()
kept = {r[1] for r in bucket_rows("captest")}
check("i: per-scope cap keeps the newest buckets",
      kept == {"10.0.0.1", "10.0.0.2", "10.0.0.3"})
dw.CONFIG["unresolved"]["max_per_scope"] = saved_cap

saved_dc = dw.CONFIG["unresolved"]["domain_cap"]
dw.CONFIG["unresolved"]["domain_cap"] = 4
dw._replace_unresolved_bucket(
    conn, "captest", "10.0.9.9",
    {"dom%d.example.com" % i: [i + 1, NOW] for i in range(6)}, NOW, NOW)
conn.commit()
summ = json.loads(bucket_rows("captest", "10.0.9.9")[0][5])
check("i: domain summary is bounded with an _other fold",
      len(summ) <= 4 and "_other" in summ)
dw.CONFIG["unresolved"]["domain_cap"] = saved_dc

# ------------------------------------------------- (j) migration safety
path2 = os.path.join(TMP, "state2.db")
old_schema = """
CREATE TABLE pairs (client TEXT, domain TEXT, first_seen INTEGER,
  last_seen INTEGER, recent_count INTEGER, PRIMARY KEY (client, domain));
CREATE TABLE hourly (client TEXT, hour INTEGER, count INTEGER,
  nx INTEGER, PRIMARY KEY (client, hour));
CREATE TABLE clients (client TEXT PRIMARY KEY, first_seen INTEGER,
  name TEXT, mac TEXT);
CREATE TABLE alerts (client TEXT, kind TEXT, akey TEXT, ts INTEGER,
  PRIMARY KEY (client, kind, akey));
CREATE TABLE ip_mac (ip TEXT PRIMARY KEY, mac TEXT, first_seen INTEGER,
  last_seen INTEGER);
CREATE TABLE ip_mac_history (ip TEXT, mac TEXT, valid_from INTEGER,
  valid_to INTEGER, PRIMARY KEY (ip, mac, valid_from));
CREATE TABLE id_clients (identity TEXT PRIMARY KEY, first_seen INTEGER);
CREATE TABLE id_pairs (identity TEXT, domain TEXT, first_seen INTEGER,
  last_seen INTEGER, recent_count INTEGER,
  PRIMARY KEY (identity, domain));
CREATE TABLE bridge_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT,
  queued_at INTEGER, identity TEXT, kind TEXT, event TEXT,
  attempts INTEGER DEFAULT 0, last_error TEXT);
"""
c2 = sqlite3.connect(path2)
c2.executescript(old_schema)
PLANTED = "mac:de:ad:be:ef:00:01"
c2.execute("INSERT INTO id_clients VALUES (?, ?)", (PLANTED, T0 - 60 * DAY))
c2.execute("INSERT INTO ip_mac VALUES (?, ?, ?, ?)",
           ("192.168.50.99", "de:ad:be:ef:00:01", T0 - 10 * DAY, T0))
c2.execute("INSERT INTO ip_mac_history VALUES (?, ?, ?, NULL)",
           ("192.168.50.99", "de:ad:be:ef:00:01", T0 - 10 * DAY))
c2.execute("INSERT INTO id_pairs VALUES (?, ?, ?, ?, ?)",
           (PLANTED, "inherited.example.com", T0 - 50 * DAY, T0, 3))
c2.commit()
c2.close()

saved_path = dw.CONFIG["state_path"]
dw.CONFIG["state_path"] = path2
conn2 = dw._open_state()
tables2 = {r[0] for r in conn2.execute(
    "SELECT name FROM sqlite_master WHERE type = 'table'")}
check("j: migration adds unresolved_buckets",
      "unresolved_buckets" in tables2)
check("j: pre-migration backup was written",
      len(glob.glob(path2 + ".bak-leasefeed-*")) == 1)
check("j: existing MAC identity survives migration",
      conn2.execute("SELECT COUNT(*) FROM id_clients WHERE identity = ?",
                    (PLANTED,)).fetchone()[0] == 1)
mig = load("migrate_lease_feed")
report, affected = mig.provenance_report(conn2)
check("j: provenance scan flags the planted merged identity",
      any(a[0] == PLANTED for a in affected))
conn2.close()
dw.CONFIG["state_path"] = saved_path

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
