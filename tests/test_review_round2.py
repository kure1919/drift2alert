#!/usr/bin/env python3
"""Regression tests for the 2026-12-05 re-review items R11-R14.

  R11 identity age comes from id_clients (identity-keyed), not from
      the IP-keyed ip_mac table: when MAC-A moves IP-1 -> IP-2 and
      MAC-B later takes IP-1, the ip_mac row for IP-1 is overwritten
      and MAC-A's earliest evidence disappears with it. MAC-A's age
      must stay at its own day 0, and MAC-B's age must start at its
      own first observation (no inheritance, R04 preserved).
  R12 the unresolved bucket summary is replaced wholesale from the
      current collection window: the "_other" overflow is rebuilt
      from the window's folded domains on every merge (never
      accumulated), and domains that leave the window leave the
      summary.
  R13 neighbor observations are the *current* table: they must not
      resolve events older than the collection window (25h). A past
      event keeps the attribution of the snapshot taken at its time,
      even when today's neighbor table disagrees; neighbor still
      applies inside the window.
  R14 MAC validity (format + all-zero/broadcast) is enforced at the
      resolver boundary, so every path — main lane and fastlane —
      refuses invalid MACs coming from a feed or a static map.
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
T0 = 1_800_000_000
conn = dw._open_state()


def combined(pairs, hourly=None):
    return {"pairs": pairs, "hourly": hourly or {}, "client_info": {}}


class StubResolver:
    """merge() 用の最小 resolver: 固定マッピングだけを返す。"""

    def __init__(self, mapping):
        self.mapping = mapping

    def resolve(self, ip, ts):
        return self.mapping.get(ip)


def bucket(scope, ip):
    return conn.execute(
        "SELECT first_seen, last_seen, query_count, domain_summary "
        "FROM unresolved_buckets WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()


# ------------------------------------------------------------ R11
IP1, IP2 = "192.168.20.11", "192.168.20.12"
MAC_A, MAC_B = "aa:bb:cc:dd:ee:a1", "aa:bb:cc:dd:ee:b1"
# day 0: MAC-A starts using IP-1
dw.merge(conn, combined({
    (IP1, "a.example.com"): (5, 0, T0, T0 + 100),
}), {IP1: MAC_A}, T0, resolver=StubResolver({IP1: MAC_A}))
conn.commit()
check("R11: a new identity's age starts at its own first observation",
      dw._identity_known_since(conn, "mac:" + MAC_A) == T0)
# day 30: MAC-A moves to IP-2
dw.merge(conn, combined({
    (IP2, "a2.example.com"): (5, 0, T0 + 30 * DAY, T0 + 30 * DAY + 100),
}), {IP2: MAC_A}, T0 + 30 * DAY, resolver=StubResolver({IP2: MAC_A}))
conn.commit()
check("R11: moving to another IP does not change the age",
      dw._identity_known_since(conn, "mac:" + MAC_A) == T0)
# day 31: MAC-B takes over IP-1 (the ip_mac row for IP-1 is overwritten)
dw.merge(conn, combined({
    (IP1, "b.example.com"): (5, 0, T0 + 31 * DAY, T0 + 31 * DAY + 100),
}), {IP1: MAC_B}, T0 + 31 * DAY, resolver=StubResolver({IP1: MAC_B}))
conn.commit()
row = conn.execute("SELECT mac FROM ip_mac WHERE ip = ?", (IP1,)).fetchone()
check("R11: setup sanity - the ip_mac row for IP-1 now belongs to B",
      row is not None and row[0] == MAC_B)
check("R11: MAC-A's age survives B taking over its old IP",
      dw._identity_known_since(conn, "mac:" + MAC_A) == T0)
check("R11: id_clients (the gate's input) also keeps MAC-A at day 0",
      conn.execute("SELECT first_seen FROM id_clients WHERE identity = ?",
                   ("mac:" + MAC_A,)).fetchone()[0] == T0)
check("R11: MAC-B's age starts at its own day 31 (no inheritance)",
      dw._identity_known_since(conn, "mac:" + MAC_B) == T0 + 31 * DAY)

# fallback: an identity known only from ip_mac (no id_clients row,
# e.g. a pre-id_clients DB) still gets an age; unknown identity -> None
saved_path = dw.CONFIG["state_path"]
dw.CONFIG["state_path"] = os.path.join(TMP, "fallback.db")
conn_fb = dw._open_state()
dw._record_ip_mac(conn_fb, "192.168.20.19", "aa:bb:cc:dd:ee:f1",
                  T0 + 2 * DAY)
conn_fb.commit()
check("R11: fallback to ip_mac when id_clients has no row",
      dw._identity_known_since(conn_fb, "mac:aa:bb:cc:dd:ee:f1")
      == T0 + 2 * DAY)
check("R11: unknown identity has no age (no crash)",
      dw._identity_known_since(conn_fb, "mac:aa:bb:cc:dd:ee:ff") is None)
conn_fb.close()
dw.CONFIG["state_path"] = saved_path

# ------------------------------------------------------------ R12
IP_U = "192.168.20.21"
res_empty = R.Resolver(scope_map=dw.CONFIG["network_scopes"],
                       default_scope=dw.CONFIG["default_scope"])
saved_cap = dw.CONFIG["unresolved"]["domain_cap"]
dw.CONFIG["unresolved"]["domain_cap"] = 4
w1 = {(IP_U, "d%d.example.com" % i): (c, 0, T0, T0 + 100)
      for i, c in ((1, 60), (2, 50), (3, 40), (4, 30), (5, 20), (6, 10))}
dw.merge(conn, combined(w1), {}, T0, resolver=res_empty)
conn.commit()
b = bucket("vlan20", IP_U)
summ = json.loads(b[3]) if b else {}
check("R12: overflow folds into _other built from this window",
      b is not None and b[2] == 210
      and summ.get("_other", [0])[0] == 60
      and set(summ) == {"d1.example.com", "d2.example.com",
                        "d3.example.com", "_other"})
dw.merge(conn, combined(w1), {}, T0, resolver=res_empty)   # same log again
conn.commit()
b2 = bucket("vlan20", IP_U)
summ2 = json.loads(b2[3]) if b2 else {}
check("R12: re-collecting the same log does not grow _other",
      b2 is not None and b2[2] == 210 and summ2 == summ)
w2 = {(IP_U, "d1.example.com"): (5, 0, T0 + 200, T0 + 300),
      (IP_U, "d7.example.com"): (7, 0, T0 + 200, T0 + 300)}
dw.merge(conn, combined(w2), {}, T0 + 300, resolver=res_empty)
conn.commit()
b3 = bucket("vlan20", IP_U)
summ3 = json.loads(b3[3]) if b3 else {}
check("R12: domains that left the window leave the summary",
      b3 is not None and b3[2] == 12
      and set(summ3) == {"d1.example.com", "d7.example.com"})
check("R12: a surviving domain keeps its original first_seen",
      summ3.get("d1.example.com", [0, None])[1] == T0)
dw.CONFIG["unresolved"]["domain_cap"] = saved_cap

# ------------------------------------------------------------ R13
IP_N, MAC_S, MAC_N = "192.168.20.31", "aa:bb:cc:dd:ee:31", "aa:bb:cc:dd:ee:32"
NOW3 = T0 + 100 * DAY
store13 = R.SnapshotStore(os.path.join(TMP, "r13"),
                          freshness_seconds=30 * DAY,
                          retention_seconds=300 * DAY)
lease = "%d %s %s host -\n" % (NOW3 + 365 * DAY, MAC_S, IP_N)
store13.ingest_text(lease, T0)                # snapshot at the event's time
store13.ingest_text(lease, NOW3 - 100)        # and a current one
nobs = [R.AddressBindingObservation("", IP_N, MAC_N, "neighbor",
                                    NOW3, None, "neigh")]
res13 = R.Resolver(observations=nobs, store=store13,
                   scope_map=dw.CONFIG["network_scopes"],
                   default_scope=dw.CONFIG["default_scope"])
check("R13: a past event is decided by its own snapshot, not today's "
      "neighbor table",
      res13.resolve(IP_N, T0 + 10) == MAC_S)
check("R13: neighbor still applies to current events (best effort kept)",
      res13.resolve(IP_N, NOW3) == MAC_N)
dw.merge(conn, combined({
    (IP_N, "past.example.com"): (4, 0, T0, T0 + 50),
}), {}, NOW3, resolver=res13)
conn.commit()
check("R13: merge attributes the past event to the snapshot's MAC",
      "past.example.com" in {r[0] for r in conn.execute(
          "SELECT domain FROM id_pairs WHERE identity = ?",
          ("mac:" + MAC_S,))}
      and "past.example.com" not in {r[0] for r in conn.execute(
          "SELECT domain FROM id_pairs WHERE identity = ?",
          ("mac:" + MAC_N,))})

# ------------------------------------------------------------ R14
IP_V, MAC_V = "192.168.20.41", "aa:bb:cc:dd:ee:41"
res_bc = R.Resolver(static_map={IP_V: "ff:ff:ff:ff:ff:ff"},
                    scope_map=dw.CONFIG["network_scopes"],
                    default_scope=dw.CONFIG["default_scope"])
check("R14: a broadcast MAC from the static map never resolves",
      res_bc.resolve(IP_V, T0) is None)
store14 = R.SnapshotStore(os.path.join(TMP, "r14"),
                          freshness_seconds=3600,
                          retention_seconds=30 * DAY)
store14.ingest_text("%d %s %s host -\n" % (T0 + 10000,
                                           "00:00:00:00:00:00", IP_V), T0)
res_zero = R.Resolver(store=store14,
                      scope_map=dw.CONFIG["network_scopes"],
                      default_scope=dw.CONFIG["default_scope"])
check("R14: an all-zero MAC from a lease snapshot never resolves",
      res_zero.resolve(IP_V, T0 + 10) is None)
res_nb = R.Resolver(
    observations=[R.AddressBindingObservation(
        "", IP_V, "ff:ff:ff:ff:ff:ff", "neighbor", T0, None, "neigh")],
    scope_map=dw.CONFIG["network_scopes"],
    default_scope=dw.CONFIG["default_scope"])
check("R14: a broadcast MAC from the neighbor table never resolves",
      res_nb.resolve(IP_V, T0) is None)
fl = load("fastlane")
pairs_fl = {(IP_V, "nx%d.example.com" % i): (1, 1, T0 - 300, T0 - 60)
            for i in range(30)}
check("R14: fastlane does not report a broadcast MAC from the feed",
      fl.find_nx_burst(pairs_fl, {}, {}, {}, T0, resolver=res_bc) == [])
res_ok = R.Resolver(static_map={IP_V: MAC_V},
                    scope_map=dw.CONFIG["network_scopes"],
                    default_scope=dw.CONFIG["default_scope"])
out = fl.find_nx_burst(pairs_fl, {}, {}, {}, T0, resolver=res_ok)
check("R14: fastlane still reports a valid MAC from the same path",
      [o[0] for o in out] == [MAC_V])

failed = [n for n, ok in results if not ok]
print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
