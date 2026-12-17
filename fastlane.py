#!/usr/bin/env python3
"""drift2alert fast lane: canary + NX-burst detection on a short window.

The main drift2alert run is a 30-minute batch over a 25-hour window: good
for baselines, but a tripwire signal (the activeban canary) or a sudden
NXDOMAIN burst (DGA-style behaviour) should not wait for it. This script
reuses the same collector and the same activeban bridge, but looks only
at the last WINDOW seconds and checks only those two signals:

  - canary: any query for canary.activeban.invalid or a subdomain
  - NX burst: >= NX_BURST_MIN NXDOMAIN replies and >= NX_BURST_RATIO of
    all queries from one device inside the window; the report evidence
    carries the top NX domains and the distinct NX domain count, so
    the verifier can tell OS resolver noise from DGA-shaped labels

It keeps no baseline state. NX-burst suppression timestamps live in a
small JSON file next to the main state DB (fastlane_state.json);
canary suppression is shared with the main lane through the alerts
table (see below). An event is only marked suppressed after a
terminal outcome -- accepted, or definitively refused (logged as
refused, never counted as sent). A retryable refusal, a malformed
or unknown response, and a transport failure record no suppression,
so the detection is retried on the next run instead of being lost
(R99; see drift2alert.classify_activeban_response). Retries carry
the same report_id: canary ids are derived deterministically from
the query identity (shared with the main lane), and an NX burst's
pending report_id is persisted in fastlane_state.json before the
send and cleared on a terminal outcome, so a lost ACK resends the
same report rather than a new detection. Events whose device MAC cannot be resolved are
skipped: enforcement is MAC-keyed, and a guessed identity must never
be reported (see docs/integration.md).

Notifications are left to activeban itself (it announces bans and
releases on Talk). Canary reports are deduplicated against the main
lane by query identity (MAC + domain + last-seen timestamp) through
the shared alerts table in the state DB: whichever lane reports a
probe first records it, and the other lane skips the same query. A
deliberate re-probe is a new query with a new timestamp and reports
normally. (Before this, both lanes reported independently and the
main lane's re-report landed after the 300 s canary TTL, re-firing
as a fresh ban with a duplicate notification and LLM verification;
the same shape of duplicate would also burn downstream escalation
budgets such as flap counts.)

Config: the same config.json as the main lane (the activeban
section gates everything). Usage: fastlane.py [--dry-run]
"""

import importlib.util
import json
import os
import sqlite3
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "drift2alert", os.path.join(_HERE, "drift2alert.py"))
dw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dw)

WINDOW = 900                # 直近15分だけを見る
NX_BURST_MIN = 20           # 窓内の NXDOMAIN 最低件数
NX_BURST_RATIO = 0.5        # 窓内の NXDOMAIN 最低率
NX_SUPPRESS = 3600          # 端末単位の再送抑制: 1時間
# canary の再送抑制は時間窓ではなくクエリ単位で本線と共有する
# （_canary_reported / _record_canary）。

CANARY_DOMAIN = dw.CANARY_DOMAIN


def _is_reverse_domain(domain):
    """PTR 逆引きドメインか。逆引きは「レコードが無い」が正常な答えで
    NXDOMAIN が構造的に多発するため、NX バースト（前方引きの DGA 型を
    狙う検知）の集計からは丸ごと除外する。"""
    d = domain.rstrip(".").lower()
    return d.endswith(".in-addr.arpa") or d.endswith(".ip6.arpa")


# ------------------------------------------------------------------ 抑制

def _state_file():
    return os.path.join(os.path.dirname(dw.CONFIG["state_path"]),
                        "fastlane_state.json")


def load_suppression():
    try:
        with open(_state_file(), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_suppression(data, now):
    # 1日より古い抑制は捨てる（ファイルが育ち続けないように）。
    # Values are suppression timestamps, except pending report_id
    # entries (dicts with a ts) kept for same-id resend (R99).
    def _fresh(v):
        ts = v.get("ts", 0) if isinstance(v, dict) else v
        try:
            return now - ts < 86400
        except TypeError:
            return False
    data = {k: v for k, v in data.items() if _fresh(v)}
    path = _state_file()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def _suppressed(data, key, now, window):
    return now - data.get(key, 0) < window


def _pending_key(key):
    return "pending|" + key


def _pending_report_id(data, key, now):
    """(report_id, first_generated_ts) of an NX detection whose
    outcome is still unknown, or None.

    Reused only within the suppression window measured from the
    first generation: after that, a fresh detection is a new
    episode and must not inherit an id the receiver may already
    have accepted or refused (R99). The ts is the generation time
    and must not be refreshed on resend, or a failure lasting
    longer than the window would keep the stale id alive
    indefinitely (R99-2).
    """
    entry = data.get(_pending_key(key))
    if isinstance(entry, dict) \
            and isinstance(entry.get("report_id"), str) \
            and entry["report_id"]:
        try:
            if now - entry["ts"] < NX_SUPPRESS:
                return entry["report_id"], entry["ts"]
        except (KeyError, TypeError):
            pass
    return None


# ------------------------------------------------------------------ 同定

def load_ip_mac():
    """本レーンが学習した ip_mac を state DB から読み取り専用で引く。"""
    out = {}
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % dw.CONFIG["state_path"],
                               uri=True)
        try:
            for ip, mac in conn.execute("SELECT ip, mac FROM ip_mac"):
                out[ip] = mac.lower()
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return out


# ループバックは LAN の端末ではない。本レーンは本線 run() の
# SELF_IPS フィルタを通らないので、ここで同じ除外を効かせる。
_NULL_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}


def _is_self_ip(ip):
    return ip in dw.SELF_IPS or ip.startswith("127.")


def resolve_mac(ip, info, ip_mac):
    mac = ip_mac.get(ip) or (info.get(ip) or {}).get("mac") or ""
    mac = mac.lower()
    if not dw._MAC_RE.match(mac) or mac in _NULL_MACS:
        # 形式は合っていても全ゼロ/ブロードキャストは端末の MAC では
        # ない（FTL は 127.0.0.1 の MAC として全ゼロを返す）。
        # 「解決できない」として扱い、推測で報告しない。
        return ""
    return mac


def _resolve(ip, info, ip_mac, resolver, ts):
    """同定は本線と共通の規則で行う（R03）。

    lease-feed 有効時は本線と同じ Resolver をイベント時刻で引く
    （鮮度・競合・スコープの規則も本線と同一）。無効時は従来通り
    本線が学習した ip_mac と Pi-hole の端末情報で引く。
    """
    if resolver is not None:
        return resolver.resolve(ip, ts) or ""
    return resolve_mac(ip, info, ip_mac)


class _NullResolver:
    """lease-feed 有効時に Resolver を組み立てられなかった場合の番兵。

    全クライアントを未解決として扱う。旧 ip_mac 経路へフォール
    バックすると鮮度管理を迂回し、期限切れの対応で報告しかねない
    ため、lease-feed 有効時は「引けない」側に倒す（R18）。
    lease-feed 無効時はそもそも Resolver を使わず、従来経路が
    通常経路である（_build_resolver が None を返す）。
    """

    def resolve(self, ip, ts):
        return None


def _build_resolver(now, client_info=None):
    """fastlane の同定経路を決める（R18）。

    lease-feed 有効で組み立てに成功すれば本線共通の Resolver、
    失敗すれば _NullResolver（全て未解決として扱い、旧経路には
    戻さない）、lease-feed 無効なら None（従来経路が通常経路）。
    """
    if not dw.CONFIG["lease_feed"]["enabled"]:
        return None
    try:
        return dw._make_resolver(now, client_info=client_info)
    except Exception as e:
        print("fastlane: resolver unavailable (%s); treating all "
              "clients as unresolved this run (no legacy fallback "
              "while lease-feed is enabled)" % e, file=sys.stderr)
        return _NullResolver()


# ------------------------------------------------------------------ 検知

def find_canary(pairs, info, ip_mac, now, resolver=None):
    """canary 宛のペアを (mac, ip, name, domain, count, last_seen) で返す。

    重複排除はここでは行わない。送信直前に共有 alerts テーブルで
    クエリ単位に判定する（_canary_reported）。
    """
    out = []
    for (ip, domain), (count, _nx, _f, _l) in pairs.items():
        if _is_self_ip(ip):
            continue
        if domain != CANARY_DOMAIN and not domain.endswith("." + CANARY_DOMAIN):
            continue
        mac = _resolve(ip, info, ip_mac, resolver, _l)
        if not mac:
            print("fastlane: canary from %s skipped (no MAC)" % ip,
                  file=sys.stderr)
            continue
        name = (info.get(ip) or {}).get("name", "")
        out.append((mac, ip, name, domain, count, _l))
    return out


# ------------------------------------------------------------------ canary 重複排除（本線と共有）

def _canary_alert_conn(read_only):
    path = dw.CONFIG["state_path"]
    if read_only:
        return sqlite3.connect("file:%s?mode=ro" % path, uri=True,
                               timeout=5)
    conn = sqlite3.connect(path, timeout=5)
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def _canary_reported(mac, domain, last_seen, now):
    """このクエリを本線か fastlane のどちらかが報告済みか。

    読めない場合は「未報告」として扱う（報告側に倒す。最悪でも
    従来通りの重複が1回出るだけで、報告が失われるよりよい）。
    両レーンが同時に走った場合の競合は残るが、結果は従来の
    重複1回で、頻度はタイマーの衝突時に限られる。
    """
    client, akey = dw.canary_alert_key(mac, domain, last_seen)
    try:
        conn = _canary_alert_conn(read_only=True)
        try:
            row = conn.execute(
                "SELECT ts FROM alerts WHERE client = ?"
                " AND kind = 'CANARY' AND akey = ?",
                (client, akey)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as e:
        print("fastlane: canary dedupe check failed (%s); reporting "
              "anyway" % e, file=sys.stderr)
        return False
    return row is not None and row[0] >= now - 86400


def _record_canary(mac, domain, last_seen, now):
    """送信成功した canary を共有 alerts テーブルに記録する。

    記録に失敗しても報告自体は済んでいるので致命ではない
    （本線が同じクエリを再報告する可能性が残るだけ）。
    """
    client, akey = dw.canary_alert_key(mac, domain, last_seen)
    try:
        conn = _canary_alert_conn(read_only=False)
        try:
            with conn:
                conn.execute(
                    "INSERT OR REPLACE INTO alerts"
                    " (client, kind, akey, ts) VALUES (?, 'CANARY', ?, ?)",
                    (client, akey, now))
        finally:
            conn.close()
    except sqlite3.Error as e:
        print("fastlane: canary dedupe record failed (%s)" % e,
              file=sys.stderr)


def find_nx_burst(pairs, info, ip_mac, suppressed, now, resolver=None):
    """端末単位で窓内の (合計, NX) を集め、バーストを返す。

    戻り値には NX のドメイン内訳（上位と相異数）も含める。件数と率
    だけでは、判定側が「OS の名前解決ノイズ（サフィックス探索や
    WPAD 等）」と「DGA 型のランダムラベル」を区別できないため。
    """
    per = {}
    nx_domains = {}
    last_ts = {}
    for (ip, domain), (count, nx, _f, _l) in pairs.items():
        if _is_reverse_domain(domain):
            continue
        a = per.setdefault(ip, [0, 0])
        a[0] += count
        a[1] += nx
        if _l > last_ts.get(ip, 0):
            last_ts[ip] = _l
        if nx > 0:
            nx_domains.setdefault(ip, []).append((domain, nx))
    out = []
    for ip, (total, nx) in per.items():
        if _is_self_ip(ip):
            continue
        if nx < NX_BURST_MIN or total == 0 or nx / total < NX_BURST_RATIO:
            continue
        mac = _resolve(ip, info, ip_mac, resolver, last_ts.get(ip, now))
        if not mac:
            print("fastlane: NX burst from %s skipped (no MAC)" % ip,
                  file=sys.stderr)
            continue
        if _suppressed(suppressed, "nx|%s" % mac, now, NX_SUPPRESS):
            continue
        name = (info.get(ip) or {}).get("name", "")
        doms = sorted(nx_domains.get(ip, []), key=lambda t: -t[1])
        out.append((mac, ip, name, total, nx, doms[:10], len(doms)))
    return out


# ------------------------------------------------------------------ 送信

def canary_event(mac, ip, name, domain, count, last_seen=None):
    test_id = ""
    if domain != CANARY_DOMAIN:
        test_id = domain[: -len(CANARY_DOMAIN)].rstrip(".").split(".")[0]
    event = {"device": {"mac": mac, "ip": ip, "name": name},
            "trigger": "canary", "reason": "canary test probe (fast lane)",
            "ttl": dw.CONFIG["activeban"]["canary_ttl_seconds"],
            "evidence": {"canary_domain": domain, "test_id": test_id,
                         "recent": {"window_seconds": WINDOW,
                                    "counts": {"queries": count}}}}
    if last_seen is not None:
        # Same deterministic id as the main lane for this query.
        event["report_id"] = dw.canary_report_id(mac, domain,
                                                 last_seen)
    return dw._ensure_report_id(event)


def nx_event(mac, ip, name, total, nx, top_nx=(), nx_distinct=0,
             report_id=None):
    ratio = round(nx / total, 4) if total else 0.0
    event = {"device": {"mac": mac, "ip": ip, "name": name},
            "trigger": "behavior",
            "reason": ("NXDOMAIN burst (fast lane): %d NX of %d queries "
                       "in %d min (%.0f%%)"
                       % (nx, total, WINDOW // 60, ratio * 100)),
            "ttl": dw.CONFIG["activeban"]["ttl_seconds"],
            "evidence": {"recent": {"window_seconds": WINDOW,
                                    "counts": {"queries": total, "nx": nx},
                                    "nx_ratio": ratio,
                                    "top_nx_domains": [
                                        {"domain": d, "nx": c}
                                        for d, c in top_nx],
                                    "nx_distinct_domains": nx_distinct},
                         "baseline": None,
                         "baseline_note": "fast lane: short window, "
                                          "no baseline attached"}}
    if report_id:
        event["report_id"] = report_id
    return dw._ensure_report_id(event)


def run(now, dry_run=False):
    cfg = dw.CONFIG["activeban"]
    if not cfg["enabled"]:
        print("fastlane: activeban bridge disabled; nothing to do",
              file=sys.stderr)
        return 0
    data = dw.collect_all(now - WINDOW, now)
    pairs, info = data["pairs"], data["client_info"]
    ip_mac = load_ip_mac()
    # lease-feed 有効時は本線と同じ Resolver で同定する（R03）。
    # 組み立て失敗時の扱いは _build_resolver の R18 規則に従う。
    resolver = _build_resolver(now, client_info=info)
    suppressed = load_suppression()
    sent = 0
    # jobs: (JSON 抑制キー or None, event, canary 識別子 or None)
    jobs = []
    if cfg["canary"]:
        for mac, ip, name, domain, count, last_seen in find_canary(
                pairs, info, ip_mac, now, resolver=resolver):
            if _canary_reported(mac, domain, last_seen, now):
                continue
            jobs.append((None,
                         canary_event(mac, ip, name, domain, count,
                                      last_seen=last_seen),
                         (mac, domain, last_seen)))
    if "NX_SPIKE" in cfg["report_kinds"]:
        for mac, ip, name, total, nx, top_nx, nx_distinct in find_nx_burst(
                pairs, info, ip_mac, suppressed, now, resolver=resolver):
            jobs.append(("nx|%s" % mac,
                         nx_event(mac, ip, name, total, nx,
                                  top_nx, nx_distinct),
                         None))
    for key, event, canary in jobs:
        label = key if key is not None else "canary|%s|%s|%d" % canary
        if dry_run:
            print("fastlane dry-run: %s"
                  % json.dumps(event, ensure_ascii=False), file=sys.stderr)
            sent += 1
            continue
        if key is not None:
            # Persist the pending report_id before sending (R99):
            # if the ACK is lost or this process dies, the retry of
            # the same detection resends the same id. Canary ids
            # are deterministic from the query, so they need no
            # pending entry.
            pending = _pending_report_id(suppressed, key, now)
            if pending:
                event["report_id"] = pending[0]
            # ts stays at first generation on resend (R99-2): the
            # reuse window is measured from when the id was made,
            # not from the latest retry.
            suppressed[_pending_key(key)] = {
                "report_id": event["report_id"],
                "ts": pending[1] if pending else now}
            try:
                save_suppression(suppressed, now)
            except OSError as e:
                # Persistence is best-effort here: failing to record
                # the pending id must not block the report itself.
                print("fastlane: pending report_id save failed (%s); "
                      "sending anyway" % e, file=sys.stderr)
        try:
            res = dw.send_activeban(event)
        except Exception as e:
            # Transport failure / unknown outcome: record no
            # suppression, so the next run retries (same id).
            print("fastlane: send failed (%s): %s" % (label, e),
                  file=sys.stderr)
            continue
        outcome = dw.classify_activeban_response(res)
        if outcome == "retryable":
            # Retryable refusal or malformed/unknown response:
            # not delivered, no suppression recorded (R99).
            print("fastlane: send failed (%s): retryable/unknown "
                  "response: %s"
                  % (label, json.dumps(res, ensure_ascii=False)[:200]),
                  file=sys.stderr)
            continue
        # Terminal outcome: suppression is recorded for both, but
        # a definitive refusal is logged as refused and is not
        # counted as sent.
        if canary is not None:
            _record_canary(canary[0], canary[1], canary[2], now)
        if key is not None:
            suppressed[key] = now
            suppressed.pop(_pending_key(key), None)
        if outcome == "refused":
            print("fastlane report refused (%s): %s"
                  % (label, json.dumps(res, ensure_ascii=False)),
                  file=sys.stderr)
            continue
        print("fastlane report (%s): %s"
              % (label, json.dumps(res, ensure_ascii=False)),
              file=sys.stderr)
        sent += 1
    if not dry_run:
        save_suppression(suppressed, now)
    return sent


def main(argv):
    # R67: respect enabled_sensors even on direct invocation, so a
    # portscan-only host never runs DNS detection via fastlane.
    if "dns" not in dw.CONFIG.get("enabled_sensors", ["dns"]):
        print("fastlane: dns sensor disabled by enabled_sensors",
              file=sys.stderr)
        return 0
    dry_run = "--dry-run" in argv
    run(int(time.time()), dry_run=dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
