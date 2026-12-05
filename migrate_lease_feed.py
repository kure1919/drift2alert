#!/usr/bin/env python3
"""migrate_lease_feed.py — lease-feed 導入に伴う state DB の移行と由来調査。

やること:
  1. 移行前に state DB を丸ごと複写する
     （<state>.pre-lease-feed-<日時>.bak）。
  2. 現行スキーマを適用する（unresolved_buckets の追加のみ。
     既存の MAC identity は消さない）。
  3. 過去の ip->mac 昇格マージ（廃止済み）の痕跡を調査し、影響を受けた
     identity の一覧をレポートする。削除はしない。

由来調査の考え方: 昇格マージは「IP キーで溜まった id_pairs /
id_clients を MAC 側へ寄せる」処理だったため、マージを受けた MAC
identity は、その MAC 自身が初めて観測された時刻（ip_mac /
ip_mac_history の最古）より古い first_seen を持つ。逆に、MAC として
最初から観測されていた identity は first_seen が MAC の初観測以降に
なる。この差分を「継承の痕跡あり」の候補として挙げる。ヒューリスティ
クスであり断定ではない（例: bootstrap の種まき直後に ARP 学習が遅れた
端末でも同じ形になる）。扱いはレポートを読んで人間が判断する。

使い方:
  migrate_lease_feed.py [--state PATH] [--report PATH]
  （--state 省略時は config の state_path。DRIFT2ALERT_STATE でも可）
"""

import os
import shutil
import sys
import time

# drift2alert の CONFIG は import 時に環境変数で決まるため、
# --state を先に拾って DRIFT2ALERT_STATE へ流してから import する。
_argv = sys.argv[1:]
if "--state" in _argv:
    os.environ["DRIFT2ALERT_STATE"] = _argv[_argv.index("--state") + 1]

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import drift2alert as dw  # noqa: E402


def provenance_report(conn):
    """昇格マージの痕跡がある MAC identity の一覧をテキストで返す。"""
    lines = []
    affected = []
    rows = conn.execute(
        "SELECT identity, first_seen FROM id_clients "
        "WHERE identity LIKE 'mac:%' ORDER BY identity").fetchall()
    for ident, fs in rows:
        mac = ident[4:]
        evidence = []
        r = conn.execute(
            "SELECT MIN(valid_from) FROM ip_mac_history WHERE mac = ?",
            (mac,)).fetchone()
        if r and r[0] is not None:
            evidence.append(r[0])
        r = conn.execute(
            "SELECT MIN(first_seen) FROM ip_mac WHERE mac = ?",
            (mac,)).fetchone()
        if r and r[0] is not None:
            evidence.append(r[0])
        if not evidence or fs is None:
            continue
        mac_first = min(evidence)
        if fs < mac_first:
            n_pairs = conn.execute(
                "SELECT COUNT(*) FROM id_pairs WHERE identity = ? "
                "AND first_seen < ?", (ident, mac_first)).fetchone()[0]
            affected.append((ident, fs, mac_first, n_pairs))
    lines.append("== ip->mac promotion-merge provenance scan ==")
    lines.append("MAC identities scanned: %d" % len(rows))
    if not affected:
        lines.append("No identity carries history older than its MAC's "
                     "first observation. Nothing to review.")
        return "\n".join(lines), affected
    lines.append("Identities whose recorded history PREDATES the first "
                 "observation of their own MAC (likely inherited via the "
                 "retired ip->mac promotion merge; heuristic, not proof):")
    for ident, fs, mac_first, n_pairs in affected:
        lines.append(
            "  %s  identity_first_seen=%d  mac_first_observed=%d  "
            "predating_pairs=%d" % (ident, fs, mac_first, n_pairs))
    lines.append("These identities were NOT deleted or modified. "
                 "Options: leave as-is (the traffic really came from that "
                 "IP), or re-learn the identity if the inherited history "
                 "is judged untrustworthy.")
    return "\n".join(lines), affected


def main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", default=dw.CONFIG["state_path"])
    ap.add_argument("--report", default="")
    args = ap.parse_args(argv)
    path = args.state
    if not os.path.exists(path):
        print("migrate_lease_feed: no state DB at %s" % path,
              file=sys.stderr)
        return 1
    stamp = time.strftime("%Y%m%d%H%M%S")
    bak = "%s.pre-lease-feed-%s.bak" % (path, stamp)
    shutil.copy2(path, bak)
    print("backup written: %s" % bak)
    conn = dw._open_state()
    try:
        report, _affected = provenance_report(conn)
    finally:
        conn.close()
    print(report)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        print("report written: %s" % args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
