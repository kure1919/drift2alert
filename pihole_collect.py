#!/usr/bin/env python3
"""pihole_collect.py — Pi-hole FTL DB から集計済みクエリ統計を取り出す（読み取り専用）。

監視ホスト側の drift2alert.py が ssh 経由で標準入力に流し込み、各ノード上で実行する。
ノード側にファイルを置く必要はない。

使い方:
  python3 - --db /srv/pi-hole/etc-pihole/pihole-FTL.db --start EPOCH --end EPOCH
  python3 - --db ... --nx-segments '[[client, start, end], ...]'
                                        # NX ドメイン別件数（判断材料用）
  python3 - --db ... --domain-segments '[[client, start, end], ...]'
                                        # 全ドメイン別件数+reply_type別（同上）
  python3 - --db ... --selftest        # スキーマ解決＋実集計の疎通確認
  python3 - --db ... --schema          # 全テーブルとカラムを JSON で出す

出力 (通常モード): JSON 1オブジェクト
  {"pairs":  [[client, domain, count, nx_count, first_ts, last_ts], ...],
   "hourly": [[client, hour_epoch, count, nx_count], ...],
   "client_info": {ip: {"name": DHCPホスト名など, "mac": MACアドレス}, ...}}

出力 (--nx-segments): {"nx_domains": [[domain, nx_count], ...]（全件）,
  "nx_total": 合計, "truncated": 上限で切り捨てたか}
出力 (--domain-segments): {"domains": [[domain, count, nx_count], ...]（全件）,
  "total": 合計, "nx_total": NX 合計（reply_type が無ければ null）,
  "reply_types": {FTL reply_type コード文字列: 件数}（無ければ null）、
  "distinct_domains": ユニーク数（切り捨て前）, "truncated": 同上,
  "unnamed_total": ドメイン名が空/非文字列で domains に載せられなかった
  件数（total / reply_types には含まれる。R103）}
  reply_type は FTL 内部コードの生値で、DNS RCODE ではない。意味が
  確定しているのは 2 = NXDOMAIN だけなので、他コードへ勝手に名前を
  付けない（呼び出し側・LLM へも生コードのまま渡す）。
  segments は「この client のこの時間帯だけ」という帰属区間の列で、
  呼び出し側（drift2alert）が検知時の帰属記録から作る。現在の
  MAC/IP 対応で過去ログを引き直さないための形。

FTL v6 (query_storage + domain_by_id / client_by_id) と
v5 (queries テーブル) の両スキーマに対応する。テーブル・カラム・
外部キーは sqlite_master / PRAGMA で全て自動解決する
（カラム名を決め打ちしない）。標準ライブラリのみ。
"""

import argparse
import json
import sqlite3
import sys
import time

# FTL の reply_type: 2 = NXDOMAIN
NXDOMAIN_REPLY_TYPE = 2


def open_db(path):
    """まず読み取り専用で開き、ダメなら通常オープンにフォールバックする。

    WAL モードの DB は読み取り専用接続だと -shm を触れずに失敗することがある。
    その場合でも本スクリプトは SELECT しか発行しないので安全。
    """
    try:
        return sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    except sqlite3.Error:
        db = sqlite3.connect(path)
        # フォールバックでも書き込みはしない。query_only を明示して
        # 「読み取り専用監視」の保証を接続レベルで担保する。
        db.execute("PRAGMA query_only = ON")
        return db


def table_names(db):
    rows = db.execute(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
    ).fetchall()
    return {r[0] for r in rows}


def columns(db, table):
    return [r[1] for r in db.execute("PRAGMA table_info(%s)" % table)]


def _text_column(db, table):
    """id 以外で最初のカラムを返す（*_by_id テーブルの文字列カラム推定）。"""
    for c in columns(db, table):
        if c != "id":
            return c
    return "id"


def _fk_column(db, table, by_table):
    """PRAGMA foreign_key_list で by_table を参照すると宣言されたカラム。"""
    try:
        for row in db.execute("PRAGMA foreign_key_list(%s)" % table):
            if row[2] == by_table:  # (id, seq, table, from, to, ...)
                return row[3]
    except sqlite3.Error:
        pass
    return None


def _column_type(db, table, column):
    """PRAGMA table_info の宣言型（大文字）を返す。無ければ空文字。"""
    for r in db.execute("PRAGMA table_info(%s)" % table):
        if r[1] == column:
            return (r[2] or "").upper()
    return ""


def _expr_for(db, table, by_table, candidates, joins, alias):
    """値の式を返す。JOIN が要るスキーマでは JOIN を組み立てる。

    判定の要点: 値カラムそのもの（domain / client）と、ID 参照を
    取り違えないこと。実在する FTL スキーマには両方の形がある:
      - domain / client が TEXT 型 → 値そのもの（JOIN してはいけない。
        id と突き合わせると全行が落ち、空の集計になる）
      - domain_id 等の *_id カラム、または domain / client が INTEGER 型
        → by_id テーブルへの id 参照（JOIN しなければ id の数字が
        そのまま「ドメイン」として集計され、中身がゴミになる）
    FTL v6 の query_storage は後者で、domain / client という名前の
    INTEGER カラムに id が入る（FK 宣言は無い）。よって判定は
    「FK 宣言 / *_id カラムの実在 / 値カラムの宣言型が INTEGER」の
    いずれかで JOIN とする。名前と存在だけでは決めない。
    """
    tables = table_names(db)
    cols = set(columns(db, table))
    id_cands = [c for c in candidates if c.endswith("_id")]
    plain = [c for c in candidates if not c.endswith("_id")]
    link = _fk_column(db, table, by_table)
    if link is None:
        link = next((c for c in id_cands if c in cols), None)
    if link is None:
        for cand in plain:
            if cand in cols and "INT" in _column_type(db, table, cand):
                link = cand
                break
    if by_table in tables and link:
        text = _text_column(db, by_table)
        joins.append("JOIN %s %s ON %s.id = q.%s" % (by_table, alias, alias, link))
        return "%s.%s" % (alias, text)
    for cand in plain:
        if cand in cols:
            return "q.%s" % cand
    if link:
        return "q.%s" % link
    raise SystemExit(
        "cannot resolve value column for %s (run with --schema and report the output)"
        % by_table
    )


def resolve_schema(db):
    """集計クエリの部品を解決する。

    戻り値: (from_sql, domain_expr, client_expr, has_reply_type, table)
    """
    tables = table_names(db)
    if "query_storage" in tables:
        qcols = set(columns(db, "query_storage"))
        joins = []
        domain_expr = _expr_for(
            db, "query_storage", "domain_by_id", ("domain_id", "domain"), joins, "d"
        )
        client_expr = _expr_for(
            db, "query_storage", "client_by_id", ("client_id", "client"), joins, "c"
        )
        from_sql = "query_storage q " + " ".join(joins)
        return from_sql, domain_expr, client_expr, ("reply_type" in qcols), "query_storage"
    if "queries" in tables:
        qcols = set(columns(db, "queries"))
        return "queries q", "q.domain", "q.client", ("reply_type" in qcols), "queries"
    raise SystemExit("query table not found: no query_storage / queries table")


def client_info(db):
    """クライアント IP → {name, mac} の対応表（取れる範囲で）。

    FTL v6 の network / network_addresses（DHCP ホスト名と MAC）と、
    client_by_id.name を候補にする。テーブルやカラムが無ければ空で返す
    （本体の集計は止めない）。
    """
    info = {}
    tables = table_names(db)
    if "network_addresses" in tables and "network" in tables:
        try:
            # lastSeen は Resolver の ftl_client 観測の鮮度判定に使う。
            # カラムが無いスキーマでは 0（不明）として扱う。
            seen_expr = ("na.lastSeen"
                         if "lastSeen" in columns(db, "network_addresses")
                         else "0")
            rows = db.execute(
                "SELECT na.ip, na.name, n.hwaddr, %s FROM network_addresses na "
                "JOIN network n ON n.id = na.network_id ORDER BY 4"
                % seen_expr
            ).fetchall()
            for ip, name, mac, last_seen in rows:
                entry = info.setdefault(
                    ip, {"name": "", "mac": "", "last_seen": 0})
                if name:
                    entry["name"] = name
                # Docker 版 FTL は LAN の ARP が見えず、MAC 不明の端末には
                # hwaddr に "ip-<アドレス>" という仮置き文字列を入れる。
                # それは MAC ではないので取り込まない。MAC と観測時刻は
                # 一組で更新し、古い MAC に新しい時刻を付けない（R33）。
                ts = int(last_seen or 0)
                if mac and not mac.startswith("ip-") \
                        and (not entry["mac"] or ts >= entry["last_seen"]):
                    entry["mac"] = mac
                    entry["last_seen"] = ts
        except sqlite3.Error:
            pass
    if "client_by_id" in tables and "name" in columns(db, "client_by_id"):
        try:
            rows = db.execute("SELECT ip, name FROM client_by_id").fetchall()
            for ip, name in rows:
                if name:
                    info.setdefault(ip, {"name": "", "mac": ""})["name"] = name
        except sqlite3.Error:
            pass
    return info


def collect(db, start, end):
    from_sql, domain_expr, client_expr, has_reply, table = resolve_schema(db)
    nx_expr = (
        "SUM(CASE WHEN q.reply_type = %d THEN 1 ELSE 0 END)" % NXDOMAIN_REPLY_TYPE
        if has_reply
        else "0"
    )
    pairs_sql = """
        SELECT {client}, {domain}, COUNT(*), {nx}, MIN(q.timestamp), MAX(q.timestamp)
        FROM {frm}
        WHERE q.timestamp >= ? AND q.timestamp < ?
        GROUP BY 1, 2
    """.format(client=client_expr, domain=domain_expr, nx=nx_expr, frm=from_sql)
    pairs = [list(r) for r in db.execute(pairs_sql, (start, end)).fetchall()]

    hourly_sql = """
        SELECT {client}, (CAST(q.timestamp AS INTEGER) / 3600) * 3600, COUNT(*), {nx}
        FROM {frm}
        WHERE q.timestamp >= ? AND q.timestamp < ?
        GROUP BY 1, 2
    """.format(client=client_expr, nx=nx_expr, frm=from_sql)
    hourly = [list(r) for r in db.execute(hourly_sql, (start, end)).fetchall()]
    out = {"pairs": pairs, "hourly": hourly, "client_info": client_info(db)}
    warnings = []
    if not has_reply:
        # reply_type が無い DB では NX を数えられない。0 を黙って返すと
        # 「静か」と「測れていない」が区別できなくなるので、警告として
        # 呼び出し側に伝える（NX 系の検知はこのノードでは盲目になる）。
        warnings.append(
            "no reply_type column: NXDOMAIN counts are 0 on this node; "
            "NX-based detection is blind here"
        )
    raw = db.execute(
        "SELECT COUNT(*) FROM %s WHERE timestamp >= ? AND timestamp < ?" % table,
        (start, end),
    ).fetchone()[0]
    if raw > 0 and not pairs:
        # 生行はあるのに集計が空 = スキーマ解決の取り違え等で盲目に
        # なっている疑いが濃い。これも黙らない。
        warnings.append(
            "aggregation produced 0 pairs from %d raw rows in window; "
            "schema resolution may be wrong on this node" % raw
        )
    if pairs and any(not isinstance(r[1], str) or not isinstance(r[0], str)
                     for r in pairs):
        # 解決後のドメイン/クライアントが文字列でない = id の数字を
        # 値として集計している。件数は正常に見えるため、0件警告では
        # 捕捉できない（2026-11-27 の移行後に実際に踏んだ形）。
        warnings.append(
            "aggregated domain/client values are not text; "
            "schema resolution is treating by_id references as raw values"
        )
    if warnings:
        out["warnings"] = warnings
    return out


# NX ドメイン別件数の返却上限。これを超えたら truncated を立てて
# 上位だけ返し、呼び出し側は「不完全な集計」として扱う（distinct は
# 下限値になる）。通常の 24h 窓で届く値ではない。
NX_DOMAIN_CAP = 100000
# 帰属区間の上限（argv 長とクエリ数の暴走防止）。privacy アドレスの
# ローテーションが激しい端末でも 24h ならこの桁には届かない。
NX_SEGMENT_CAP = 10000


def _clean_segments(segments):
    if not isinstance(segments, list) or len(segments) > NX_SEGMENT_CAP:
        raise ValueError("invalid segments")
    cleaned = []
    for seg in segments:
        if (not isinstance(seg, (list, tuple)) or len(seg) != 3
                or not isinstance(seg[0], str) or not seg[0]
                or len(seg[0]) > 64):
            raise ValueError("invalid segment: %r" % (seg,))
        start, end = int(seg[1]), int(seg[2])
        if end <= start:
            continue
        cleaned.append((seg[0], start, end))
    return cleaned


def _segment_chunks(cleaned, client_expr):
    """区間を OR 条件で束ねた (conds, params) を分割して yield する。

    区間ごとにクエリを分けると区間数だけ FTL を走査する。変数上限
    （古い SQLite で 999）に触れないよう 100 区間ずつに切る。
    """
    for i in range(0, len(cleaned), 100):
        chunk = cleaned[i:i + 100]
        conds = " OR ".join(
            "(%s = ? AND q.timestamp >= ? AND q.timestamp < ?)"
            % client_expr for _ in chunk)
        params = []
        for client, start, end in chunk:
            params += [client, start, end]
        yield conds, params


def nx_domains(db, segments):
    """帰属区間 [client, start, end] の列について NX ドメイン別件数を全件返す。

    上位 N 件だけを返すと、ノード間で合算したときの全体上位が
    ずれる（各ノードで圏外のドメインが合算で上位に入り得る）ため、
    ここでは全ドメインの件数を返し、上位抽出と distinct（和集合）は
    呼び出し側が全体集計後に行う。
    reply_type が無い DB では NX を測れないので例外にする（0 件と
    「測れていない」を混同しない。呼び出し側は部分失敗として扱う）。
    """
    cleaned = _clean_segments(segments)
    from_sql, domain_expr, client_expr, has_reply, _table = \
        resolve_schema(db)
    if not has_reply:
        raise RuntimeError(
            "no reply_type column: NXDOMAIN domains cannot be measured "
            "on this node")
    counts = {}
    for conds, params in _segment_chunks(cleaned, client_expr):
        sql = ("SELECT %s, COUNT(*) FROM %s "
               "WHERE q.reply_type = %d AND (%s) GROUP BY 1"
               % (domain_expr, from_sql, NXDOMAIN_REPLY_TYPE, conds))
        for domain, count in db.execute(sql, params):
            if isinstance(domain, str) and domain:
                counts[domain] = counts.get(domain, 0) + int(count)
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    truncated = len(ordered) > NX_DOMAIN_CAP
    return {
        "nx_domains": [[d, c] for d, c in ordered[:NX_DOMAIN_CAP]],
        "nx_total": sum(counts.values()),
        "truncated": truncated,
    }


def domain_domains(db, segments):
    """帰属区間の列について全ドメイン別件数と reply_type 別件数を返す。

    NIGHT（夜間通信量逸脱）の判断材料用。nx_domains と同じ理由で
    全ドメインを返し、上位抽出・distinct・新規/既観測の分類は
    呼び出し側が全体集計後に行う。reply_type が無い DB でも
    ドメイン別件数は測れるので例外にせず、nx 系と reply_types を
    null（不明）で返す。ドメインが空/非文字列の行はドメイン別
    集計には入れないが、total / reply_types には数え、その件数を
    unnamed_total として明示する（R103。総数が検知値と一致しても
    ドメイン内訳が欠けていることを呼び出し側が判別できる形）。
    """
    cleaned = _clean_segments(segments)
    from_sql, domain_expr, client_expr, has_reply, _table = \
        resolve_schema(db)
    counts = {}       # domain -> [count, nx]
    reply_types = {}  # str(code) -> count
    total = 0
    unnamed_total = 0  # R103: rows with empty/non-string domain
    for conds, params in _segment_chunks(cleaned, client_expr):
        if has_reply:
            sql = ("SELECT %s, q.reply_type, COUNT(*) FROM %s "
                   "WHERE (%s) GROUP BY 1, 2"
                   % (domain_expr, from_sql, conds))
        else:
            sql = ("SELECT %s, NULL, COUNT(*) FROM %s "
                   "WHERE (%s) GROUP BY 1"
                   % (domain_expr, from_sql, conds))
        for domain, reply_type, count in db.execute(sql, params):
            count = int(count)
            total += count
            if has_reply:
                key = "null" if reply_type is None else str(reply_type)
                reply_types[key] = reply_types.get(key, 0) + count
            if isinstance(domain, str) and domain:
                entry = counts.setdefault(domain, [0, 0])
                entry[0] += count
                if has_reply and reply_type == NXDOMAIN_REPLY_TYPE:
                    entry[1] += count
            else:
                # Counted in total / reply_types but absent from the
                # domain breakdown; report the missing count
                # explicitly so a matching total cannot masquerade
                # as a complete breakdown (R103).
                unnamed_total += count
    ordered = sorted(counts.items(), key=lambda kv: (-kv[1][0], kv[0]))
    truncated = len(ordered) > NX_DOMAIN_CAP
    return {
        "domains": [[d, c, nx] for d, (c, nx) in ordered[:NX_DOMAIN_CAP]],
        "total": total,
        "nx_total": (reply_types.get(str(NXDOMAIN_REPLY_TYPE), 0)
                     if has_reply else None),
        "reply_types": reply_types if has_reply else None,
        "distinct_domains": len(counts),
        "truncated": truncated,
        "unnamed_total": unnamed_total,
    }


def dump_schema(db):
    return {t: columns(db, t) for t in sorted(table_names(db))}


def selftest(db):
    _from_sql, domain_expr, client_expr, has_reply, table = resolve_schema(db)
    end = int(time.time())
    start = end - 86400
    n = db.execute(
        "SELECT COUNT(*) FROM %s WHERE timestamp >= ? AND timestamp < ?" % table,
        (start, end),
    ).fetchone()[0]
    # 解決した JOIN で実際に集計できることも確認する（selftest の合格条件）
    last_hour = collect(db, end - 3600, end)
    info = last_hour["client_info"]
    named = sum(1 for v in info.values() if v.get("name"))
    maced = sum(1 for v in info.values() if v.get("mac"))
    return {
        "table": table,
        "domain_expr": domain_expr,
        "client_expr": client_expr,
        "has_reply_type": has_reply,
        "queries_last_24h": n,
        "pairs_last_hour": len(last_hour["pairs"]),
        "client_info_entries": len(info),
        "client_info_named": named,
        "client_info_mac": maced,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--end", type=int, default=0)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--schema", action="store_true")
    ap.add_argument("--nx-segments", default=None,
                    help="JSON list of [client, start, end] attribution "
                         "segments; print NX domain counts for them")
    ap.add_argument("--domain-segments", default=None,
                    help="JSON list of [client, start, end] attribution "
                         "segments; print all-domain counts and "
                         "reply_type counts for them")
    args = ap.parse_args()

    db = open_db(args.db)
    try:
        if args.schema:
            print(json.dumps(dump_schema(db), ensure_ascii=False))
        elif args.selftest:
            print(json.dumps(selftest(db), ensure_ascii=False))
        elif args.nx_segments is not None:
            print(json.dumps(
                nx_domains(db, json.loads(args.nx_segments)),
                ensure_ascii=False))
        elif args.domain_segments is not None:
            print(json.dumps(
                domain_domains(db, json.loads(args.domain_segments)),
                ensure_ascii=False))
        else:
            print(json.dumps(collect(db, args.start, args.end)))
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
