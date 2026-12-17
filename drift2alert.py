#!/usr/bin/env python3
"""drift2alert.py — Pi-hole 2台の DNS クエリを監視ホストに集約し、端末別ベースライン
からの逸脱を検知して Nextcloud Talk に通知する。読み取り専用。

運用型:
  - systemd timer から定期実行
  - 検知の記録と橋渡しイベントは同一トランザクションで確定させ、
    配信（Talk / activeban）は commit 後に互いに独立して行う
  - Talk が不達ならメッセージを talk_spool.jsonl に積み、次回実行で
    先に流す（at-least-once）。不達があった実行は exit 2 で知らせる
  - 橋渡しが不達ならイベントは bridge_outbox に残り、次回実行で再試行する
  - 重複通知は alerts テーブルの記録で抑止する

検知項目:
  NEW_PAIR   端末が初めて引いたドメイン（24h 以内に first_seen、24h で 2 回以上）
  NEW_CLIENT ベースラインに無かった端末の出現
  NX_SPIKE   端末の NXDOMAIN 率・件数が平常時から跳ねた（DGA / 設定ミス兆候）
  NIGHT      0–5 時の通信量がその端末の平常夜間から跳ねた
  INTEL      直近24hの宛先が脅威インテルリストに一致（任意・intel 設定）
  NEW_PAIR_BURST 24h の新規宛先の件数そのものが跳ねた（無差別な探索の型）
  TREND      10日バケットで見た通信量・新規宛先数が増え続ける（徐汚染の型。
             機器らしい端末のみ・通知のみ）

データ取得: ssh で各ノードに pihole_collect.py を流し込み、FTL DB を
読み取りで集計した結果 (JSON) だけを受け取る。ノード側への常駐物はない。

設定は2ファイルに分ける:
  1. drift2alert 固有: ~/.config/drift2alert/config.json
     （環境変数 DRIFT2ALERT_CONFIG で変更可。読めなければ全項目が既定値）
     キー:
       nodes            対象ノード            既定: ["pihole1", "pihole2"]
       ssh_user         ssh ユーザー          既定: "ansible"
       use_sudo         DB 読み取りに sudo -n を使うか  既定: false
       ftl_db           ノード上の FTL DB パス
                        既定: /srv/pi-hole/etc-pihole/pihole-FTL.db
       state_path       監視ホスト側 state DB のパス
                        既定: ~/.local/state/drift2alert/state.db
                        （git 管理下には置かない。ディレクトリは自動生成）
       ignore_new_pair  NEW_PAIR 検知から外す端末のリスト。
                        ポイ活端末のように毎日新しいドメインを引くのが
                        正常な端末向け。他の検知（NX / 夜間）は効いたまま。
       activeban        activeban への橋渡し設定（任意・既定は無効）。
                        enabled / ssh_host / ssh_key / report_kinds
                        （既定 ["NX_SPIKE", "NIGHT"]。NIGHT は
                        trigger "night" で report する）/
                        ttl_seconds / canary /
                        nx_evidence_timeout_seconds（NX / NIGHT
                        判断材料の追加クエリの端末ごとの上限秒、
                        既定 15）/
                        nx_evidence_total_timeout_seconds（同追加
                        クエリの一回の検知処理全体での上限秒、既定 60。
                        予算切れの端末は従来 evidence で report する）。
                        この追加取得の待ちは明示的に許容する（R102）:
                        本線は30分バッチで、NIGHT 窓は検知時点で既に
                        終了から1時間以上経っており、待ちは端末ごと
                        上限と全体予算で有界。既存収集（25時間窓の
                        (client, domain) 集約と時間別件数）からは
                        夜間窓だけのドメイン別件数を切り出せないため、
                        追加取得を既存収集で代替はしない。fastlane /
                        decoy は別プロセスでこの待ちの影響を受けない。
                        drift2alert は読み取り専用のまま、危険シグナルと
                        カナリアだけを SSH 越しに report する。
       intel            脅威インテル突き合わせ（任意・既定は無効）。
                        enabled / path（1行1ドメインのリスト）/ name。
                        リストの取得・更新は intel_fetch.py が担う。
       new_pair_burst_threshold
                        NEW_PAIR_BURST とみなす 24h 新規宛先数。既定 30。
       network_scopes   IP -> network_scope の対応リスト
                        （[{"cidr": ..., "scope": ...}]）。scope は
                        未解決バケットのキーにだけ使う管理者指定の識別子。
       default_scope    network_scopes に無い IP の scope。既定 "default"。
       lease_feed       ルーター越し端末の MAC 解決（任意・既定は無効）。
                        enabled / snapshot_dir / source_path（あれば実行時
                        に取り込むリースファイル）/ freshness_seconds /
                        retention_hours / static_map_path。
                        解決は resolver.py が担う（neighbor → リース →
                        静的マッピングの多段フォールバック）。
       unresolved       未解決バケットの上限類。ttl_days（無通信 TTL、
                        既定 7）/ max_per_scope（既定 1024）/
                        max_total（既定 10000）/ domain_cap（既定 50）/
                        retired_retention_hours（掃除済みバケットの
                        処理済み時刻の保持、既定 48。再収集窓より
                        短くはできない）。
  2. Nextcloud 共通: ~/.config/drift2alert/nextcloud.json
     nextcloud_url / talk_token / username / app_password のみを持つ。
     他の監視ツールと共有できる
     （環境変数 DRIFT2ALERT_NEXTCLOUD_CONFIG で変更可。
       読めなければ Talk には送らず標準出力のみ＝安全側に倒れる）。

使い方:
  drift2alert.py --bootstrap   初回のみ: 過去 30 日で state を種まき（通知しない）
  drift2alert.py --dry-run     検知結果のプレビュー（alerts の抑制を見ず、
                             記録もしない。検証用）
  drift2alert.py --label [IP]  名前解決の確認だけ（検知 state は進めない）
  drift2alert.py               通常実行
"""

import argparse
import base64
import json
import math
import os
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, wait as _futures_wait
from datetime import datetime, timedelta, timezone

JST = timezone(timedelta(hours=9))
HOUR = 3600
DAY = 86400

# ---- 検知の閾値（調整はここ） ----
RECENT_HOURS = 25            # 通常実行で毎回取り直す直近ウィンドウ
BOOTSTRAP_DAYS = 30          # 初回の種まきで遡る日数
NEW_PAIR_MIN_COUNT = 2       # 新規ドメインとみなす 24h 最低回数
NEW_PAIR_MAX_PER_CLIENT = 8  # 通知に列挙するドメイン数の上限/端末
NX_MIN_COUNT = 50            # NXDOMAIN 急増とみなす 24h 最低件数
NX_MIN_RATIO = 0.35          # NXDOMAIN 急増とみなす 24h 最低率
NX_BASELINE_FACTOR = 3.0     # 平常率の何倍で急増とするか
NX_DELTA_MIN = 0.30          # 率の差分（pt）でも発火させる下限。
                             # 平常率が高い端末では 3 倍条件が率 100% を
                             # 超えて永遠に発火しないため、差分を併用する
NIGHT_MIN_COUNT = 100        # 夜間急増とみなす 0–5 時の最低件数
NIGHT_FACTOR = 1.5           # 過去夜間の最大値の何倍で「前例のない夜」とするか
NIGHT_MIN_NIGHTS = 5         # 判定に必要な過去夜間のサンプル数
ALERT_SUPPRESS_DAYS = 7      # 同一所見の再通知を抑える日数
# TREND（緩やかな増加）: 短窓比較では平常に取り込まれる坂を見る。
# 対象は NEW_PAIR と同じ「機器らしい端末」だけ（人の端末の増加は正常）。
# 通知のみで、activeban への報告対象にはしない。
TREND_BUCKET_DAYS = 10       # 傾きを見るバケット幅
TREND_MIN_AGE_DAYS = 40      # これより若い端末は判定しない（新規は除外）
TREND_VOL_BUCKETS = 3        # 通信量: 直近 30 日を 3 バケットで見る
TREND_VOL_STEP = 1.25        # バケット毎に最低この倍率で増えていること
TREND_VOL_TOTAL = 2.0        # 最初→最後で最低この倍率
TREND_VOL_MIN = 50           # 最終バケットの日次中央値の絶対下限/日
TREND_DST_BUCKETS = 4        # 宛先種類: 直近 40 日を 4 バケットで見る
TREND_DST_MIN_LAST = 10      # 最終バケットの新規宛先数の下限
TREND_DST_TOTAL = 3.0        # 最初→最後で最低この倍率
TREND_SUPPRESS_DAYS = 30     # 同一所見の再通知を抑える日数
# 「機器らしい」適格は、異常発生前の姿で判定する。直近の窓の宛先数を
# そのまま数えると、暴れた端末自身が宛先数を押し上げて上限を超え、
# 検知対象から卒業してしまう（自己除外）。そこで first_seen が
# ESTABLISHED_DAYS より古い＝確立済みの宛先だけを数える。
ESTABLISHED_DAYS = 7
# NEW_PAIR_BURST を activeban へ橋渡しする身元の最低年齢。確立済み
# 宛先は ESTABLISHED_DAYS より古いペアで定義されるため、これより
# 若い身元は確立済みが定義上ゼロで「機器らしい」適格判定が空転し、
# 初日の全面新規がバーストに化ける（2026-11-28、Flint 初日で実証）。
# 通知は所見として出すが、執行の橋は渡さない。TREND の年齢条件と
# 同じ考え方。
BURST_MIN_IDENTITY_AGE_DAYS = ESTABLISHED_DAYS
INTEL_STALE_HOURS = 48       # インテルリストがこの時間更新されなければ警告
SELF_IPS = {"127.0.0.1", "::1"}  # リゾルバ自身は検知対象にしない

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
COLLECTOR = os.path.join(SCRIPT_DIR, "pihole_collect.py")


def _load_sibling(name):
    """同ディレクトリのモジュールを読み込む（importlib 経由の読み込みでも
    sys.path に依存せず sibling を引けるようにするための小物）。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(SCRIPT_DIR, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


resolver = _load_sibling("resolver")

def _default_config_path():
    return os.path.expanduser("~/.config/drift2alert/config.json")


CONFIG_PATH = os.environ.get("DRIFT2ALERT_CONFIG") or _default_config_path()


def _load_config():
    """drift2alert 専用 config.json を読む。無ければ全項目が既定値。

    ただし「ファイルはあるが JSON として壊れている」場合は既定値で
    黙って走らない。ノード名等が既定に落ちて無関係な所で落ちるより、
    設定の構文エラーをその場で明示して止まる方が正しい。
    """
    cfg = {}
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            raise SystemExit(
                "drift2alert: config が読めない (%s): %s" % (CONFIG_PATH, e)
            )
    return {
        "nodes": cfg.get("nodes", ["pihole1", "pihole2"]),
        "ssh_user": cfg.get("ssh_user", "ansible"),
        "use_sudo": bool(cfg.get("use_sudo", False)),
        "ftl_db": cfg.get("ftl_db", "/srv/pi-hole/etc-pihole/pihole-FTL.db"),
        "state_path": os.environ.get(
            "DRIFT2ALERT_STATE",
            os.path.expanduser(cfg.get("state_path", "~/.local/state/drift2alert/state.db")),
        ),
        "ignore_new_pair": set(cfg.get("ignore_new_pair", [])),
        # NEW_PAIR から外すドメイン族。"*.example.com" で配下すべて、
        # 素の文字列で完全一致。ローテーションするホスト名用。
        "ignore_domain_patterns": [
            str(x).lower() for x in cfg.get("ignore_domain_patterns", [])
        ],
        # 脅威インテル突き合わせ（INTEL 検知）。リストは1行1ドメインの
        # テキストで、intel_fetch.py が別途更新する。広告系リストでは
        # なくマルウェア/C2・フィッシング専用の高精度フィードを使う
        # こと（触っただけでバンに繋がるため）。
        "intel": {
            "enabled": bool((cfg.get("intel") or {}).get("enabled", False)),
            "path": os.path.expanduser(
                (cfg.get("intel") or {}).get(
                    "path", "~/.config/drift2alert/intel_domains.txt")),
            "name": str((cfg.get("intel") or {}).get("name", "intel feed")),
        },
        # 新規宛先バースト（NEW_PAIR_BURST）とみなす 24h 新規宛先数。
        "new_pair_burst_threshold": int(
            cfg.get("new_pair_burst_threshold", 30)),
        # インテルリストの取得元（intel_fetch.py が使う）。既定は
        # キー不要で引けるマルウェア/フィッシング系フィード2件。
        # abuse.ch 本家は 2026-10 から Auth-Key 必須になったため、
        # URLhaus 由来はこちら（domains 抽出済みのミラー）を使う。
        "intel_sources": list(cfg.get("intel_sources", [
            "https://malware-filter.gitlab.io/malware-filter/"
            "urlhaus-filter-domains-online.txt",
            "https://openphish.com/feed.txt",
        ])),
        # 行動系の検知（NEW_PAIR / NX_SPIKE / NIGHT）を丸ごと外す端末。
        # NEW_CLIENT には効かせない（除外した IP を別端末が拾ったら知りたい）。
        "ignore_clients": set(cfg.get("ignore_clients", [])),
        # 端末名の手動マップ (MAC or IP -> 名前) の置き場所。
        # FTL は DHCP サーバーではないのでホスト名をほぼ学習できない。
        # 一度同定した端末はここに書けば通知にその名前が出る。
        "device_names_path": os.path.expanduser(
            cfg.get("device_names_path", "~/.config/drift2alert/device_names.json")
        ),
        # 監視ホスト自身の ARP テーブルから IP->MAC を学習する。
        # Docker 版 FTL からは実 MAC が見えないための代替経路。
        "arp_learn": bool(cfg.get("arp_learn", True)),
        # 学習の前に自ネットへ UDP プローブを送って ARP テーブルを温める。
        "arp_sweep": bool(cfg.get("arp_sweep", True)),
        # NEW_PAIR は「宛先集合が小さい機器らしいクライアント」にだけ適用する。
        # 直近 new_pair_window_days 日に観測された宛先ペア数がこれを超える
        # クライアントは人間の端末とみなして除外する（人間は毎日100件以上
        # の新規ドメインを踏むので検知にならない）。生涯累計で数えると、
        # 宛先が少しずつ増える IoT がいずれ永久に対象外になるため窓で数える。
        "new_pair_max_client_pairs": int(cfg.get("new_pair_max_client_pairs", 400)),
        "new_pair_window_days": int(cfg.get("new_pair_window_days", 90)),
        # ベースラインの保持期間。これより古い pairs / id_pairs と hourly
        # は実行時に捨てる（ベースラインは最近の姿であって生涯記録ではない）。
        "retention_days": int(cfg.get("retention_days", 180)),
        "hourly_retention_days": int(cfg.get("hourly_retention_days", 40)),
        # activeban への橋渡し（任意・既定は無効）。drift2alert は読み取り
        # 専用のまま、危険シグナルだけを SSH forced-command 経由で
        # activeban に report する。NEW_PAIR / NEW_CLIENT は発見
        # シグナルなので report 対象にしない（自動バンの契機にしない）。
        "activeban": _activeban_config(cfg.get("activeban") or {}),
        # IP -> network_scope の対応（管理者指定）。scope は未解決観測の
        # バケットのキーにだけ使い、MAC identity を分割するものではない。
        "network_scopes": [
            {"cidr": str(s.get("cidr", "")), "scope": str(s.get("scope", ""))}
            for s in cfg.get("network_scopes", []) if isinstance(s, dict)
        ],
        "default_scope": str(cfg.get("default_scope", "default")),
        # lease-feed: DHCP リースのスナップショットと静的マッピングで
        # ルーター越しの端末の MAC を引く（resolver.py が解決を担う）。
        # source_path があれば実行のたびにそのファイルを取り込む
        # （取得は scp 等の外部手段に任せ、ここは読み取りだけ）。
        "lease_feed": _lease_feed_config(cfg.get("lease_feed") or {}),
        # 未解決バケット（MAC が引けない観測の集約先）の上限類。
        "unresolved": _unresolved_config(cfg.get("unresolved") or {}),
        # Uptime Kuma プッシュ（任意）。push_kuma_heartbeat が参照する。
        "kuma": cfg.get("kuma") or {},
        # センサーファミリーの有効化フラグ（メインセンサー機: dns+portscan、
        # Pi Zero W: portscan のみ）。キー自体が無い旧 config は
        # DNS のみとして扱う。install.sh が systemd 有効化へ反映し、
        # ここでも DNS 無効ホストで本処理を走らせない（R55）。
        "enabled_sensors": list(cfg.get("enabled_sensors", ["dns"])),
    }


def _lease_feed_config(lf):
    def _path(key):
        v = lf.get(key)
        return os.path.expanduser(v) if v else ""
    return {
        "enabled": bool(lf.get("enabled", False)),
        "snapshot_dir": os.path.expanduser(lf.get(
            "snapshot_dir", "~/.local/state/drift2alert/lease_snapshots")),
        "source_path": _path("source_path"),
        # スナップショットがこれより古ければ DHCP 由来の対応は無効。
        # 既定1時間: 取得時刻 = ソースファイルの mtime（外部取得が成功
        # した時刻）という契約の下では、コレクタ（数分間隔想定）の
        # 停止を1時間で検出でき、死んだ feed が半日生き続けない。
        # 取得間隔が長い運用では明示的に引き上げること。
        "freshness_seconds": int(lf.get("freshness_seconds", 3600)),
        "retention_hours": int(lf.get("retention_hours", 48)),
        "static_map_path": _path("static_map_path"),
        # FTL client_info を同定に使う際の前提条件（R28）。Pi-hole と
        # 同一セグメントの CIDR 列を指定すると、その範囲内の対応だけを
        # 採用する。ルーテッド越し（VLAN 分割後）の端末は FTL に
        # ゲートウェイ MAC で載るため、範囲外を混ぜると全端末が
        # ゲートウェイに誤帰属する。未指定時は IP 個数による
        # フォールバックガードのみで守る（警告を出す）。
        "ftl_direct_networks": [str(c) for c in
                                lf.get("ftl_direct_networks", [])],
        # 次ホップ（ルーター等）の MAC。FTL 由来の対応から常に対象外。
        "ftl_next_hop_macs": [str(m).lower() for m in
                              lf.get("ftl_next_hop_macs", [])],
        # router neighbor-feed（R38-R41）: ルーターの ARP/NDP テーブル
        # ダンプ（`ip -j neigh show` または `ip neigh show`）を外部
        # コレクタが置くファイル。mtime が取得成功時刻という契約は
        # lease-feed と同じ。router_neigh_interfaces は
        # {インタフェース名: [CIDR, ...]} の管理者指定で、対象外
        # インタフェース（WAN 等）の次ホップ混入を防ぐ主条件。
        # 未指定なら情報源は無効（推測で緩めない）。
        "router_neigh_path": _path("router_neigh_path"),
        "router_neigh_interfaces": {
            str(dev): [str(c) for c in (cidrs or [])]
            for dev, cidrs in
            (lf.get("router_neigh_interfaces") or {}).items()
        },
        "router_neigh_freshness_seconds": int(
            lf.get("router_neigh_freshness_seconds",
                   lf.get("freshness_seconds", 3600))),
    }


def _unresolved_config(un):
    return {
        # 最終通信からこの期間が過ぎたバケットは削除する。
        "ttl_days": int(un.get("ttl_days", 7)),
        "max_per_scope": int(un.get("max_per_scope", 1024)),
        "max_total": int(un.get("max_total", 10000)),
        # バケットに保持するドメイン要約の件数上限。
        "domain_cap": int(un.get("domain_cap", 50)),
        # R75: 現在の同定情報で掃除したバケットの処理済み時刻
        # （retired_last_seen）の保持期間。再収集窓（RECENT_HOURS
        # ＋時間境界切り下げ分）より短いと、鮮度切れ後に古い
        # DNS ログだけでバケットが復活するので下限を強制する。
        "retired_retention_hours": max(
            RECENT_HOURS + 1,
            int(un.get("retired_retention_hours", 48))),
    }


def _activeban_config(ab):
    return {
        "enabled": bool(ab.get("enabled", False)),
        # 例: "qdetect@activeban-host"。forced-command キー前提。
        "ssh_host": ab.get("ssh_host", ""),
        "ssh_key": ab.get("ssh_key", ""),
        # テスト/同一ホスト用に ssh の代わりのコマンド列を指定できる。
        "command": ab.get("command"),
        # 既定で BAN 対象にするのは定量逸脱の NX_SPIKE と NIGHT。
        # 設定で明示した report_kinds が常に優先する（既存 config に
        # NIGHT が無ければ、足すまで夜間逸脱は通知のみのまま）。
        "report_kinds": list(ab.get("report_kinds",
                                    ["NX_SPIKE", "NIGHT"])),
        "ttl_seconds": int(ab.get("ttl_seconds", 21600)),
        "canary": bool(ab.get("canary", True)),
        "canary_ttl_seconds": int(ab.get("canary_ttl_seconds", 300)),
        # NX_SPIKE / NIGHT の判断材料（ドメイン別件数等）を検知時に
        # FTL へ追加クエリする際のノード単位タイムアウト秒。失敗しても
        # REPORT 自体は既存 evidence で送る（BAN 発火を妨げない）。
        # キー名は NX 由来のまま両方に共用する（新しい設定は増やさない）。
        "nx_evidence_timeout_seconds": max(
            1, int(ab.get("nx_evidence_timeout_seconds", 15))),
        # 上記追加クエリの一回の検知処理（queue_bridge_events 1回）
        # 全体での上限秒（R39）。端末ごとに直列に待つと、多数端末・
        # 全ノード障害時に端末数×端末ごと上限まで検知処理が伸びる。
        # 予算切れの端末は追加材料なしの従来 evidence で REPORT する
        # （REPORT 自体は落とさない）。
        "nx_evidence_total_timeout_seconds": max(
            1, int(ab.get("nx_evidence_total_timeout_seconds", 60))),
    }


CONFIG = _load_config()


# ---------------------------------------------------------------- 収集
def _ssh_collector_cmd(node, remote, connect_timeout):
    """collector を ssh で実行するコマンド列を作る。

    OpenSSH はホスト名より後ろの引数を空白で連結してリモートへ送り、
    リモートシェルがそれを再解釈する。remote をそのまま argv に並べる
    と、空白・引用符を含む引数（--nx-segments の JSON、空白入りの
    DB パス等）がそこで分割・破損する（R31）。リモートコマンド全体を
    shlex.join で1つの引用済み文字列にして渡し、リモートシェルの
    解釈後に元の argv がそのまま復元される形にする。collector 本体は
    従来どおり stdin で流し込む。
    """
    return [
        "ssh", "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=%d" % connect_timeout,
        "%s@%s" % (CONFIG["ssh_user"], node),
        shlex.join(remote),
    ]


def collect(node, start, end):
    """ssh 経由でノード上の FTL DB を集計し、dict で返す。失敗時は例外。"""
    remote = [
        "python3", "-",
        "--db", CONFIG["ftl_db"],
        "--start", str(start), "--end", str(end),
    ]
    if CONFIG["use_sudo"]:
        remote = ["sudo", "-n"] + remote
    cmd = _ssh_collector_cmd(node, remote, 10)
    with open(COLLECTOR, "rb") as f:
        src = f.read()
    p = subprocess.run(cmd, input=src, capture_output=True, timeout=900)
    if p.returncode != 0:
        raise RuntimeError(
            "collect failed on %s: %s" % (node, p.stderr.decode("utf-8", "replace")[:500])
        )
    return json.loads(p.stdout.decode("utf-8"))


def _collect_segments(node, segments, timeout, flag, label):
    """ssh 経由で collector の区間集計モード（--nx-segments /
    --domain-segments）を実行する。

    segments は帰属区間 [[client, start, end], ...]（検知時の帰属記録
    由来）。通常収集と違い短いタイムアウトを必須とし、失敗は例外に
    して呼び出し側が部分失敗として扱う。
    """
    remote = [
        "python3", "-",
        "--db", CONFIG["ftl_db"],
        flag, json.dumps(segments),
    ]
    if CONFIG["use_sudo"]:
        remote = ["sudo", "-n"] + remote
    cmd = _ssh_collector_cmd(
        node, remote, max(1, min(10, int(timeout))))
    with open(COLLECTOR, "rb") as f:
        src = f.read()
    p = subprocess.run(cmd, input=src, capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(
            "%s collect failed on %s: %s"
            % (label, node, p.stderr.decode("utf-8", "replace")[:500]))
    return json.loads(p.stdout.decode("utf-8"))


def collect_nx(node, segments, timeout):
    """ノード上の FTL DB に NX ドメイン別件数を問い合わせる。"""
    return _collect_segments(node, segments, timeout,
                             "--nx-segments", "nx")


def collect_domains(node, segments, timeout):
    """ノード上の FTL DB に全ドメイン別件数+reply_type 別を問い合わせる。"""
    return _collect_segments(node, segments, timeout,
                             "--domain-segments", "domain")


# ---------------------------------------------------------------- state
SCHEMA = """
CREATE TABLE IF NOT EXISTS pairs (
  client TEXT, domain TEXT, first_seen INTEGER, last_seen INTEGER,
  recent_count INTEGER, PRIMARY KEY (client, domain)
);
CREATE TABLE IF NOT EXISTS hourly (
  client TEXT, hour INTEGER, count INTEGER, nx INTEGER,
  PRIMARY KEY (client, hour)
);
CREATE TABLE IF NOT EXISTS clients (
  client TEXT PRIMARY KEY, first_seen INTEGER
);
CREATE TABLE IF NOT EXISTS alerts (
  client TEXT, kind TEXT, akey TEXT, ts INTEGER,
  PRIMARY KEY (client, kind, akey)
);
CREATE TABLE IF NOT EXISTS ip_mac (
  ip TEXT PRIMARY KEY, mac TEXT, first_seen INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS ip_mac_history (
  ip TEXT, mac TEXT, valid_from INTEGER, valid_to INTEGER,
  PRIMARY KEY (ip, mac, valid_from)
);
CREATE TABLE IF NOT EXISTS id_clients (
  identity TEXT PRIMARY KEY, first_seen INTEGER
);
CREATE TABLE IF NOT EXISTS id_pairs (
  identity TEXT, domain TEXT, first_seen INTEGER, last_seen INTEGER,
  recent_count INTEGER, PRIMARY KEY (identity, domain)
);
CREATE TABLE IF NOT EXISTS id_hourly (
  client TEXT, hour INTEGER, identity TEXT, count INTEGER, nx INTEGER,
  PRIMARY KEY (client, hour)
);
CREATE TABLE IF NOT EXISTS bridge_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  queued_at INTEGER, identity TEXT, kind TEXT, event TEXT,
  attempts INTEGER DEFAULT 0, last_error TEXT
);
CREATE TABLE IF NOT EXISTS unresolved_buckets (
  network_scope TEXT, ip_address TEXT,
  first_seen INTEGER, last_seen INTEGER,
  query_count INTEGER DEFAULT 0,
  domain_summary TEXT DEFAULT '{}',
  notification_state TEXT DEFAULT '',
  PRIMARY KEY (network_scope, ip_address)
);
CREATE TABLE IF NOT EXISTS unresolved_retired (
  network_scope TEXT, ip_address TEXT,
  retired_last_seen REAL,
  PRIMARY KEY (network_scope, ip_address)
);
"""


def collect_all(start, end):
    """全ノード分を収集し、メモリ上で合算してから返す。

    ノードごとに state へ書くと、同一 (client, hour) の行が後勝ちで
    上書きされ、片方のノードの分しか残らない。必ず先に合算すること。
    1台でも収集に失敗したら例外（state は進めない）。
    """
    pairs = {}   # (client, domain) -> [count, nx, first_ts, last_ts]
    hourly = {}  # (client, hour) -> [count, nx]
    info = {}    # client ip -> {"name": ..., "mac": ...}
    for node in CONFIG["nodes"]:
        data = collect(node, start, end)
        for w in data.get("warnings") or []:
            # 収集側の警告（例: NX が測れないスキーマ）は握り潰さず、
            # ジャーナルに残す。「静か」と「測れていない」を区別するため。
            print("collector warning (%s): %s" % (node, w), file=sys.stderr)
        for ip, entry in (data.get("client_info") or {}).items():
            cur = info.setdefault(ip, {"name": "", "mac": "", "last_seen": 0})
            if entry.get("name"):
                cur["name"] = entry["name"]
            # MAC と観測時刻は必ず一組で更新する（R30）。MAC 後勝ち＋
            # 時刻最大値で合成すると、どちらの Pi-hole も観測していない
            # 組み合わせが生まれ、古い MAC が新しい鮮度を獲得する。
            in_mac = entry.get("mac") or ""
            in_ts = int(entry.get("last_seen") or 0)
            if in_mac and (not cur["mac"] or in_ts > cur["last_seen"]):
                cur["mac"] = in_mac
                cur["last_seen"] = in_ts
        for client, domain, count, nx, first_ts, last_ts in data["pairs"]:
            cur = pairs.get((client, domain))
            if cur is None:
                pairs[(client, domain)] = [count, nx, first_ts, last_ts]
            else:
                cur[0] += count
                cur[1] += nx
                cur[2] = min(cur[2], first_ts)
                cur[3] = max(cur[3], last_ts)
        for client, hour, count, nx in data["hourly"]:
            cur = hourly.get((client, hour))
            if cur is None:
                hourly[(client, hour)] = [count, nx]
            else:
                cur[0] += count
                cur[1] += nx
    return {"pairs": pairs, "hourly": hourly, "client_info": info}


# ---------------------------------------------------------------- ARP 学習
# Docker 版 FTL からは LAN の実 MAC が見えない（hwaddr は "ip-..." の仮置き）。
# 監視ホストは LAN 内にいるので、自ホストの neighbor テーブルから IP->MAC を学ぶ。
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def _neigh_table():
    """`ip neigh show` を {ip: mac} にして返す（IPv4 のみ、lladdr がある行だけ）。"""
    result = {}
    try:
        out = subprocess.run(
            ["ip", "neigh", "show"], capture_output=True, text=True, timeout=30
        ).stdout
    except Exception:
        return result
    for line in out.splitlines():
        parts = line.split()
        if not parts or ":" in parts[0] or "lladdr" not in parts:
            continue
        mac = parts[parts.index("lladdr") + 1].lower()
        if _MAC_RE.match(mac):
            result[parts[0]] = mac
    return result


def _self_table():
    """自ホスト自身の {ip: mac} を返す。

    neighbor テーブルには自分の IP は載らない（自分宛に ARP しない）ため、
    ARP 学習だけでは 監視ホスト自身の MAC が永遠に引けない。そこで自インター
    フェースのアドレス情報から直接取る。IP が変わっても実行時の実値で
    追随するので、静的な IP キーのような腐り方はしない。
    """
    result = {}
    try:
        out = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=30
        ).stdout
        for iface in json.loads(out):
            mac = (iface.get("address") or "").lower()
            if not _MAC_RE.match(mac) or mac == "00:00:00:00:00:00":
                continue
            for info in iface.get("addr_info", []):
                if info.get("family") != "inet":
                    continue
                local = info.get("local", "")
                if local and not local.startswith("127."):
                    result[local] = mac
        if result:
            return result
    except Exception:
        pass
    # フォールバック: -j が使えない環境ではテキスト形式から拾う
    try:
        link_out = subprocess.run(
            ["ip", "-o", "link", "show"], capture_output=True, text=True, timeout=30
        ).stdout
        iface_mac = {}
        for line in link_out.splitlines():
            m = re.match(r"\d+:\s+([^:@]+)[^:]*:\s+.*link/ether\s+([0-9a-f:]{17})", line)
            if m:
                iface_mac[m.group(1)] = m.group(2).lower()
        addr_out = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=30,
        ).stdout
        for line in addr_out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            ip = None
            for i, p in enumerate(parts):
                if p == "inet" and i + 1 < len(parts):
                    ip = parts[i + 1].split("/")[0]
                    break
            iface = parts[1] if len(parts) > 1 else ""
            if ip and not ip.startswith("127.") and iface in iface_mac:
                if iface_mac[iface] != "00:00:00:00:00:00":
                    result[ip] = iface_mac[iface]
    except Exception:
        pass
    return result


def _local_sweep_targets():
    """自ホストの IPv4 が属する /24 のホストアドレス一覧（スイープ用）。"""
    locals_ = []
    try:
        out = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=30
        ).stdout
        for iface in json.loads(out):
            for info in iface.get("addr_info", []):
                if info.get("family") == "inet":
                    locals_.append(info.get("local", ""))
    except Exception:
        pass
    if not locals_:
        # 古い iproute2 等で -j が使えない場合のフォールバック（テキスト形式）
        try:
            out = subprocess.run(
                ["ip", "-o", "-4", "addr", "show"],
                capture_output=True, text=True, timeout=30,
            ).stdout
            locals_ = re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
        except Exception:
            pass
    targets = set()
    for local in locals_:
        if not local or local.startswith("127."):
            continue
        base = ".".join(local.split(".")[:3])
        targets.update("%s.%d" % (base, i) for i in range(1, 255))
    return sorted(targets)


def _probe(ip):
    """対象へ UDP を1発送る。IP パケットを送れば ARP 解決が走るので、
    相手が何も返さなくても neighbor テーブルに MAC が載る。
    ping と違い特権も外部コマンドも要らない。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(b"\x00", (ip, 9))
        finally:
            s.close()
    except Exception:
        pass


def learn_ip_mac(sweep=True):
    """IP->MAC を学ぶ。失敗しても例外にせず、取れた分だけ返す。

    sweep=True なら自ネット /24 に UDP プローブを送って ARP テーブルを
    温めてから読む（ARP 解決の完了を少し待って2回読んで union する）。
    寝ている端末はテーブルに載らないことがある（その分は次回以降に期待）。
    """
    try:
        if sweep:
            targets = _local_sweep_targets()
            if targets:
                with ThreadPoolExecutor(max_workers=32) as ex:
                    list(ex.map(_probe, targets))
                first = _neigh_table()
                time.sleep(2)
                table = _neigh_table()
                table.update(first)
            else:
                table = _neigh_table()
        else:
            table = _neigh_table()
    except Exception:
        table = {}
    # 自ホスト分は neighbor に載らないので別経路で補う（自情報が正なので優先）
    try:
        table.update(_self_table())
    except Exception:
        pass
    return table


# ---------------------------------------------------------------- 同一性 (identity)
# 端末の同一性は MAC を主キーにする: identity は "mac:<mac>" のみ。
# DHCP で IP が移っても同一性は変わらないので、宛先履歴やベースライン
# を MAC 軸で追える。
# ip_mac_history が「どの IP を・いつからいつまで・どの MAC が持って
# いたか」の区間を持つ。区間の境界は検出タイミングではなく「旧 MAC を
# 最後に確認した時刻」に置く（引っ越しの実時刻はその直後のはずで、
# 新しい持ち主の最初のクエリは必ず境界より後になるため）。
#
# 継承の廃止（lease-feed 設計 v2, 2026-12-05）: かつては IP キーで
# 溜まった履歴を、MAC が初めて判明した時点で MAC 側へ引き継いでいた
# （昇格マージ）。しかし「ベースラインを測っていない identity に強い
# 判定の資格はない」が原則であり、IP 時代の履歴を MAC の身元年齢や
# ベースラインに算入すると、測っていないものを測ったことになって
# しまう。よって IP->MAC / MAC->IP の自動継承は両方向とも行わない。
# MAC が引けない観測は identity として育てず、未解決バケット
# （unresolved_buckets）にアドレス単位で集約する。


def _record_ip_mac(conn, ip, mac, now):
    """ip_mac の更新と ip_mac_history の区間維持をまとめて行う。

    MAC が変わっていたら旧区間を閉じて新区間を開く。履歴の継承は
    一切しない（id_pairs / id_clients は触らない）。
    """
    mac = (mac or "").lower()
    if not _MAC_RE.match(mac):
        return
    prev = conn.execute(
        "SELECT mac, last_seen FROM ip_mac WHERE ip = ?", (ip,)
    ).fetchone()
    prev_mac = (prev[0] or "").lower() if prev else ""
    # first_seen は (IP, MAC) の組が初めて観測された時刻として保つ。
    # MAC が変わった行で旧 MAC の first_seen を引き継ぐと、新しい
    # MAC の「初観測」が過去にずれて身元年齢を水増ししてしまう
    # （IP 再割当時の継承漏れ。R04）。
    conn.execute(
        """
        INSERT INTO ip_mac (ip, mac, first_seen, last_seen) VALUES (?, ?, ?, ?)
        ON CONFLICT (ip) DO UPDATE SET
          mac = excluded.mac,
          first_seen = CASE WHEN ip_mac.mac = excluded.mac
                            THEN MIN(ip_mac.first_seen, excluded.first_seen)
                            ELSE excluded.first_seen END,
          last_seen = excluded.last_seen
        """,
        (ip, mac, now, now),
    )
    if prev_mac == mac:
        return
    boundary = prev[1] if prev and prev[1] else now
    open_row = conn.execute(
        "SELECT mac, valid_from FROM ip_mac_history "
        "WHERE ip = ? AND valid_to IS NULL ORDER BY valid_from DESC LIMIT 1",
        (ip,),
    ).fetchone()
    if open_row and open_row[0] != mac:
        conn.execute(
            "UPDATE ip_mac_history SET valid_to = ? WHERE ip = ? AND valid_from = ?",
            (boundary, ip, open_row[1]),
        )
    if not open_row or open_row[0] != mac:
        conn.execute(
            "INSERT OR IGNORE INTO ip_mac_history (ip, mac, valid_from, valid_to) "
            "VALUES (?, ?, ?, NULL)",
            (ip, mac, boundary if prev_mac else now),
        )
    # ここで id_pairs / id_clients は触らない。IP 時代の観測は未解決
    # バケット側に残っており、MAC identity はこの MAC として観測された
    # 分だけで育つ（継承の廃止。設計 v2「identity と学習の独立性」）。


def _identity_at(conn, ip, ts):
    """時刻 ts にその IP を持っていた端末の identity を返す。

    区間に ts が含まれる持ち主が正。区間の隙間（引っ越し直後など）に
    落ちた場合は次の持ち主を採る — 隙間に現れるクエリは、去った端末
    ではなく来た端末のものと考える方が自然なため。
    """
    rows = conn.execute(
        "SELECT mac, valid_from, valid_to FROM ip_mac_history "
        "WHERE ip = ? ORDER BY valid_from",
        (ip,),
    ).fetchall()
    for mac, vf, vt in rows:
        if vf <= ts and (vt is None or ts < vt):
            return "mac:" + mac
    for mac, vf, vt in rows:
        if vf > ts:
            return "mac:" + mac
    if rows:
        return "mac:" + rows[-1][0]
    row = conn.execute("SELECT mac FROM ip_mac WHERE ip = ?", (ip,)).fetchone()
    if row and row[0] and _MAC_RE.match(row[0].lower()):
        return "mac:" + row[0].lower()
    return ip


def _identity_at_strict(conn, ip, ts):
    """区間に ts が実際に含まれる場合だけ MAC を返す厳格版。

    _identity_at の「隙間は次の持ち主」「最後の持ち主」「現在の
    ip_mac で補う」という推測を一切しない厳格な区間引き。

    かつて _id_hourly_series の lease-feed 時フォールバックだったが、
    R22 で読み出し側の復元は廃止した（id_hourly に記録されなかった
    時間帯は学習系列に戻さない）。現在は呼び出し元を持たないが、
    厳格な区間引きそのものは診断用の部品として残す。
    """
    rows = conn.execute(
        "SELECT mac, valid_from, valid_to FROM ip_mac_history "
        "WHERE ip = ? ORDER BY valid_from",
        (ip,),
    ).fetchall()
    for mac, vf, vt in rows:
        if vf <= ts and (vt is None or ts < vt):
            return "mac:" + mac
    return ip


def _identity_ips(conn, identity):
    """identity が現在使っている（使っていた）IP の一覧。"""
    if identity.startswith("mac:"):
        return [
            ip for (ip,) in conn.execute(
                "SELECT ip FROM ip_mac WHERE mac = ?", (identity[4:],)
            ).fetchall()
        ]
    return [identity]


def _identity_known_since(conn, identity):
    """その MAC が最初に観測された時刻。MAC identity でなければ None。

    身元年齢の正は id_clients.first_seen（identity キーの行）。
    ip_mac は IP キーの表でしかない: MAC-A が IP-1 から IP-2 へ
    移り、後から MAC-B が IP-1 を取ると、(IP-1, A) の行は B で
    上書きされ、A の最古の証拠が消えて A の年齢が IP-2 の行まで
    若返ってしまう（R11）。id_clients は identity ごとに first_seen
    を MIN で保ち続けるので、IP の移動では動かない。再割当で新しい
    MAC が現れた場合も、その MAC の id_clients 行は自分自身の初回
    merge から始まるため、IP の年齢を継承することはない（R04）。
    なお ip_mac_history の valid_from は「区間の境界の推定」であって
    観測時刻ではないので、年齢には使わない（同じく R04）。

    id_clients に行が無い identity（id_clients 導入前の DB 等）は、
    ip_mac の (IP, MAC) 組ごとの first_seen にフォールバックする。
    """
    if not identity.startswith("mac:"):
        return None
    row = conn.execute(
        "SELECT first_seen FROM id_clients WHERE identity = ?",
        (identity,),
    ).fetchone()
    if row and row[0] is not None:
        return row[0]
    mac = identity[4:]
    row = conn.execute(
        "SELECT MIN(first_seen) FROM ip_mac WHERE mac = ?", (mac,)
    ).fetchone()
    return row[0] if row and row[0] is not None else None


_SCOPE_MAP = None


def _scope_for_ip(ip):
    """IP の network_scope（config の network_scopes で管理者指定）。"""
    global _SCOPE_MAP
    if _SCOPE_MAP is None:
        _SCOPE_MAP = resolver.ScopeMap(
            CONFIG["network_scopes"], CONFIG["default_scope"])
    return _SCOPE_MAP.scope_for(ip)


def _ensure_unresolved_retired(conn):
    """R75 の処理済み時刻テーブル（既存 DB への追加移行）。"""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS unresolved_retired ("
        "  network_scope TEXT, ip_address TEXT,"
        "  retired_last_seen REAL,"
        "  PRIMARY KEY (network_scope, ip_address))")


def _retired_map(conn, now):
    """{(scope, ip): retired_last_seen}。保持期限切れはここで落とす。

    掃除済みバケットの最終観測時刻だけを有限期間保持し、それ
    以前の観測の再収集ではバケットを再生成しない（R75）。
    MAC・宛先・学習情報は一切持たないので、IP 再割当時に過去の
    身元が継承されることはない。期限は再収集窓より長く取る
    （_unresolved_config で下限強制）ため、期限切れの記録が
    落ちる頃には対象観測は通常の再収集窓からも外れている。
    """
    _ensure_unresolved_retired(conn)
    cut = now - CONFIG["unresolved"]["retired_retention_hours"] * HOUR
    conn.execute(
        "DELETE FROM unresolved_retired WHERE retired_last_seen < ?",
        (cut,))
    # R77: DNS 観測時刻は Pi-hole 由来で小数部を持ち得る。処理済み
    # 時刻も同じ精度で保持・比較する（整数化すると同一秒内の
    # 掃除済み観測が「新しい」と誤判定されバケットが復活する）。
    return {(scope, ip): float(last) for scope, ip, last in conn.execute(
        "SELECT network_scope, ip_address, retired_last_seen "
        "FROM unresolved_retired")}


def _retire_unresolved_bucket(conn, scope, ip, last_seen):
    """掃除するバケットの最終観測時刻を処理済みとして記録する。"""
    _ensure_unresolved_retired(conn)
    conn.execute(
        "INSERT INTO unresolved_retired "
        "  (network_scope, ip_address, retired_last_seen) "
        "VALUES (?, ?, ?) "
        "ON CONFLICT (network_scope, ip_address) DO UPDATE SET "
        "  retired_last_seen = MAX(retired_last_seen, "
        "                          excluded.retired_last_seen)",
        (scope, ip, float(last_seen)))


def _enforce_retired_caps(conn):
    """処理済み記録にもバケットと同じ件数上限を効かせる（R75）。

    超過分は retired_last_seen の古い方から落とす。再収集窓の
    内側にある記録が上限で落ちた場合は古い観測でバケットが
    再生成され得るが、無制限に溜めるより有限化を優先する
    （バケット本体の上限と同じ割り切り）。
    """
    _ensure_unresolved_retired(conn)
    per = CONFIG["unresolved"]["max_per_scope"]
    total = CONFIG["unresolved"]["max_total"]
    scopes = [r[0] for r in conn.execute(
        "SELECT network_scope FROM unresolved_retired "
        "GROUP BY network_scope HAVING COUNT(*) > ?", (per,)).fetchall()]
    for scope in scopes:
        conn.execute(
            "DELETE FROM unresolved_retired WHERE network_scope = ? "
            "AND rowid NOT IN (SELECT rowid FROM unresolved_retired "
            "WHERE network_scope = ? "
            "ORDER BY retired_last_seen DESC LIMIT ?)",
            (scope, scope, per))
    n = conn.execute(
        "SELECT COUNT(*) FROM unresolved_retired").fetchone()[0]
    if n > total:
        conn.execute(
            "DELETE FROM unresolved_retired WHERE rowid NOT IN "
            "(SELECT rowid FROM unresolved_retired "
            "ORDER BY retired_last_seen DESC LIMIT ?)", (total,))


def _replace_unresolved_bucket(conn, scope, ip, domains, first_ts,
                               last_ts):
    """未解決バケットの要約を、今回の収集ウィンドウの全集計で置き換える。

    domains は {domain: [count, first_ts]} で、このウィンドウに現れた
    ドメイン全部。件数の意味論は pairs / hourly と同じ「直近ウィンドウ
    の集約値」（R05）で、バケット単位で丸ごと置き換える（R12）:
    同じログを再収集しても件数は増えず、ウィンドウから消えたドメイン
    は要約からも消える。残ったドメインの first_seen だけは前回の要約
    から引き継いで MIN を保つ（「いつから見えているか」は鮮度判定の
    材料なので、窓が滑っても若返らせない）。バケット行自体の
    first_seen / last_seen は MIN / MAX で保つ。

    ドメイン要約は {domain: [count, first_seen]} の JSON で、件数が
    上限を超えたら件数の少ない方を "_other" に畳む（バケットが際限
    なく育たないための上限。端末同定を諦めた集約なので、畳んだ分の
    内訳が消えるのは仕様のうち）。"_other" も毎回このウィンドウの
    落ち分から作り直す — 前回の "_other" に加算していくと、再収集の
    たびに落ち分のドメインが二重に数えられて膨らむ（R12）。
    """
    if not domains:
        return
    row = conn.execute(
        "SELECT domain_summary FROM unresolved_buckets "
        "WHERE network_scope = ? AND ip_address = ?",
        (scope, ip)).fetchone()
    old = {}
    if row:
        try:
            old = json.loads(row[0] or "{}")
        except ValueError:
            old = {}
    cap = max(2, CONFIG["unresolved"]["domain_cap"])
    items = sorted(domains.items(), key=lambda kv: -kv[1][0])
    summary = {}
    named = items if len(items) <= cap else items[:cap - 1]
    for d, (c, f) in named:
        if d in old:
            f = min(f, old[d][1])
        summary[d] = [c, f]
    rest = items[len(named):]
    if rest:
        other_first = min(f for _d, (_c, f) in rest)
        if "_other" in old:
            other_first = min(other_first, old["_other"][1])
        summary["_other"] = [sum(c for _d, (c, _f) in rest), other_first]
    total = sum(v[0] for v in summary.values())
    conn.execute(
        """
        INSERT INTO unresolved_buckets
          (network_scope, ip_address, first_seen, last_seen, query_count,
           domain_summary)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT (network_scope, ip_address) DO UPDATE SET
          first_seen = MIN(first_seen, excluded.first_seen),
          last_seen = MAX(last_seen, excluded.last_seen),
          query_count = excluded.query_count,
          domain_summary = excluded.domain_summary
        """,
        (scope, ip, first_ts, last_ts, total, json.dumps(summary)),
    )


def merge(conn, combined, learned=None, now=0, resolver=None):
    """合算済みの収集結果を state に取り込む。

    hourly は「その時間帯の確定値」として置き換える。再収集した時間帯は
    合算済みの値で上書きされるので、二重数えにはならない。
    あわせて同一性（MAC 主キー）軸の id_pairs / id_clients を維持する。
    MAC が引けない観測は id_pairs / id_clients に入れず、未解決
    バケット（unresolved_buckets）へ集約する。

    帰属の規則（R02/R04/R08 で統一）:
    - resolver が渡された場合（lease-feed 有効時）は、その判定が正。
      イベント時刻ごとに resolver を引き、引けた観測だけを MAC
      identity に帰属させる。旧 ip_mac / ip_mac_history は一切参照
      しない（期限切れ・鮮度切れの対応が旧 DB から復活しない）。
      後から判明した MAC であっても、イベント時刻に有効だった
      情報源でしか引けないため、未解決時代の観測が MAC の学習・
      身元年齢に算入されることはない。
    - resolver が無い場合（従来構成）は ip_mac_history の区間で
      決める従来動作のまま。
    どちらの経路でも、時間帯ごとの帰属は id_hourly に確定記録し、
    読み替え（_id_hourly_series）はそれを正とする。後から対応表が
    育っても、確定済みの帰属は書き換わらない。

    resolver 経路ではさらに集約の境界規則を適用する（R16/R17）:
    - ペア集約の開始時刻と終了時刻で帰属が異なる場合、その集約は
      解決境界をまたいでいるため割り切れない。identity 学習にも
      未解決バケットにも入れない（どちら側にも寄せない）。
    - id_hourly に確定記録済みの (client, hour) の帰属は不動。
      再収集で現在の判定が記録と食い違う時間帯は学習対象から
      外し、その時間帯に触れるペア集約も学習しない。記録と一致
      する場合だけ、件数を最新窓の値に置き換える。
    - 時間帯の新規記録は、時間帯の開始・終了で帰属が一致する
      場合だけ行う（途中で帰属が変わる時間帯は記録しない）。
    """
    # ARP 学習分を先に取り込む（同一性の判定材料を最新にしてから帰属する）
    for ip, mac in (learned or {}).items():
        _record_ip_mac(conn, ip, mac, now)

    def attribute(client, ts):
        """(client, ts) の帰属先 identity。MAC で引けなければ client 自身。"""
        if resolver is not None:
            mac = resolver.resolve(client, ts)
            return "mac:" + mac if mac else client
        return _identity_at(conn, client, ts)

    # R17: id_hourly に確定記録済みの帰属は再収集で書き換えない。
    # この merge が触れる (client, hour) の記録を先読みする
    # （行が無ければ None）。判定は merge 開始時点の記録に対して行う。
    _recorded = {}

    def recorded_identity(client, hour):
        key = (client, hour)
        if key not in _recorded:
            row = conn.execute(
                "SELECT identity FROM id_hourly "
                "WHERE client = ? AND hour = ?", (client, hour)).fetchone()
            _recorded[key] = row[0] if row else None
        return _recorded[key]

    def touches_fixed_hour(client, first_ts, last_ts, ident):
        """[first_ts, last_ts] が ident と異なる identity で確定済みの
        時間帯に触れていれば True。その集約は確定済みデータと競合
        するので学習に使わない（R17）。"""
        h = first_ts - first_ts % HOUR
        last_h = last_ts - last_ts % HOUR
        while h <= last_h:
            rec = recorded_identity(client, h)
            if rec is not None and rec != ident:
                return True
            h += HOUR
        return False

    id_agg = {}
    # (scope, ip) -> {"domains": {domain: [count, first_ts]},
    #                 "first": ts, "last": ts}。バケットの要約は
    # ウィンドウ単位で丸ごと置き換えるため、ドメインを先に全部集める。
    bucket_agg = {}
    # R75: 掃除済みバケットの処理済み時刻。それ以前の観測だけでは
    # バケットを再生成しない（同定情報の鮮度切れ後に古い DNS
    # ログの再収集で復活・再通知しないため）。
    retired = _retired_map(conn, now)
    for (client, domain), (count, _nx, first_ts, last_ts) in combined["pairs"].items():
        # ペアは [first_ts, last_ts] の集約値で、途中で割ることは
        # できない。resolver 経路では最終イベント時刻の対応で代表
        # させる（bindings や fastlane の解決時刻と揃える）。その
        # 時刻より後に取得された対応表は使われないため、未解決時代
        # の集約が後から MAC に寄ることはない。従来経路は first_ts
        # の区間判定のまま。
        # ただし resolver 経路では境界規則（R16/R17）を先に適用する:
        # 開始・終了で帰属が異なる集約（解決境界またぎ）と、確定
        # 済み時間帯に触れて現在の帰属と食い違う集約は、identity
        # 学習にも未解決バケットにも入れない。
        learn = True
        if resolver is not None:
            ident = attribute(client, last_ts)
            if attribute(client, first_ts) != ident:
                learn = False           # R16: 解決境界をまたぐ集約
            elif touches_fixed_hour(client, first_ts, last_ts, ident):
                learn = False           # R17: 確定済み帰属と競合
        else:
            ident = attribute(client, first_ts)
        if ident.startswith("mac:"):
            if learn:
                a = id_agg.setdefault((ident, domain),
                                      [0, first_ts, last_ts])
                a[0] += count
                a[1] = min(a[1], first_ts)
                a[2] = max(a[2], last_ts)
        elif client not in SELF_IPS and learn:
            # MAC が引けない観測は identity として育てず、未解決
            # バケットへ集約する（端末同定は諦め、アドレス単位で見る）。
            scope = _scope_for_ip(client)
            retired_last = retired.get((scope, client))
            if retired_last is not None and last_ts <= retired_last:
                # R75: 掃除済みの観測の再収集。新しい未同定観測が
                # 無い限りバケットを復活させない。
                pass
            else:
                # 処理済み境界をまたぐ集約は、新しい観測が存在する
                # ことだけを根拠にバケットを作り、開始時刻は境界の
                # 直後へ寄せる（古い観測の first_seen で若返らせ
                # ない。件数は集約値のため旧分を含むが、バケット
                # 存在の根拠は境界より後の観測である）。
                eff_first = first_ts
                if retired_last is not None:
                    # R77: 境界直後は retired_last の次の表現可能値。
                    # +1 秒補正は小数時刻で first_seen > last_seen の
                    # 時系列矛盾を作る。last_ts > retired_last が
                    # この分岐の前提なので、nextafter は last_ts 以下。
                    eff_first = max(
                        first_ts,
                        min(math.nextafter(retired_last, math.inf),
                            last_ts))
                bk = bucket_agg.setdefault(
                    (scope, client),
                    {"domains": {}, "first": eff_first,
                     "last": last_ts})
                d = bk["domains"].setdefault(domain, [0, eff_first])
                d[0] += count
                d[1] = min(d[1], eff_first)
                bk["first"] = min(bk["first"], eff_first)
                bk["last"] = max(bk["last"], last_ts)
        conn.execute(
            """
            INSERT INTO pairs (client, domain, first_seen, last_seen, recent_count)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (client, domain) DO UPDATE SET
              first_seen = MIN(first_seen, excluded.first_seen),
              last_seen = MAX(last_seen, excluded.last_seen),
              recent_count = excluded.recent_count
            """,
            (client, domain, first_ts, last_ts, count),
        )
        conn.execute(
            """
            INSERT INTO clients (client, first_seen) VALUES (?, ?)
            ON CONFLICT (client) DO UPDATE SET
              first_seen = MIN(first_seen, excluded.first_seen)
            """,
            (client, first_ts),
        )
    for (scope, ip), bk in bucket_agg.items():
        _replace_unresolved_bucket(conn, scope, ip, bk["domains"],
                                   bk["first"], bk["last"])
    if resolver is not None:
        # R73: バケットの終了判定は「現在の有効な同定情報」で行う。
        # DNS 観測が無くても、現在 MAC が判明した既存バケットは
        # 掃除する。逆に、過去の解決済み DNS 観測だけを根拠に
        # より新しい未同定観測のバケットを消さない（旧 resolved_ips
        # の無条件削除は廃止）。現在の MAC が分かったことと過去の
        # 通信主体が分かったことは別であり、バケットの履歴・宛先・
        # 身元年齢は MAC identity へ一切継承しない。削除は
        # network_scope × IP 単位で、scope が現在の判定と一致する
        # バケットだけを対象にする（別 scope の同番は別物）。
        # 鮮度切れ・STALE だけの情報では消さない（resolve_current）。
        resolve_current = getattr(resolver, "resolve_current", None)
        for scope, ip, bucket_last in conn.execute(
                "SELECT network_scope, ip_address, last_seen "
                "FROM unresolved_buckets").fetchall():
            if scope != _scope_for_ip(ip):
                continue
            if resolve_current is not None:
                mac = resolve_current(ip, now)
            else:
                mac = resolver.resolve(ip, now)
            if mac:
                # R75: 掃除した観測の最終時刻を処理済みとして残し、
                # 同定情報の鮮度切れ後に古いログの再収集だけで
                # バケットが復活しないようにする。
                _retire_unresolved_bucket(conn, scope, ip, bucket_last)
                conn.execute(
                    "DELETE FROM unresolved_buckets "
                    "WHERE network_scope = ? AND ip_address = ?",
                    (scope, ip))
    elif learned:
        # 従来構成（resolver 無し）では ARP 学習分が現在の同定情報。
        # 同じくバケット終了判定だけに使い、過去観測の帰属は
        # ip_mac 区間モデルのまま変えない（R73）。
        for scope, ip, bucket_last in conn.execute(
                "SELECT network_scope, ip_address, last_seen "
                "FROM unresolved_buckets").fetchall():
            if scope == _scope_for_ip(ip) and learned.get(ip):
                _retire_unresolved_bucket(conn, scope, ip, bucket_last)
                conn.execute(
                    "DELETE FROM unresolved_buckets "
                    "WHERE network_scope = ? AND ip_address = ?",
                    (scope, ip))
    _enforce_retired_caps(conn)
    for (ident, domain), (count, first_ts, last_ts) in id_agg.items():
        conn.execute(
            """
            INSERT INTO id_pairs (identity, domain, first_seen, last_seen, recent_count)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (identity, domain) DO UPDATE SET
              first_seen = MIN(first_seen, excluded.first_seen),
              last_seen = MAX(last_seen, excluded.last_seen),
              recent_count = excluded.recent_count
            """,
            (ident, domain, first_ts, last_ts, count),
        )
        conn.execute(
            """
            INSERT INTO id_clients (identity, first_seen) VALUES (?, ?)
            ON CONFLICT (identity) DO UPDATE SET
              first_seen = MIN(first_seen, excluded.first_seen)
            """,
            (ident, first_ts),
        )
    for (client, hour), (count, nx) in combined["hourly"].items():
        conn.execute(
            "INSERT OR REPLACE INTO hourly (client, hour, count, nx) VALUES (?, ?, ?, ?)",
            (client, hour, count, nx),
        )
        # 時間帯の帰属はここで確定させ、id_hourly に記録する（R08）。
        # 帰属時刻は時間バケットの開始時刻で統一する。
        if resolver is not None:
            rec = recorded_identity(client, hour)
            if rec is not None:
                # R17: 確定済みの帰属は再収集で書き換えない。現在の
                # 判定が記録と一致する場合だけ、件数を最新窓の値に
                # 置き換える（identity は不動）。食い違う時間帯は
                # 学習対象から外し、記録はそのまま残す。
                if rec == attribute(client, hour):
                    conn.execute(
                        "INSERT OR REPLACE INTO id_hourly "
                        "(client, hour, identity, count, nx) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (client, hour, rec, count, nx),
                    )
                continue
            ident = attribute(client, hour)
            if ident != attribute(client, hour + HOUR - 1):
                # R16: 時間帯の途中で帰属が変わる時間帯は、集約を
                # 割り切れないので記録しない（どちら側にも寄せない）。
                continue
            conn.execute(
                "INSERT INTO id_hourly "
                "(client, hour, identity, count, nx) VALUES (?, ?, ?, ?, ?)",
                (client, hour, ident, count, nx),
            )
        else:
            ident = attribute(client, hour)
            conn.execute(
                "INSERT OR REPLACE INTO id_hourly "
                "(client, hour, identity, count, nx) VALUES (?, ?, ?, ?, ?)",
                (client, hour, ident, count, nx),
            )
    # 端末の名前/MAC は取れた分だけ clients に反映する（行がある端末のみ）
    for ip, entry in (combined.get("client_info") or {}).items():
        if entry.get("name"):
            conn.execute(
                "UPDATE clients SET name = ? WHERE client = ?", (entry["name"], ip)
            )
        if entry.get("mac"):
            conn.execute(
                "UPDATE clients SET mac = ? WHERE client = ?", (entry["mac"], ip)
            )
    # FTL の仮置き文字列（ip-...）が MAC 欄に入り込んでいたら掃除する
    conn.execute("UPDATE clients SET mac = NULL WHERE mac LIKE 'ip-%'")
    # clients.mac へ同期する（実 MAC の正は ip_mac。取り込みは冒頭で済み）
    conn.execute(
        """
        UPDATE clients SET mac = (
          SELECT mac FROM ip_mac WHERE ip_mac.ip = clients.client
        ) WHERE client IN (SELECT ip FROM ip_mac)
        """
    )


DEVICE_NAMES = {}


def _load_device_names():
    """手動マップを読む。キーは MAC（大文字化して照合）または IP。"""
    try:
        with open(CONFIG["device_names_path"], encoding="utf-8") as f:
            raw = json.load(f)
    except Exception:
        return {}
    names = {}
    for key, value in raw.items():
        if isinstance(value, str) and value:
            names[key.upper()] = value
    return names


def client_label(conn, client):
    """通知用の端末表記: 'IP (名前, MAC)'。

    名前の優先順位: 手動マップ（MAC キー → IP キー）> FTL が知っている名前。
    """
    row = conn.execute(
        "SELECT name, mac FROM clients WHERE client = ?", (client,)
    ).fetchone()
    ftl_name = (row[0] or "") if row else ""
    mac = (row[1] or "") if row else ""
    # FTL の自動仮名（ip-<自IP>）や MAC そのままの名前は「名前なし」として扱う
    if ftl_name == "ip-" + client or (mac and ftl_name.upper() == mac.upper()):
        ftl_name = ""
    # MAC 欄に入った仮置き文字列（ip-...）も MAC として扱わない
    if mac.startswith("ip-"):
        mac = ""
    friendly = ""
    if mac:
        friendly = DEVICE_NAMES.get(mac.upper(), "")
    if not friendly:
        friendly = DEVICE_NAMES.get(client.upper(), "")
    if not friendly:
        friendly = ftl_name or ""
    extras = []
    if friendly:
        extras.append(friendly)
    if mac:
        extras.append(mac)
    return client + (" (%s)" % ", ".join(extras) if extras else "")


def identity_label(conn, identity):
    """identity 用の通知表記。MAC identity は代表 IP のラベルで出す。"""
    if identity.startswith("mac:"):
        row = conn.execute(
            "SELECT ip FROM ip_mac WHERE mac = ? ORDER BY last_seen DESC LIMIT 1",
            (identity[4:],),
        ).fetchone()
        if row:
            return client_label(conn, row[0])
        mac = identity[4:]
        friendly = DEVICE_NAMES.get(mac.upper(), "")
        extras = ", ".join(x for x in (friendly, mac) if x)
        return "mac:" + mac + (" (%s)" % extras if extras else "")
    return client_label(conn, identity)


def _identity_matches_ips(conn, identity, ips):
    """identity が IP リスト（ignore 系 config）に該当するか。"""
    if identity in ips:
        return True
    return any(ip in ips for ip in _identity_ips(conn, identity))


# ---------------------------------------------------------------- 検知
# dry-run（プレビュー）では True の間だけ alerts テーブルによる抑制を効かせる。
# 検証したい時に本番の抑制に邪魔されないよう、run() が dry_run で切り替える。
HONOR_ALERTS = True


def already_alerted(conn, client, kind, akey, now, days=ALERT_SUPPRESS_DAYS):
    if not HONOR_ALERTS:
        return False
    row = conn.execute(
        "SELECT ts FROM alerts WHERE client = ? AND kind = ? AND akey = ?",
        (client, kind, akey),
    ).fetchone()
    return row is not None and row[0] >= now - days * DAY


def record_alert(conn, client, kind, akey, now):
    conn.execute(
        "INSERT OR REPLACE INTO alerts (client, kind, akey, ts) VALUES (?, ?, ?, ?)",
        (client, kind, akey, now),
    )


def _defang(domain):
    """通知文中のドメインをリンク化されない形（[.] 置換）にする。

    Nextcloud Talk のクライアント（iOS で実証、2026-11-16）がメッセージ中の
    ベアドメインをリンクと解釈し、サーバー側リンクプレビューがそのドメインを
    取得しに行く。監視通知に載ったドメインを監視対象のサーバー自身が踏む
    自己言及ループ（リゾルバ自身の名義で出る幽霊 findings）の再発防止と、
    本当に悪性のドメインをサーバーが自動取得する事故の防止のため、表示だけ
    defang する。判定・記録・抑制は元のドメイン文字列のまま扱う。
    """
    return domain.replace(".", "[.]")


def _domain_ignored(domain):
    """config の ignore_domain_patterns にマッチするか。

    "*.example.com" は example.com 配下すべて（自身を含む）に、
    素の文字列は完全一致にマッチする。ホスト名の一部がローテーションする
    インフラ（Delivery Optimization 等）を族ごと外すためのもの。
    NEW_PAIR にだけ効く（NX_SPIKE / NIGHT には効かない）。
    PTR 逆引き（in-addr.arpa / ip6.arpa）は常時除外する: 逆引き先は
    相手 IP ごとに新規化し、cast 探索等で構造的に増えるため、
    新規宛先としての信号価値がない（fastlane の NX 除外と同趣旨）。
    """
    d = domain.rstrip(".").lower()
    if d.endswith(".in-addr.arpa") or d.endswith(".ip6.arpa"):
        return True
    for pat in CONFIG["ignore_domain_patterns"]:
        if pat.startswith("*."):
            suffix = pat[2:]
            if domain == suffix or domain.endswith("." + suffix):
                return True
        elif domain == pat:
            return True
    return False


def check_new_pairs(conn, now, skip_identities=frozenset()):
    """NEW_PAIR は同一性（MAC 主キー）軸で判定する。

    id_pairs は端末の全 IP 時代を通した履歴なので、DHCP の引っ越しや
    使い回し IP への移動では、既知の宛先が「新規」に化けることはない。
    「機器らしい」判定の宛先数は、直近 new_pair_window_days 日の窓の
    うち first_seen が ESTABLISHED_DAYS より古い＝確立済みの宛先だけを
    数える（生涯累計だと、宛先が少しずつ増える IoT が永久に対象外に
    なる。逆に窓の全数を数えると、暴れた端末が自分の宛先数で上限を
    超えて検知対象から卒業してしまう＝自己除外）。
    """
    findings = []  # (identity, kind, akey, text)
    rows = conn.execute(
        """
        SELECT identity, domain, recent_count FROM id_pairs
        WHERE first_seen >= ? AND recent_count >= ?
          AND domain LIKE '%.%'
          AND (SELECT COUNT(*) FROM id_pairs q
               WHERE q.identity = id_pairs.identity AND q.last_seen >= ?
                 AND q.first_seen < ?) <= ?
        ORDER BY identity, recent_count DESC
        """,
        (now - DAY, NEW_PAIR_MIN_COUNT,
         now - CONFIG["new_pair_window_days"] * DAY,
         now - ESTABLISHED_DAYS * DAY,
         CONFIG["new_pair_max_client_pairs"]),
    ).fetchall()
    by_id = {}
    for ident, domain, count in rows:
        by_id.setdefault(ident, []).append((domain, count))
    for ident, items in sorted(by_id.items()):
        if ident in skip_identities:
            continue
        if _identity_matches_ips(conn, ident, CONFIG["ignore_new_pair"]):
            continue
        fresh = [
            (d, c) for d, c in items
            if not _domain_ignored(d)
            and not already_alerted(conn, ident, "NEW_PAIR", d, now)
        ]
        if not fresh:
            continue
        shown = fresh[:NEW_PAIR_MAX_PER_CLIENT]
        text = "、".join("%s (%d回)" % (_defang(d), c) for d, c in shown)
        if len(fresh) > len(shown):
            text += " ほか%d件" % (len(fresh) - len(shown))
        findings.append((ident, "NEW_PAIR", [d for d, _ in fresh],
                         "■ 新規宛先 %s: %s" % (identity_label(conn, ident), text)))
    return findings


def known_released_identities(conn, now):
    """同一性は新しいが MAC 自体は既知（1時間以上前から観測）の集合。

    MAC の初観測が遅れた古い端末が同一性として新規に現れた場合の
    NEW_PAIR 初回抑制用（従来のリース替え抑制の同一性版）。
    """
    out = set()
    rows = conn.execute(
        "SELECT identity FROM id_clients WHERE first_seen >= ?", (now - DAY,)
    ).fetchall()
    for (ident,) in rows:
        since = _identity_known_since(conn, ident)
        if since is not None and since <= now - HOUR:
            out.add(ident)
    return out


def check_unresolved_buckets(conn, now):
    """未解決バケットの発見系通知（通知のみ。橋渡し対象にはしない）。

    MAC が引けないアドレスについては「新しい物理端末が出た」とは
    断定せず、「未解決アドレスの出現」「その新規宛先」として出す。
    バケットの年齢は身元年齢として一切使わない（7日 gate 等の判定は
    id_clients を見る既存チェック側の仕事で、バケットはそこに現れない）。
    """
    findings = []
    # R73 補助: 最終通信から24時間以上経過したバケットは通知しない
    # （掃除漏れ・再収集でも古いバケットから新規通知を出さない）。
    rows = conn.execute(
        "SELECT network_scope, ip_address, first_seen, query_count, "
        "domain_summary FROM unresolved_buckets "
        "WHERE last_seen >= ? "
        "ORDER BY network_scope, ip_address", (now - DAY,)).fetchall()
    for scope, ip, fs, qc, summ in rows:
        pseudo = "unresolved:%s:%s" % (scope, ip)
        try:
            summary = json.loads(summ or "{}")
        except ValueError:
            summary = {}
        named = [(d, v[0], v[1]) for d, v in summary.items() if d != "_other"]
        if fs >= now - DAY:
            if already_alerted(conn, pseudo, "UNRESOLVED_NEW", pseudo,
                               now, days=30):
                continue
            top = sorted(named, key=lambda t: -t[1])[:3]
            text = "、".join("%s (%d回)" % (_defang(d), c) for d, c, _f in top)
            findings.append(
                (pseudo, "UNRESOLVED_NEW", [pseudo],
                 "■ 未解決アドレスの出現 %s %s（端末未同定・MAC不明）: "
                 "直近の宛先 %s" % (scope, ip, text or "-")))
            continue  # 出現したてのバケットは新規宛先を二重に言わない
        fresh = [(d, c) for d, c, f in named
                 if f >= now - DAY
                 and not already_alerted(conn, pseudo, "UNRESOLVED_PAIR",
                                         d, now)]
        if not fresh:
            continue
        shown = fresh[:NEW_PAIR_MAX_PER_CLIENT]
        text = "、".join("%s (%d回)" % (_defang(d), c) for d, c in shown)
        if len(fresh) > len(shown):
            text += " ほか%d件" % (len(fresh) - len(shown))
        findings.append(
            (pseudo, "UNRESOLVED_PAIR", [d for d, _c in fresh],
             "■ 未解決アドレスの新規宛先 %s %s（端末未同定・MAC不明）: %s"
             % (scope, ip, text)))
    return findings


def check_new_clients(conn, now):
    findings = []
    rows = conn.execute(
        "SELECT identity FROM id_clients WHERE first_seen >= ?", (now - DAY,)
    ).fetchall()
    for (ident,) in rows:
        # MAC が1時間以上前から既知なら、IP が変わっただけの既知端末
        since = _identity_known_since(conn, ident)
        if since is not None and since <= now - HOUR:
            continue
        if already_alerted(conn, ident, "NEW_CLIENT", ident, now, days=30):
            continue
        findings.append((ident, "NEW_CLIENT", [ident],
                         "■ 新規クライアント %s" % identity_label(conn, ident)))
    return findings


def _id_hourly_series(conn):
    """同一性軸の時間帯系列 {identity: {hour: [count, nx]}}。

    観測データ（hourly、IP キー）と学習データ（id_hourly、merge() が
    帰属と件数を確定記録したもの）を混ぜないのが原則。

    lease-feed 有効時: 系列は id_hourly だけで作る。identity だけで
    なく件数・NX 数も確定記録の値を正とし、hourly は一切参照しない。
      - 件数まで id_hourly を正とする（R21）。確定済みの時間帯を
        別 identity の判定で再収集すると hourly は新しい窓の値に
        置き換わるが、学習系列は記録された件数のまま汚染されない。
      - id_hourly に行が無い時間帯は、どの identity の系列にも
        入らない（R22）。R16 で学習対象から外した境界の時間帯を、
        読み出し側が ip_mac 履歴から復元してはならない。過去分の
        引き継ぎが必要なら、読み出しではなく明示的な移行で行う。
      - 対象は MAC identity の行だけ。未解決のまま IP identity で
        記録された行はアドレス単位の観測であり、MAC 学習の系列
        には入れない（呼び出し側は全て id_clients / id_pairs の
        MAC identity で引く）。同一 MAC が複数 IP を使った時間帯は
        IP ごとの行を合算する。
    lease-feed 無効時（従来構成）: 従来どおり hourly を、id_hourly の
    確定帰属があればそれで、無ければ _identity_at で読み替える
    （従来動作のまま変更しない）。
    """
    if CONFIG["lease_feed"]["enabled"]:
        series = {}
        for identity, hour, count, nx in conn.execute(
                "SELECT identity, hour, SUM(count), SUM(nx) "
                "FROM id_hourly WHERE identity LIKE 'mac:%' "
                "GROUP BY identity, hour"):
            series.setdefault(identity, {})[hour] = [count, nx]
        return series
    series = {}
    fixed = {}
    try:
        for client, hour, ident in conn.execute(
                "SELECT client, hour, identity FROM id_hourly"):
            fixed[(client, hour)] = ident
    except Exception:
        fixed = {}
    cache = {}
    rows = conn.execute("SELECT client, hour, count, nx FROM hourly").fetchall()
    for client, hour, count, nx in rows:
        key = (client, hour)
        ident = fixed.get(key)
        if ident is None:
            ident = cache.get(key)
            if ident is None:
                ident = _identity_at(conn, client, hour)
                cache[key] = ident
        per = series.setdefault(ident, {})
        a = per.setdefault(hour, [0, 0])
        a[0] += count
        a[1] += nx
    return series


def _series_sums(per, start, end):
    c = n = 0
    for hour, (count, nx) in per.items():
        if start <= hour < end:
            c += count
            n += nx
    return c, n


def check_nx_spike(conn, now):
    findings = []
    series = _id_hourly_series(conn)
    identities = [r[0] for r in conn.execute("SELECT identity FROM id_clients").fetchall()]
    for ident in identities:
        per = series.get(ident, {})
        c1, n1 = _series_sums(per, now - DAY, now)
        if c1 == 0 or n1 < NX_MIN_COUNT:
            continue
        ratio1 = n1 / c1
        if ratio1 < NX_MIN_RATIO:
            continue
        c0, n0 = _series_sums(per, now - 14 * DAY, now - DAY)
        ratio0 = (n0 / c0) if c0 else 0.0
        if n0 >= 10:
            # 倍率か差分のどちらかで発火。倍率だけだと平常率が約 1/3
            # 以上の端末（死んだベンダークラウドを叩き続ける等）は
            # 3 倍が 100% を超えて永遠に発火しない。
            factor_hit = ratio1 >= NX_BASELINE_FACTOR * ratio0
            delta_hit = (ratio1 - ratio0) >= NX_DELTA_MIN
            if not (factor_hit or delta_hit):
                continue
        akey = datetime.fromtimestamp(now, JST).strftime("%Y-%m-%d")
        if already_alerted(conn, ident, "NX_SPIKE", akey, now, days=1):
            continue
        findings.append((ident, "NX_SPIKE", [akey],
                         "■ NXDOMAIN急増 %s: 24hで %d件 (率 %.0f%%、平常 %.0f%%)"
                         % (identity_label(conn, ident), n1, ratio1 * 100, ratio0 * 100)))
    return findings


def _night_window(day):
    """JST の day 00:00–05:00 の (start, end) epoch。"""
    start = datetime(day.year, day.month, day.day, 0, 0, tzinfo=JST)
    return int(start.timestamp()), int((start + timedelta(hours=5)).timestamp())


def check_night(conn, now):
    findings = []
    now_jst = datetime.fromtimestamp(now, JST)
    if now_jst.hour < 6:
        return findings  # 夜間が終わるまでは判定しない
    today = now_jst.date()
    start, end = _night_window(today)
    series = _id_hourly_series(conn)
    identities = [r[0] for r in conn.execute("SELECT identity FROM id_clients").fetchall()]
    for ident in identities:
        per = series.get(ident, {})
        last, _ = _series_sums(per, start, end)
        if last < NIGHT_MIN_COUNT:
            continue
        past = []
        for i in range(1, 15):
            s, e = _night_window(today - timedelta(days=i))
            cnt, _nx = _series_sums(per, s, e)
            # その日に活動があった端末の夜だけをサンプルにする
            day_total, _ = _series_sums(per, s, s + DAY)
            if day_total > 0:
                past.append(cnt)
        if len(past) < NIGHT_MIN_NIGHTS:
            continue
        # 実測では端末の夜間件数は「ほぼゼロか数百件」の二峰性で、中央値は
        # 基準にならない（NTP リトライやゲームのDLがある夜は平常運転）。
        # 「その端末にとって前例のない夜か」を過去最大との比較で判定する。
        past_max = max(past)
        if last < max(NIGHT_FACTOR * past_max, NIGHT_MIN_COUNT):
            continue
        akey = today.strftime("%Y-%m-%d")
        if already_alerted(conn, ident, "NIGHT", akey, now, days=1):
            continue
        findings.append((ident, "NIGHT", [akey],
                         "■ 夜間通信 %s: 0–5時 %d件 (過去の最大 %d件)"
                         % (identity_label(conn, ident), last, past_max)))
    return findings


# ---------------------------------------------------------------- activeban 橋渡し
# drift2alert は読み取り専用の検知器のまま、危険シグナルだけを activeban に
# report する（append-only の一方向）。執行と検証は activeban 側の仕事で、
# ここでは「定量的な根拠（recent）と普段の様子（baseline）」を同梱する。
# NEW_PAIR / NEW_CLIENT は発見シグナルなので対象にしない。

# ---------------------------------------------------------------- インテル

_INTEL_CACHE = {"path": None, "mtime": None, "domains": frozenset()}


def load_intel_domains():
    """インテルリスト（1行1ドメイン、# 始まりはコメント）を読む。

    読めない・無い場合は空集合（= INTEL 検知は黙って無効。リストの
    取得失敗で検知全体を落とさない）。mtime が変わった時だけ読み直す。
    """
    path = CONFIG["intel"]["path"]
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return frozenset()
    if _INTEL_CACHE["path"] == path and _INTEL_CACHE["mtime"] == mtime:
        return _INTEL_CACHE["domains"]
    domains = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                d = line.strip().lower().rstrip(".")
                if d and not d.startswith("#"):
                    domains.add(d)
    except OSError:
        return frozenset()
    _INTEL_CACHE.update(path=path, mtime=mtime, domains=frozenset(domains))
    return _INTEL_CACHE["domains"]


def intel_match(domain, listed):
    """domain がリスト記載ドメイン自身かそのサブドメインなら記載側を返す。

    巻き上げるのは「記載ドメインの配下」方向だけ。記載されたサブ
    ドメインから親や兄弟へは広げない（共有ホスティング等の巻き添え
    回避）。
    """
    d = domain.lower().rstrip(".")
    while d:
        if d in listed:
            return d
        if "." not in d:
            return None
        d = d.split(".", 1)[1]
    return None


def check_intel(conn, now):
    """脅威インテル一致: 直近24hに触った宛先を静的リストと突き合わせる。

    first_seen を問わないのが要点。ベースラインに毒が入って「普段の
    宛先」化した C2 はベースライン系の検知では原理的に拾えないが、
    静的リストなら拾える。再通知は (同一性, ドメイン) で1日抑制。
    """
    findings = []
    if not CONFIG["intel"]["enabled"]:
        return findings
    listed = load_intel_domains()
    if not listed:
        return findings
    rows = conn.execute(
        "SELECT identity, domain, recent_count FROM id_pairs "
        "WHERE last_seen >= ? ORDER BY identity, recent_count DESC",
        (now - DAY,)).fetchall()
    by_id = {}
    for ident, domain, count in rows:
        entry = intel_match(domain, listed)
        if entry:
            by_id.setdefault(ident, []).append((domain, count))
    for ident, items in sorted(by_id.items()):
        fresh = [(d, c) for d, c in items
                 if not already_alerted(conn, ident, "INTEL", d, now, days=1)]
        if not fresh:
            continue
        shown = fresh[:NEW_PAIR_MAX_PER_CLIENT]
        text = "、".join("%s (%d回)" % (_defang(d), c) for d, c in shown)
        if len(fresh) > len(shown):
            text += " ほか%d件" % (len(fresh) - len(shown))
        findings.append((ident, "INTEL", [d for d, _ in fresh],
                         "■ 脅威インテル一致 %s: %s [%s]"
                         % (identity_label(conn, ident), text,
                            CONFIG["intel"]["name"])))
    return findings


def check_intel_health(conn, now):
    """インテルリスト自体の健全性。監視の無言の死を防ぐための警告。

    リストが読めない/空だと INTEL 検知は黙って無効になる（取得失敗時
    は旧ファイルを守る設計なので、鮮度の劣化も同じ形で現れる）。
    有効化されているのに使えない状態は、検知の不在ではなく故障と
    して通知する。警告は1日1回まで（identity="system" で記録）。
    """
    findings = []
    if not CONFIG["intel"]["enabled"]:
        return findings
    path = CONFIG["intel"]["path"]
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = None
    if mtime is None or not load_intel_domains():
        if not already_alerted(conn, "system", "INTEL_HEALTH", "missing",
                               now, days=1):
            findings.append(
                ("system", "INTEL_HEALTH", ["missing"],
                 "■ 警告: インテルリストが読めない/空のため INTEL 検知が"
                 "無効です: %s" % path))
    elif now - mtime > INTEL_STALE_HOURS * 3600:
        if not already_alerted(conn, "system", "INTEL_HEALTH", "stale",
                               now, days=1):
            findings.append(
                ("system", "INTEL_HEALTH", ["stale"],
                 "■ 警告: インテルリストが %d 時間更新されていません"
                 "（intel_fetch のタイマーを確認）"
                 % int((now - mtime) // 3600)))
    return findings


def check_new_pair_burst(conn, now, skip_identities=frozenset()):
    """新規宛先バースト: 24hの新規宛先の「数」そのものを見る。

    NEW_PAIR は宛先ごとに2回以上を要求するため、多数の新規宛先へ
    1回ずつという無差別な型（探索・列挙）ですり抜ける。ここでは
    NEW_PAIR と同じ「機器らしい」適格条件の端末に限って件数で拾う。
    人間の端末は日常的に100件超の新規宛先を踏むので対象にしない。
    """
    findings = []
    rows = conn.execute(
        """
        SELECT identity, COUNT(*) AS n FROM id_pairs
        WHERE first_seen >= ? AND domain LIKE '%.%'
          AND (SELECT COUNT(*) FROM id_pairs q
               WHERE q.identity = id_pairs.identity AND q.last_seen >= ?
                 AND q.first_seen < ?) <= ?
        GROUP BY identity HAVING n >= ?
        ORDER BY n DESC
        """,
        (now - DAY, now - CONFIG["new_pair_window_days"] * DAY,
         now - ESTABLISHED_DAYS * DAY,
         CONFIG["new_pair_max_client_pairs"],
         CONFIG["new_pair_burst_threshold"]),
    ).fetchall()
    for ident, n in rows:
        if ident in skip_identities:
            continue
        if _identity_matches_ips(conn, ident, CONFIG["ignore_new_pair"]):
            continue
        akey = datetime.fromtimestamp(now, JST).strftime("%Y-%m-%d")
        if already_alerted(conn, ident, "NEW_PAIR_BURST", akey, now, days=1):
            continue
        top = [r[0] for r in conn.execute(
            "SELECT domain FROM id_pairs WHERE identity = ? "
            "AND first_seen >= ? ORDER BY recent_count DESC LIMIT 5",
            (ident, now - DAY)).fetchall()]
        findings.append((ident, "NEW_PAIR_BURST", [akey],
                         "■ 新規宛先バースト %s: 24hで新規 %d件（%s）"
                         % (identity_label(conn, ident), n,
                            "、".join(_defang(d) for d in top))))
    return findings


def _median(values):
    s = sorted(values)
    n = len(s)
    if n == 0:
        return 0.0
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def check_trend(conn, now):
    """緩やかな増加（徐汚染）の検知。通知のみ（報告対象にしない）。

    短窓 vs 直近平常の比較は、2 週間以上かけた坂を平常側に取り込む。
    ここでは 10 日バケットの傾きそのものを見る。対象は NEW_PAIR と
    同じ適格（確立済みの宛先種類が上限以下＝機器らしい端末）
    かつ、既知になってから TREND_MIN_AGE_DAYS 以上経った端末だけ。
    人の端末は利用の増加が正常なので構造的に入ってこないし、
    新規端末は「ゼロから増えている」ようにしか見えないので年齢で
    除外する。IoT の正常な変化は階段型（水準が変わって平ら）で、
    坂が続くこと自体が異常の形、という前提の検知。
    """
    findings = []
    window = CONFIG["new_pair_window_days"] * DAY
    cap = CONFIG["new_pair_max_client_pairs"]
    eligible = {r[0] for r in conn.execute(
        "SELECT identity FROM id_pairs WHERE last_seen >= ? "
        "AND first_seen < ? "
        "GROUP BY identity HAVING COUNT(*) <= ?",
        (now - window, now - ESTABLISHED_DAYS * DAY, cap)).fetchall()}
    first_seen = dict(conn.execute(
        "SELECT identity, first_seen FROM id_clients").fetchall())
    ignores = CONFIG["ignore_new_pair"]
    series = _id_hourly_series(conn)
    today = datetime.fromtimestamp(now, JST).date()

    def day_total(per, day):
        start = int(datetime(day.year, day.month, day.day,
                             tzinfo=JST).timestamp())
        return _series_sums(per, start, start + DAY)[0]

    for ident in sorted(eligible):
        fs = first_seen.get(ident)
        if fs is None or fs > now - TREND_MIN_AGE_DAYS * DAY:
            continue
        if ignores and _identity_matches_ips(conn, ident, ignores):
            continue
        per = series.get(ident, {})

        # 通信量: 10 日 × 3 バケットの日次中央値の傾き
        medians = []
        for b in range(TREND_VOL_BUCKETS):
            newest = today - timedelta(days=b * TREND_BUCKET_DAYS)
            days = [newest - timedelta(days=i)
                    for i in range(TREND_BUCKET_DAYS)]
            medians.append(_median([day_total(per, d) for d in days]))
        medians.reverse()  # 古い順
        if (medians[0] > 0
                and all(medians[i + 1] >= TREND_VOL_STEP * medians[i]
                        for i in range(len(medians) - 1))
                and medians[-1] >= TREND_VOL_TOTAL * medians[0]
                and medians[-1] >= TREND_VOL_MIN
                and not already_alerted(conn, ident, "TREND", "volume",
                                        now, days=TREND_SUPPRESS_DAYS)):
            findings.append(
                (ident, "TREND", ["volume"],
                 "■ 緩やかな増加 %s: 通信量の10日中央値が %s と増加継続"
                 "（徐汚染の型）"
                 % (identity_label(conn, ident),
                    " → ".join("%g" % m for m in medians))))

        # 宛先種類: 10 日 × 4 バケットの新規宛先数の傾き
        counts = []
        for b in range(TREND_DST_BUCKETS):
            end = now - b * TREND_BUCKET_DAYS * DAY
            start = end - TREND_BUCKET_DAYS * DAY
            counts.append(conn.execute(
                "SELECT COUNT(*) FROM id_pairs WHERE identity = ? "
                "AND first_seen >= ? AND first_seen < ?",
                (ident, start, end)).fetchone()[0])
        counts.reverse()  # 古い順
        if (all(counts[i + 1] > counts[i]
                for i in range(len(counts) - 1))
                and counts[-1] >= TREND_DST_MIN_LAST
                and counts[-1] >= TREND_DST_TOTAL * max(counts[0], 1)
                and not already_alerted(conn, ident, "TREND",
                                        "destinations", now,
                                        days=TREND_SUPPRESS_DAYS)):
            findings.append(
                (ident, "TREND", ["destinations"],
                 "■ 緩やかな増加 %s: 新規宛先数が10日毎に %s と増加継続"
                 % (identity_label(conn, ident),
                    " → ".join(str(c) for c in counts))))
    return findings


CANARY_DOMAIN = "canary.activeban.invalid"


def _device_for_identity(conn, identity):
    """identity から activeban の device {mac, ip, name} を組み立てる。"""
    if identity.startswith("mac:"):
        mac = identity[4:].upper()
        # ip_mac の mac は小文字で記録されるため大文字小文字を問わない
        # （履歴側の照合と同じ形。ここが素の等号だと現在行に当たらず、
        # 履歴が無い端末では ip が常に None になる）。
        row = conn.execute(
            "SELECT ip FROM ip_mac WHERE upper(mac) = ? "
            "ORDER BY last_seen DESC LIMIT 1",
            (mac,),
        ).fetchone()
        if not row:
            # ip_mac（現在の対応）に無い MAC は、履歴の最新区間から拾う。
            # 複数インタフェースの端末では現在の行が別 MAC を指していて
            # ip=None になることがある（実例: 開発用 PC の第2 MAC）。
            row = conn.execute(
                "SELECT ip FROM ip_mac_history WHERE upper(mac) = ? "
                "ORDER BY valid_from DESC LIMIT 1",
                (mac,),
            ).fetchone()
        return {"mac": mac, "ip": row[0] if row else None,
                "name": DEVICE_NAMES.get(mac)}
    return {"mac": None, "ip": identity,
            "name": DEVICE_NAMES.get(identity.upper())}


def _baseline_summary(conn, identity, now):
    """端末の普段の様子を state から作る（直近30日）。

    top_domains は「7日以上前から知っている宛先」を普段の集合の近似として
    recent_count 順に最大10件。量と NX 率は hourly の同一性軸集計から。
    """
    series = _id_hourly_series(conn).get(identity, {})
    days = {}
    for hour, (count, nx) in series.items():
        if hour >= now - DAY:
            continue  # 直近24hは「普段」ではない（イベント側の数字なので外す）
        a = days.setdefault(hour // DAY, [0, 0])
        a[0] += count
        a[1] += nx
    per_day = sorted(v[0] for v in days.values())
    median = per_day[len(per_day) // 2] if per_day else 0
    total = sum(v[0] for v in days.values())
    nx_total = sum(v[1] for v in days.values())
    top = [r[0] for r in conn.execute(
        "SELECT domain FROM id_pairs WHERE identity = ? AND first_seen <= ? "
        "ORDER BY recent_count DESC LIMIT 10",
        (identity, now - 7 * DAY)).fetchall()]
    row = conn.execute(
        "SELECT first_seen FROM id_clients WHERE identity = ?",
        (identity,)).fetchone()
    return {
        "period_days": 30,
        "queries_per_day_median": median,
        "top_domains": top,
        "nx_rate": round(nx_total / total, 4) if total else 0.0,
        "first_seen": row[0] if row else None,
    }


def _recent_nx(conn, identity, now):
    """NX_SPIKE 用の recent（直近24h の定量値と新規宛先）。"""
    series = _id_hourly_series(conn).get(identity, {})
    c1, n1 = _series_sums(series, now - DAY, now)
    c0, n0 = _series_sums(series, now - 14 * DAY, now - DAY)
    new_peers = [r[0] for r in conn.execute(
        "SELECT domain FROM id_pairs WHERE identity = ? AND first_seen >= ? "
        "ORDER BY recent_count DESC LIMIT 10",
        (identity, now - DAY)).fetchall()]
    return {
        "window_seconds": DAY,
        "counts": {"queries": c1, "nx": n1},
        "nx_ratio": round(n1 / c1, 4) if c1 else 0.0,
        "baseline_nx_ratio": round(n0 / c0, 4) if c0 else 0.0,
        "new_peers": new_peers,
    }


def _attribution(conn, identity, start, end):
    """検知窓 [start, end) の帰属区間と、比較可能な検知時件数を返す。

    戻り値: (segments, detection_queries, detection_nx)。segments は
    [client, seg_start, seg_end] の列、detection_* はその区間を
    作ったのと同じ (client, hour) 行の合計（R38）。追加クエリの
    集計 total / nx_total と同じ時間窓・同じ帰属・同じ重複除外
    （(client, hour) 単位で一意化し、区間は client ごとに併合して
    重なりを無くす）で比較できるのはこの値で、recent.counts と
    一致するのが通常だが、比較の根拠は区間を作った行そのものに置く。

    検知（check_nx_spike / check_night / _series_sums）が数えたのは
    start <= hour < end の時間バケットで、その帰属は
    _id_hourly_series と同じ規則で決まる:
      - lease-feed 有効時: id_hourly の確定記録だけ
      - 無効時: hourly の各行を id_hourly の確定帰属、無ければ
        _identity_at で読み替えたもの
    ここでも同じ規則で (client, hour) を拾い、バケットと検知窓の
    交わりを区間とする。現在の MAC/IP 対応で過去ログを引き直す
    ことはしない（IP 再割当で別端末のクエリが混入するため）。
    """
    rows = {}  # (client, hour) -> (count, nx)（重複行は二重に数えない）
    if CONFIG["lease_feed"]["enabled"]:
        for client, hour, count, nx in conn.execute(
                "SELECT client, hour, count, nx FROM id_hourly "
                "WHERE identity = ? AND hour >= ? AND hour < ?",
                (identity, start, end)):
            rows.setdefault((client, hour),
                            (int(count or 0), int(nx or 0)))
    else:
        fixed = {}
        try:
            for client, hour, ident in conn.execute(
                    "SELECT client, hour, identity FROM id_hourly "
                    "WHERE hour >= ? AND hour < ?", (start, end)):
                fixed[(client, hour)] = ident
        except Exception:
            fixed = {}
        cache = {}
        for client, hour, count, nx in conn.execute(
                "SELECT client, hour, count, nx FROM hourly "
                "WHERE hour >= ? AND hour < ?", (start, end)):
            ident = fixed.get((client, hour))
            if ident is None:
                ident = cache.get((client, hour))
                if ident is None:
                    ident = _identity_at(conn, client, hour)
                    cache[(client, hour)] = ident
            if ident == identity:
                rows.setdefault((client, hour),
                                (int(count or 0), int(nx or 0)))
    per_client = {}
    detection_queries = 0
    detection_nx = 0
    for (client, hour), (count, nx) in rows.items():
        seg = (max(hour, start), min(hour + HOUR, end))
        if seg[1] > seg[0]:
            per_client.setdefault(client, []).append(seg)
            detection_queries += count
            detection_nx += nx
    segments = []
    for client in sorted(per_client):
        merged = []
        for seg_start, seg_end in sorted(per_client[client]):
            if merged and seg_start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], seg_end)
            else:
                merged.append([seg_start, seg_end])
        segments.extend([client, s, e] for s, e in merged)
    return segments, detection_queries, detection_nx


def _nx_attribution(conn, identity, start, end):
    """_attribution の (segments, detection_nx) だけを返す形。"""
    segments, _queries, detection_nx = _attribution(
        conn, identity, start, end)
    return segments, detection_nx


def _nx_attribution_segments(conn, identity, start, end):
    """_nx_attribution の区間だけを返す（従来の呼び出し形）。"""
    return _nx_attribution(conn, identity, start, end)[0]


def _aggregate_nx_results(results):
    """ノード別 NX ドメイン件数を全体集計する。

    results は成功したノードの応答 dict の列（nx_domains は全件）。
    distinct はドメイン集合の和集合（ノード別 distinct の合算では
    ない）、top は全体集計後の上位10件（各ノード上位10件の合算では
    ない）。同数はドメイン名順で決定的にする。
    _nx_total は応答したノード分の NX 合計（R38 の比較用）。collector
    の nx_total は truncated 時も切り捨て前の合計なので、妥当な値が
    あればそれを使い、無ければ nx_domains の合計で代用する。
    """
    counts = {}
    truncated = False
    nx_total = 0
    for data in results:
        if not isinstance(data, dict):
            raise ValueError("nx collect response is not an object")
        truncated = truncated or bool(data.get("truncated"))
        listed = 0
        for domain, count in data.get("nx_domains") or []:
            if isinstance(domain, str) and domain:
                try:
                    counts[domain] = counts.get(domain, 0) + int(count)
                    listed += int(count)
                except (TypeError, ValueError):
                    continue
        node_total = data.get("nx_total")
        if isinstance(node_total, bool) \
                or not isinstance(node_total, int) \
                or node_total < listed:
            node_total = listed
        nx_total += node_total
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "top_nx_domains": [{"domain": d, "nx": c} for d, c in top],
        "nx_distinct_domains": len(counts),
        "_truncated": truncated,
        "_nx_total": nx_total,
    }


def fetch_nx_evidence(conn, identity, now, fetch=None, nodes=None,
                      timeout=None, deadline=None):
    """NX_SPIKE の判断材料を検知時 FTL 追加クエリで取得し recent へ足す分を返す。

    検知と同じ窓（直近24h: [now-DAY, now)）・同じ帰属条件
    （_nx_attribution）で各ノードへ問い合わせる。例外は
    投げない: 追加クエリの失敗で REPORT（＝BAN 発火）を妨げない。
    一部ノードだけ成功した場合はその分で集計し、取得状況を
    nx_query に観測事実として残す（不完全な集計を完全と偽らない）。
    全滅・帰属区間なし・ノード未設定の場合は top_nx_domains /
    nx_distinct_domains を付けない（空リストで「材料あり」に
    見せない。材料不足として検証側が keep に倒れる形を保つ）。

    nx_query の取得成功と集計整合は別物として記録する（R38）:
      query_complete  全ノードが応答し truncated でない（取得の完全性）
      detection_nx    区間を作った行の NX 合計（比較可能な検知時件数）
      nx_total        応答したノード分の追加集計 NX 合計（無応答時は null）
      nx_count_delta  nx_total - detection_nx（比較不能時は null）
      nx_count_match  query_complete 時のみ true/false、それ以外は
                      null（部分集計の一致を完全一致と偽らない）
    全ノード応答成功でも件数が食い違うことはある（収集後の FTL
    変化・保持期限切れ・ドメイン空の NX 等）。その場合も
    query_complete は true のまま、nx_count_match=false で明示する。

    deadline は time.monotonic() 基準の全体予算の期限（R39）。
    期限を過ぎていれば問い合わせ自体を行わず、budget_exhausted=true
    の nx_query だけを返す（呼び出し側は従来 evidence で REPORT
    する）。期限までの残りが端末ごと timeout より短ければ、待ちも
    collect_nx へ渡す timeout も残り時間で切り詰める。
    """
    start, end = now - DAY, now
    if timeout is None:
        timeout = CONFIG["activeban"].get("nx_evidence_timeout_seconds", 15)
    timeout = max(0.1, float(timeout))
    status = {
        "query_complete": False,
        "nodes_queried": 0,
        "nodes_succeeded": 0,
        "window_start": start,
        "window_end": end,
        "attributed_clients": 0,
        "segments": 0,
        "truncated": False,
        "detection_nx": None,
        "nx_total": None,
        "nx_count_delta": None,
        "nx_count_match": None,
        "budget_exhausted": False,
    }
    if deadline is not None and time.monotonic() >= deadline:
        status["budget_exhausted"] = True
        return {"nx_query": status}
    try:
        segments, detection_nx = _nx_attribution(
            conn, identity, start, end)
    except Exception as e:
        print("nx evidence: attribution lookup failed (%s); "
              "reporting without NX domains" % e, file=sys.stderr)
        return {"nx_query": status}
    status["detection_nx"] = detection_nx
    status["attributed_clients"] = len({s[0] for s in segments})
    status["segments"] = len(segments)
    if nodes is None:
        nodes = list(CONFIG["nodes"])
    if not segments or not nodes:
        return {"nx_query": status}
    effective = timeout
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            status["budget_exhausted"] = True
            return {"nx_query": status}
        effective = min(timeout, remaining)
    if fetch is None:
        def fetch(node, segs):
            return collect_nx(node, segs, effective)
    status["nodes_queried"] = len(nodes)
    results = []
    # ノード障害で検知処理全体を止めない: 並行に問い合わせ、全体の
    # 待ちも effective で打ち切る（collect_nx 側の subprocess timeout
    # が実処理の上限、こちらの wait は応答が返らない fetch への保険）。
    ex = ThreadPoolExecutor(max_workers=max(1, len(nodes)))
    try:
        futures = {ex.submit(fetch, node, segments): node
                   for node in nodes}
        done, pending = _futures_wait(list(futures), timeout=effective)
        for fut in done:
            try:
                data = fut.result()
                if not isinstance(data, dict) \
                        or not isinstance(data.get("nx_domains"), list):
                    raise ValueError("malformed nx collect response")
                results.append(data)
            except Exception as e:
                print("nx evidence: query failed on %s (%s); "
                      "continuing with partial evidence"
                      % (futures[fut], e), file=sys.stderr)
        if pending and effective < timeout:
            # 端末ごと上限ではなく全体予算で待ちを切った。
            status["budget_exhausted"] = True
        for fut in pending:
            print("nx evidence: query timed out on %s after %gs; "
                  "continuing with partial evidence"
                  % (futures[fut], effective), file=sys.stderr)
    finally:
        ex.shutdown(wait=False)
    status["nodes_succeeded"] = len(results)
    if not results:
        return {"nx_query": status}
    try:
        agg = _aggregate_nx_results(results)
    except Exception as e:
        print("nx evidence: aggregation failed (%s); "
              "reporting without NX domains" % e, file=sys.stderr)
        status["nodes_succeeded"] = 0
        return {"nx_query": status}
    status["truncated"] = agg.pop("_truncated")
    status["nx_total"] = agg.pop("_nx_total")
    status["nx_count_delta"] = status["nx_total"] - detection_nx
    status["query_complete"] = (
        status["nodes_succeeded"] == status["nodes_queried"]
        and not status["truncated"])
    if status["query_complete"]:
        status["nx_count_match"] = (
            status["nx_total"] == detection_nx)
    agg["nx_query"] = status
    return agg



# ---------------------------------------------------------------- NIGHT 証跡
# NIGHT は NX_SPIKE と同じ REPORT 経路（bridge_outbox -> activeban
# report、trigger "night"、trigger_class は policy 側で normal）で
# BAN 対象にする。新しい執行経路は作らない。MAC 同定済み identity
# だけを橋渡しし、未同定（unresolved / 旧 IP identity）は通知のみ。
# ドメイン別件数は state に無い（id_pairs は収集窓の集約）ため、
# NX と同じく検知時の帰属区間で FTL へ追加クエリする。取得失敗・
# 予算切れでも REPORT は止めず、取れなかった項目は null（不明）と
# 明示する。空リストや 0 で「無かった」ことにしない。
NIGHT_EVIDENCE_DOMAIN_LIMIT = 30   # evidence に載せるドメイン数の上限
NIGHT_EVIDENCE_NEW_RESERVE = 10    # うち新規/不明宛先に確保する枠
# evidence 全体の上限。activeban 側の観測 evidence 上限（16384
# バイト）を超えると evidence ごと切り捨てられて LLM 自動解除が
# 保留になるため、それより十分小さい値で自前に収める。
NIGHT_EVIDENCE_MAX_BYTES = 12000
NIGHT_EVIDENCE_DOMAIN_MAX_CHARS = 253  # FQDN の最大長


def _sanitize_untrusted(text, limit):
    """信頼できない文字列（ドメイン名等）を evidence 用に整える。

    制御文字・双方向制御文字は置換し、長さは limit で切る。戻り値は
    (整えた文字列, 切ったか, 元の長さ)。ドメイン名は攻撃者が選べる
    文字列であり、指示文として読ませない前提はプロンプト側でも
    明示するが、表示・ログを壊す文字はここで落とす。
    """
    raw = text if isinstance(text, str) else str(text)
    cleaned = "".join(
        ch if (ch >= " " and ch != "\x7f"
               and ch not in "\u202a\u202b\u202c\u202d\u202e"
                             "\u2066\u2067\u2068\u2069")
        else "\ufffd"
        for ch in raw)
    if len(cleaned) > limit:
        return cleaned[:limit], True, len(raw)
    return cleaned, False, len(raw)


def _night_evidence_window(now):
    """直近に終わった夜間窓 (date, start, end)。検知は 06:00 以降に
    当日 00:00–05:00 を見る（check_night）ので、06:00 前に呼ばれた
    場合は前日の窓を指す。"""
    now_jst = datetime.fromtimestamp(now, JST)
    day = now_jst.date()
    if now_jst.hour < 6:
        day = day - timedelta(days=1)
    start, end = _night_window(day)
    return day, start, end


def _night_recent(conn, identity, now):
    """NIGHT 用 recent の state 由来部分（検知と同じ系列で再計算）。

    ドメイン別内訳はここでは null（不明）のままにし、fetch_night_
    evidence が取れた分だけ埋める。過去夜間は check_night と同じ
    サンプル規則（その日に活動があった夜だけ、直近14夜）で列挙する。
    """
    day, start, end = _night_evidence_window(now)
    per = _id_hourly_series(conn).get(identity, {})
    last, last_nx = _series_sums(per, start, end)
    hourly = []
    for h in range(5):
        hour_start = start + h * HOUR
        count, nx = per.get(hour_start, [0, 0])
        hourly.append({
            "hour_start": hour_start,
            "hour_local": "%02d:00" % h,
            "queries": count,
            "nx": nx,
        })
    past = []
    for i in range(1, 15):
        past_day = day - timedelta(days=i)
        s, e = _night_window(past_day)
        cnt, _nx = _series_sums(per, s, e)
        day_total, _ = _series_sums(per, s, s + DAY)
        if day_total > 0:
            past.append({"date": past_day.isoformat(), "queries": cnt})
    past.reverse()  # 古い順
    past_counts = [p["queries"] for p in past]
    past_max = max(past_counts) if past_counts else None
    return {
        "kind": "NIGHT",
        "detected_at": now,
        "detected_at_jst": datetime.fromtimestamp(now, JST).isoformat(),
        "timezone": "Asia/Tokyo",
        "window_start": start,
        "window_end": end,
        "window_seconds": end - start,
        "window_local": "%s 00:00-05:00 JST" % day.isoformat(),
        "counts": {"queries": last, "nx": last_nx},
        "nx_ratio": round(last_nx / last, 4) if last else None,
        "hourly": hourly,
        "hourly_granularity_seconds": HOUR,
        "past_nights": past,
        "sample_nights": len(past),
        "nights_considered": 14,
        "past_max": past_max,
        "past_median": _median(past_counts) if past_counts else None,
        # 過去最大が 0 の夜は倍率が定義できない。無限大や大きな数で
        # 偽らず null（不明）にする。
        "ratio_to_past_max": (round(last / past_max, 3)
                              if past_max else None),
        "threshold": {"min_count": NIGHT_MIN_COUNT,
                      "factor": NIGHT_FACTOR,
                      "min_nights": NIGHT_MIN_NIGHTS},
        # 以下は FTL 追加クエリで埋める。取れなければ null のまま
        # （不明）。0 や空リストで「無かった」ことにしない。
        "domains": None,
        "listed_domains": None,
        "unique_domains": None,
        "unique_domains_exact": False,
        "omitted_domains": None,
        "omitted_queries": None,
        # R103: queries whose domain name could not be collected
        # (empty/non-string in FTL). Null = unknown, never zero.
        "unnamed_queries": None,
        "domain_classes": None,
        "reply_types": None,
        "reply_types_complete": False,
        "evidence_truncated": False,
        "domain_query": None,
    }


def _night_domain_classes(conn, identity, domains, start, end):
    """ドメイン -> (class, first_seen) を学習前ベースラインで分類する。

    class は known（窓開始より前に学習済み）/ new（窓の中で初めて
    学習）/ unknown（id_pairs に無い、または first_seen が窓終了後で
    帰属と矛盾する）。「new」は絶対に初めてではなく drift2alert が
    窓の中で初めて学習したという意味で、保持期間切れ・帰属境界で
    学習されなかった宛先は unknown に落ちる。
    """
    first_seen = {}
    domain_list = list(domains)
    for i in range(0, len(domain_list), 500):
        chunk = domain_list[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for domain, fs in conn.execute(
                "SELECT domain, first_seen FROM id_pairs "
                "WHERE identity = ? AND domain IN (%s)" % marks,
                [identity] + chunk):
            first_seen[domain] = fs
    out = {}
    for domain in domain_list:
        fs = first_seen.get(domain)
        if fs is None or fs >= end:
            out[domain] = ("unknown", fs if fs is not None else None)
        elif fs < start:
            out[domain] = ("known", fs)
        else:
            out[domain] = ("new", fs)
    return out


def _select_night_domains(entries):
    """載せるドメインを選ぶ。上位枠＋新規/不明の確保枠＋埋め戻し。

    entries は {domain, queries, nx, class, first_seen} の列（全件）。
    件数上位だけだと、既知宛先の洪水に新規宛先が押し出されて
    「何が新しく現れたか」が LLM から見えなくなるため、新規
    （次いで不明）宛先に確保枠を持つ。確保枠が余れば上位の続きで
    埋める。各 entry に selection（top / reserve / fill）を付ける。
    """
    ordered = sorted(entries, key=lambda e: (-e["queries"], e["domain"]))
    limit = NIGHT_EVIDENCE_DOMAIN_LIMIT
    reserve = NIGHT_EVIDENCE_NEW_RESERVE
    selected = []
    chosen = set()
    for entry in ordered[:max(0, limit - reserve)]:
        entry = dict(entry, selection="top")
        selected.append(entry)
        chosen.add(entry["domain"])
    reserve_pool = [e for e in ordered if e["domain"] not in chosen
                    and e["class"] in ("new", "unknown")]
    # 新規を不明より先に確保する（件数順は各クラス内で保つ）。
    reserve_pool.sort(key=lambda e: (0 if e["class"] == "new" else 1,
                                     -e["queries"], e["domain"]))
    for entry in reserve_pool[:reserve]:
        entry = dict(entry, selection="reserve")
        selected.append(entry)
        chosen.add(entry["domain"])
    for entry in ordered:
        if len(selected) >= limit:
            break
        if entry["domain"] in chosen:
            continue
        selected.append(dict(entry, selection="fill"))
        chosen.add(entry["domain"])
    # 表示順は件数降順（同数はドメイン名順）で決定的にする。
    selected.sort(key=lambda e: (-e["queries"], e["domain"]))
    return selected


def _aggregate_domain_results(results):
    """ノード別ドメイン集計を全体集計する（NX 版と同じ考え方）。

    distinct はドメイン集合の和集合、上位抽出は全体集計後に行う。
    reply_type を持たないノードが混ざる場合、ドメイン別 nx は
    不明（None）として扱い、0 で偽らない。reply_types は応答した
    うち reply_type を持つノード分の合計で、完全かどうかは
    _reply_types_complete で別に示す。
    """
    counts = {}  # domain -> [queries, nx]
    truncated = False
    malformed = False
    total = 0
    # R103: queries with no collectable domain name, summed over the
    # responding nodes. None = unknown for at least one node (the
    # breakdown must not be called complete then).
    unnamed_total = 0
    reply_types = {}
    reply_nodes = 0
    for data in results:
        if not isinstance(data, dict):
            raise ValueError("domain collect response is not an object")
        node_truncated = bool(data.get("truncated"))
        truncated = truncated or node_truncated
        node_malformed = False
        listed = 0
        for item in data.get("domains") or []:
            try:
                domain, count, nx = item[0], int(item[1]), int(item[2])
            except (TypeError, ValueError, IndexError):
                malformed = node_malformed = True
                continue
            if not isinstance(domain, str) or not domain or count < 0:
                malformed = node_malformed = True
                continue
            entry = counts.setdefault(domain, [0, 0])
            entry[0] += count
            entry[1] += max(0, nx)
            listed += count
        node_total = data.get("total")
        if isinstance(node_total, bool) \
                or not isinstance(node_total, int) \
                or node_total < listed:
            node_total = listed
            malformed = node_malformed = True
        total += node_total
        # unnamed_total is part of node_total but of no domain entry.
        # The collector reports it explicitly; when absent (older
        # collector shape) it is derivable only from an untruncated,
        # internally consistent response. Anything inconsistent is
        # malformed with the missing count unknown, never guessed.
        unnamed = data.get("unnamed_total")
        if unnamed is None and not node_truncated \
                and not node_malformed:
            unnamed = node_total - listed
        if isinstance(unnamed, bool) \
                or not isinstance(unnamed, int) \
                or unnamed < 0 \
                or listed + unnamed > node_total \
                or (not node_truncated
                    and listed + unnamed != node_total):
            malformed = True
            unnamed_total = None
        elif unnamed_total is not None:
            unnamed_total += unnamed
        node_reply = data.get("reply_types")
        if isinstance(node_reply, dict):
            reply_nodes += 1
            for code, count in node_reply.items():
                try:
                    reply_types[str(code)] = \
                        reply_types.get(str(code), 0) + int(count)
                except (TypeError, ValueError):
                    malformed = True
    return {
        "_counts": counts,
        "_total": total,
        "_truncated": truncated,
        "_malformed": malformed,
        "_unnamed_total": unnamed_total,
        "_reply_types": reply_types if reply_nodes else None,
        "_reply_types_complete": reply_nodes == len(results),
        "_nx_known": reply_nodes == len(results),
    }


def fetch_night_evidence(conn, identity, now, start, end, fetch=None,
                         nodes=None, timeout=None, deadline=None):
    """NIGHT のドメイン別内訳を検知時 FTL 追加クエリで取得する。

    検知と同じ夜間窓・同じ帰属区間（_attribution）で各ノードへ
    問い合わせる。例外は投げない: 追加クエリの失敗で REPORT
    （＝BAN 発火）を妨げない。全滅・帰属区間なし・予算切れの場合は
    domain_query の状態だけを返し、ドメイン内訳は recent 側の
    null（不明）のままにする。部分成功では取れた分を載せ、
    query_complete=false と明示する（不完全な集計を完全と偽らない）。
    取得成功と集計整合（検知総数との一致）は NX 版と同じく分けて
    記録する。
    """
    if timeout is None:
        timeout = CONFIG["activeban"].get(
            "nx_evidence_timeout_seconds", 15)
    timeout = max(0.1, float(timeout))
    status = {
        "query_complete": False,
        "nodes_queried": 0,
        "nodes_succeeded": 0,
        "window_start": start,
        "window_end": end,
        "attributed_clients": 0,
        "segments": 0,
        "truncated": False,
        "malformed": False,
        # R103: queries included in query_total whose domain name
        # could not be collected. Null = unknown.
        "unnamed_queries": None,
        "detection_queries": None,
        "query_total": None,
        "count_delta": None,
        "count_match": None,
        "budget_exhausted": False,
    }
    if deadline is not None and time.monotonic() >= deadline:
        status["budget_exhausted"] = True
        return {"domain_query": status}
    try:
        segments, detection_queries, _detection_nx = _attribution(
            conn, identity, start, end)
    except Exception as e:
        print("night evidence: attribution lookup failed (%s); "
              "reporting without domain breakdown" % e,
              file=sys.stderr)
        return {"domain_query": status}
    status["detection_queries"] = detection_queries
    status["attributed_clients"] = len({s[0] for s in segments})
    status["segments"] = len(segments)
    if nodes is None:
        nodes = list(CONFIG["nodes"])
    if not segments or not nodes:
        return {"domain_query": status}
    effective = timeout
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            status["budget_exhausted"] = True
            return {"domain_query": status}
        effective = min(timeout, remaining)
    if fetch is None:
        def fetch(node, segs):
            return collect_domains(node, segs, effective)
    status["nodes_queried"] = len(nodes)
    results = []
    ex = ThreadPoolExecutor(max_workers=max(1, len(nodes)))
    try:
        futures = {ex.submit(fetch, node, segments): node
                   for node in nodes}
        done, pending = _futures_wait(list(futures), timeout=effective)
        for fut in done:
            try:
                data = fut.result()
                if not isinstance(data, dict) \
                        or not isinstance(data.get("domains"), list):
                    raise ValueError("malformed domain collect response")
                results.append(data)
            except Exception as e:
                print("night evidence: query failed on %s (%s); "
                      "continuing with partial evidence"
                      % (futures[fut], e), file=sys.stderr)
        if pending and effective < timeout:
            status["budget_exhausted"] = True
        for fut in pending:
            print("night evidence: query timed out on %s after %gs; "
                  "continuing with partial evidence"
                  % (futures[fut], effective), file=sys.stderr)
    finally:
        ex.shutdown(wait=False)
    status["nodes_succeeded"] = len(results)
    if not results:
        return {"domain_query": status}
    try:
        agg = _aggregate_domain_results(results)
        counts = agg.pop("_counts")
        classes = _night_domain_classes(
            conn, identity, counts.keys(), start, end)
    except Exception as e:
        print("night evidence: aggregation failed (%s); "
              "reporting without domain breakdown" % e,
              file=sys.stderr)
        status["nodes_succeeded"] = 0
        return {"domain_query": status}
    status["truncated"] = agg.pop("_truncated")
    status["malformed"] = agg.pop("_malformed")
    status["unnamed_queries"] = agg.pop("_unnamed_total")
    status["query_total"] = agg.pop("_total")
    reply_types = agg.pop("_reply_types")
    reply_complete = agg.pop("_reply_types_complete")
    nx_known = agg.pop("_nx_known")
    status["count_delta"] = status["query_total"] - detection_queries
    # R103: retrieval completeness and total consistency are
    # separate facts. query_complete means the named breakdown
    # covers every query: all nodes answered, nothing truncated or
    # malformed, and no unnamed queries. count_match compares the
    # totals (unnamed included) and is decidable whenever the
    # aggregated total itself is trustworthy, even when unnamed
    # queries make the breakdown incomplete. A mismatch can be an
    # excess (count_delta > 0) as well as a shortfall; neither is
    # a mere lower bound.
    total_trustworthy = (
        status["nodes_succeeded"] == status["nodes_queried"]
        and not status["truncated"] and not status["malformed"])
    status["query_complete"] = bool(
        total_trustworthy and status["unnamed_queries"] == 0)
    if total_trustworthy:
        status["count_match"] = (
            status["query_total"] == detection_queries)
    entries = []
    class_summary = {}
    for domain, (queries, nx) in counts.items():
        cls, first_seen = classes[domain]
        entries.append({"domain": domain, "queries": queries,
                        "nx": nx if nx_known else None,
                        "class": cls, "first_seen": first_seen})
        summary = class_summary.setdefault(
            cls, {"unique_domains": 0, "queries": 0})
        summary["unique_domains"] += 1
        summary["queries"] += queries
    for cls in ("known", "new", "unknown"):
        class_summary.setdefault(
            cls, {"unique_domains": 0, "queries": 0})
    selected = _select_night_domains(entries)
    listed = []
    for entry in selected:
        domain, was_truncated, original_length = _sanitize_untrusted(
            entry["domain"], NIGHT_EVIDENCE_DOMAIN_MAX_CHARS)
        item = {"domain": domain, "queries": entry["queries"],
                "nx": entry["nx"], "class": entry["class"],
                "first_seen": entry["first_seen"],
                "selection": entry["selection"]}
        if was_truncated:
            item["domain_truncated"] = True
            item["domain_original_length"] = original_length
        listed.append(item)
    listed_queries = sum(e["queries"] for e in selected)
    return {
        "domains": listed,
        "listed_domains": len(listed),
        # unique / omitted は収集できた範囲の値。exact でなければ
        # 下限値であり、省略分がさらにある可能性を残す。
        "unique_domains": len(counts),
        "unique_domains_exact": status["query_complete"],
        "omitted_domains": len(counts) - len(listed),
        # Includes unnamed_queries (they are in no listed domain).
        "omitted_queries": status["query_total"] - listed_queries,
        "unnamed_queries": status["unnamed_queries"],
        "domain_classes": class_summary,
        "reply_types": reply_types,
        "reply_types_complete": bool(
            reply_complete
            and status["nodes_succeeded"] == status["nodes_queried"]),
        "domain_query": status,
    }


def _cap_night_evidence_size(evidence):
    """evidence 全体を上限バイト数に収める（切り捨ては記録する）。

    まず載せたドメインを優先度の低い順（fill -> top -> reserve、
    各枠内では件数の少ない順）に落とし、omitted 件数を更新する。
    それでも収まらなければ reply_types の小さいコード、baseline の
    top_domains、過去夜間の列挙の順に落とす（past_max / 倍率などの
    要約は残す）。
    """
    def size():
        return len(json.dumps(evidence, ensure_ascii=False).encode())

    recent = evidence["recent"]
    if size() <= NIGHT_EVIDENCE_MAX_BYTES:
        return evidence
    recent["evidence_truncated"] = True
    domains = recent.get("domains") or []
    priority = {"fill": 0, "top": 1, "reserve": 2}
    while domains and size() > NIGHT_EVIDENCE_MAX_BYTES:
        victim = min(domains,
                     key=lambda e: (priority.get(e.get("selection"), 0),
                                    e["queries"], e["domain"]))
        domains.remove(victim)
        recent["listed_domains"] = len(domains)
        if recent.get("omitted_domains") is not None:
            recent["omitted_domains"] += 1
        if recent.get("omitted_queries") is not None:
            recent["omitted_queries"] += victim["queries"]
    reply_types = recent.get("reply_types") or {}
    while reply_types and size() > NIGHT_EVIDENCE_MAX_BYTES:
        smallest = min(reply_types, key=lambda c: reply_types[c])
        del reply_types[smallest]
        recent["reply_types_complete"] = False
    baseline = evidence.get("baseline") or {}
    while baseline.get("top_domains") \
            and size() > NIGHT_EVIDENCE_MAX_BYTES:
        baseline["top_domains"].pop()
    while recent.get("past_nights") \
            and size() > NIGHT_EVIDENCE_MAX_BYTES:
        recent["past_nights"].pop(0)
    return evidence

def _build_activeban_event(conn, identity, kind, now, nx_deadline=None):
    """検知結果を activeban の report イベント（JSON dict）に変換する。

    nx_deadline は判断材料の追加クエリ全体予算の期限（R39、
    monotonic 基準。NX / NIGHT 共用）。予算切れでもイベント自体は
    従来 evidence で必ず組み立てる。
    """
    device = _device_for_identity(conn, identity)
    baseline = _baseline_summary(conn, identity, now)
    if kind == "NX_SPIKE":
        recent = _recent_nx(conn, identity, now)
        # 判断材料（top_nx_domains / nx_distinct_domains）は検知時の
        # FTL 追加クエリで取る（pairs にはドメイン別 NX 内訳が無い）。
        # 取得失敗でも既存 evidence で REPORT する: BAN 発火を
        # 追加クエリの成否に依存させない。
        try:
            recent.update(fetch_nx_evidence(
                conn, identity, now, deadline=nx_deadline))
        except Exception as e:
            print("nx evidence: unexpected failure (%s); "
                  "reporting without NX domains" % e, file=sys.stderr)
            recent["nx_query"] = {"query_complete": False,
                                  "nodes_queried": 0,
                                  "nodes_succeeded": 0,
                                  "window_start": now - DAY,
                                  "window_end": now,
                                  "detection_nx": None,
                                  "nx_total": None,
                                  "nx_count_delta": None,
                                  "nx_count_match": None,
                                  "budget_exhausted": False}
        reason = ("NXDOMAIN spike: %d NX of %d queries in 24h (%.0f%%, "
                  "baseline %.0f%%)"
                  % (recent["counts"]["nx"], recent["counts"]["queries"],
                     recent["nx_ratio"] * 100,
                     recent["baseline_nx_ratio"] * 100))
        return {"device": device, "trigger": "behavior", "reason": reason,
                "ttl": CONFIG["activeban"]["ttl_seconds"],
                "evidence": {"recent": recent, "baseline": baseline}}
    if kind == "INTEL":
        listed = load_intel_domains()
        hits = []
        for domain, count in conn.execute(
                "SELECT domain, recent_count FROM id_pairs "
                "WHERE identity = ? AND last_seen >= ? "
                "ORDER BY recent_count DESC", (identity, now - DAY)):
            entry = intel_match(domain, listed)
            if entry:
                hits.append({"domain": domain, "listed_entry": entry,
                             "count": count})
        if not hits:
            return None
        return {"device": device, "trigger": "intel",
                "reason": ("threat intel match: %s listed in %s"
                           % (hits[0]["domain"], CONFIG["intel"]["name"])),
                "ttl": CONFIG["activeban"]["ttl_seconds"],
                "evidence": {
                    "intel": {"list": CONFIG["intel"]["name"],
                              "hits": hits[:10]},
                    "recent": {"window_seconds": DAY,
                               "counts": {"queries": sum(
                                   h["count"] for h in hits)}},
                    "baseline": baseline}}
    if kind == "NEW_PAIR_BURST":
        # 新生身元は橋渡ししない（通知のみ）。first_seen は
        # _baseline_summary が id_clients から引いたものを使う。
        # 年齢不明（行なし）も渡さない側に倒す。
        fs = baseline["first_seen"]
        if fs is None or fs > now - BURST_MIN_IDENTITY_AGE_DAYS * DAY:
            return None
        n = conn.execute(
            "SELECT COUNT(*) FROM id_pairs WHERE identity = ? "
            "AND first_seen >= ? AND domain LIKE '%.%'",
            (identity, now - DAY)).fetchone()[0]
        top = [r[0] for r in conn.execute(
            "SELECT domain FROM id_pairs WHERE identity = ? "
            "AND first_seen >= ? ORDER BY recent_count DESC LIMIT 10",
            (identity, now - DAY)).fetchall()]
        return {"device": device, "trigger": "behavior",
                "reason": ("new-destination burst: %d new domains in 24h"
                           % n),
                "ttl": CONFIG["activeban"]["ttl_seconds"],
                "evidence": {
                    "recent": {"window_seconds": DAY, "new_pair_count": n,
                               "top_new_domains": top},
                    "baseline": baseline}}
    if kind == "NIGHT":
        # MAC 同定済みだけを通常の BAN / LLM 検証経路へ渡す。
        # 未同定 identity（旧 IP identity 等）は通知のみで、IP だけを
        # 根拠に別端末を巻き込む暫定執行へは回さない。
        if not identity.startswith("mac:"):
            return None
        recent = _night_recent(conn, identity, now)
        # ドメイン別内訳は検知時の FTL 追加クエリで取る。取得失敗
        # でも state 由来 evidence で REPORT する: BAN 発火を
        # 追加クエリの成否に依存させない。取れなかった内訳は
        # recent 側で null（不明）のまま残る。
        try:
            recent.update(fetch_night_evidence(
                conn, identity, now,
                recent["window_start"], recent["window_end"],
                deadline=nx_deadline))
        except Exception as e:
            print("night evidence: unexpected failure (%s); "
                  "reporting without domain breakdown" % e,
                  file=sys.stderr)
            recent["domain_query"] = {
                "query_complete": False,
                "nodes_queried": 0,
                "nodes_succeeded": 0,
                "window_start": recent["window_start"],
                "window_end": recent["window_end"],
                "attributed_clients": 0,
                "segments": 0,
                "truncated": False,
                "malformed": False,
                "unnamed_queries": None,
                "detection_queries": None,
                "query_total": None,
                "count_delta": None,
                "count_match": None,
                "budget_exhausted": False}
        # baseline のドメイン名・端末名も信頼できない文字列として
        # 整えてから evidence に入れる（長さ・制御文字）。
        night_baseline = dict(baseline)
        night_baseline["top_domains"] = [
            _sanitize_untrusted(d, NIGHT_EVIDENCE_DOMAIN_MAX_CHARS)[0]
            for d in baseline.get("top_domains") or []]
        evidence_device = dict(device)
        if evidence_device.get("name"):
            evidence_device["name"] = _sanitize_untrusted(
                evidence_device["name"], 128)[0]
        evidence = _cap_night_evidence_size(
            {"device": evidence_device, "recent": recent,
             "baseline": night_baseline})
        ratio = recent["ratio_to_past_max"]
        reason = ("night traffic deviation: %d queries %s "
                  "(previous busiest sampled night %s, ratio %s)"
                  % (recent["counts"]["queries"],
                     recent["window_local"],
                     recent["past_max"]
                     if recent["past_max"] is not None else "unknown",
                     ("%.2f" % ratio) if ratio is not None
                     else "unknown"))
        return {"device": device, "trigger": "night", "reason": reason,
                "ttl": CONFIG["activeban"]["ttl_seconds"],
                "evidence": evidence}
    return None


def _ensure_report_id(event):
    """Give a REPORT event its report_id if it does not carry one.

    R99: the id is assigned when the report is generated and the
    stored outbox JSON (id included) is resent verbatim on retry,
    so a lost ACK resends the same report and the receiver's
    persistent id check can recognise it as the same event instead
    of a new detection.
    """
    if event is not None and not (
            isinstance(event.get("report_id"), str)
            and event["report_id"]):
        event["report_id"] = uuid.uuid4().hex
    return event


def build_activeban_event(conn, identity, kind, now, nx_deadline=None):
    return _ensure_report_id(
        _build_activeban_event(conn, identity, kind, now,
                               nx_deadline=nx_deadline))


def canary_alert_key(identity_or_mac, domain, last_seen):
    """canary 報告の重複排除キー (alerts の client, akey)。

    同じクエリを fastlane（5分間隔）と本線（30分間隔）が両方拾うため、
    抑制はレーン間で共有し、キーは時間窓ではなくクエリ自体の同一性
    （MAC + ドメイン + 最終観測時刻）で作る。意図的な撃ち直しは新しい
    last_seen になるので通常通り報告される。identity の MAC の
    大文字小文字はここで正規化する（id_pairs の identity と fastlane の
    解決 MAC で表記が揺れ得るため）。
    """
    s = identity_or_mac
    if s.startswith("mac:"):
        client = "mac:" + s[4:].lower()
    elif _MAC_RE.match(s.lower()):
        client = "mac:" + s.lower()
    else:
        client = s
    return client, "%s@%d" % (domain, int(last_seen))


def canary_report_id(identity_or_mac, domain, last_seen):
    """Deterministic report_id for one canary query (R99).

    The same query identity that dedupes suppression across lanes
    (canary_alert_key) also identifies the report, so a resend of
    the same probe -- fastlane retry, main-lane outbox retry, or a
    cross-lane race -- carries the same report_id, while a
    deliberate re-probe (new last_seen) is a new report.
    """
    client, akey = canary_alert_key(identity_or_mac, domain, last_seen)
    return uuid.uuid5(
        uuid.NAMESPACE_URL,
        "drift2alert-canary|%s|%s" % (client, akey)).hex


def check_canary(conn, now):
    """カナリアドメインへの問い合わせを拾う（直近1時間）。

    再送抑制はクエリ単位で fastlane と共有する（canary_alert_key）。
    旧方式（10分の時間抑制）は、canary の TTL 300秒より本線の間隔
    30分の方が長いため、期限切れ後に同じクエリを新規バンとして
    再報告し、通知と LLM 検証が重複していた（2026-12-06 実証）。
    同じ理屈で、同一エピソードの再報告は下流のエスカレーション
    （flap カウント等）の予算も余分に消費する。
    """
    out = []
    rows = conn.execute(
        "SELECT identity, domain, recent_count, last_seen FROM id_pairs "
        "WHERE (domain = ? OR domain LIKE ?) AND last_seen >= ?",
        (CANARY_DOMAIN, "%." + CANARY_DOMAIN, now - HOUR)).fetchall()
    for ident, domain, count, last_seen in rows:
        client, akey = canary_alert_key(ident, domain, last_seen)
        if already_alerted(conn, client, "CANARY", akey, now, days=1):
            continue
        out.append((ident, domain, count, last_seen))
    return out


def build_canary_event(conn, identity, domain, count, last_seen=None):
    test_id = ""
    if domain != CANARY_DOMAIN:
        test_id = domain[: -len(CANARY_DOMAIN)].rstrip(".").split(".")[0]
    event = {"device": _device_for_identity(conn, identity),
            "trigger": "canary", "reason": "canary test probe",
            "ttl": CONFIG["activeban"]["canary_ttl_seconds"],
            "evidence": {"canary_domain": domain, "test_id": test_id,
                         "recent": {"window_seconds": HOUR,
                                    "counts": {"queries": count}}}}
    if last_seen is not None:
        event["report_id"] = canary_report_id(identity, domain,
                                              last_seen)
    return _ensure_report_id(event)


def classify_activeban_response(res):
    """Classify a report response: accepted / refused / retryable.

    R99, following the decoy sensor's contract: the receiver CLI
    exits normally even when it refuses a report, so the JSON body
    decides. ok:true is acceptance (including a duplicate of an
    originally accepted report). ok:false with retryable:true is a
    transient failure (e.g. receiver state-save failure) and the
    report must be resent with the same report_id. ok:false
    without retryable is a definitive refusal (protected target,
    cooldown, duplicate of a refused report): terminal, but not a
    success. Anything else -- non-object, missing/non-boolean ok --
    is an unknown outcome and is treated as retryable, never as
    delivered. Transport failures raise in send_activeban and are
    likewise retryable at the call site.
    """
    if isinstance(res, dict) and isinstance(res.get("ok"), bool):
        if res["ok"]:
            return "accepted"
        if res.get("retryable"):
            return "retryable"
        return "refused"
    return "retryable"


def send_activeban(event):
    """イベントを1つ activeban に送る。戻り値は応答 JSON（dict）。

    既定は SSH forced-command（activeban 側の受け口が stdin の JSON を
    そのまま report する）。config の command があればそちらを使う。
    失敗は例外にするか応答の ok で判定できるよう、そのまま返す。
    """
    cfg = CONFIG["activeban"]
    data = json.dumps(event, ensure_ascii=False)
    if cfg.get("command"):
        cmd = list(cfg["command"])
    else:
        cmd = ["ssh", "-T", "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes"]
        if cfg.get("ssh_key"):
            cmd += ["-i", os.path.expanduser(cfg["ssh_key"])]
        cmd.append(cfg["ssh_host"])
    r = subprocess.run(cmd, input=data, capture_output=True, text=True,
                       timeout=30)
    if r.returncode != 0:
        raise RuntimeError("activeban send failed (rc=%d): %s"
                           % (r.returncode, r.stderr.strip()[:200]))
    return json.loads(r.stdout)


def queue_bridge_events(conn, findings, now,
                        nx_total_timeout_seconds=None):
    """危険シグナルとカナリアを bridge_outbox に積む（state と同一トランザクション）。

    送信そのものは commit 後の flush_bridge_outbox が担う。検知の記録と
    「送るべきイベント」を同じトランザクションで確定させることで、
    Talk 通知の成否や送信の一時失敗でイベントが消えたり、記録だけが
    進んで二度と送られない、という事故を構造的に無くす。
    戻り値は積んだ件数。

    判断材料の追加クエリ（NX / NIGHT）にはこの1回の検知処理全体
    での時間予算がある（R39:
    activeban.nx_evidence_total_timeout_seconds、既定60秒）。
    端末ごとの上限だけでは、多数端末・全ノード障害時に待ちが端末数に
    比例して積み上がる。予算は最初の対象イベント組み立て時に
    起算し、予算切れの端末は追加材料なしの従来 evidence で REPORT
    する（REPORT 自体は落とさない）。新しい常駐 worker は持たない。

    同一 (identity, kind) の所見が重なっても REPORT は1件だけ積む
    （重複 BAN 要求を作らない。再送は bridge_outbox の同一行の
    リトライが担い、activeban 側でも同一材料は重複として扱われる）。

    R102: the evidence wait above is explicitly accepted. The
    main lane is a 30-minute batch and the NIGHT window ended
    at least an hour before detection, so a bounded wait
    (per-device cap, shared run budget; local aggregation of
    the capped collector response follows it) does not delay
    initial response in any meaningful sense, and the report
    still goes out in the same run when the fetch fails. The
    existing collection cannot substitute: pairs/id_pairs
    aggregate domains over the whole 25-hour collection window
    and hourly has no domain dimension, so a night-only domain
    breakdown cannot be derived without misattributing daytime
    queries or adding per-domain hourly state to every run.
    No new state and no second REPORT are introduced for this;
    fastlane and the decoy sensor are separate processes and
    are not delayed by this wait.
    """
    cfg = CONFIG["activeban"]
    if not cfg["enabled"]:
        return 0
    if nx_total_timeout_seconds is None:
        nx_total_timeout_seconds = cfg.get(
            "nx_evidence_total_timeout_seconds", 60)
    evidence_budget = max(0.0, float(nx_total_timeout_seconds))
    evidence_deadline = None
    queued = 0
    seen = set()
    for identity, kind, _akeys, _text in findings:
        if identity.startswith("unresolved:"):
            # 未解決バケットは執行の契機にしない（MAC 不明のまま
            # 報告しない。report_kinds の設定ミスに対する二重の防壁）。
            continue
        if kind not in cfg["report_kinds"]:
            continue
        if (identity, kind) in seen:
            continue
        seen.add((identity, kind))
        if kind in ("NX_SPIKE", "NIGHT") and evidence_deadline is None:
            evidence_deadline = time.monotonic() + evidence_budget
        event = build_activeban_event(
            conn, identity, kind, now, nx_deadline=evidence_deadline)
        if event is None:
            continue
        # report_id is fixed here, in the stored JSON; retries
        # resend this row verbatim (R99).
        _ensure_report_id(event)
        conn.execute(
            "INSERT INTO bridge_outbox (queued_at, identity, kind, event) "
            "VALUES (?, ?, ?, ?)",
            (now, identity, kind, json.dumps(event, ensure_ascii=False)))
        queued += 1
    if cfg["canary"]:
        for identity, domain, count, last_seen in check_canary(conn, now):
            event = build_canary_event(conn, identity, domain, count,
                                       last_seen=last_seen)
            conn.execute(
                "INSERT INTO bridge_outbox (queued_at, identity, kind, event) "
                "VALUES (?, ?, ?, ?)",
                (now, identity, "CANARY",
                 json.dumps(event, ensure_ascii=False)))
            # 再送抑制は「積んだ時点」で記録する。送信リトライは outbox が
            # 担うので、抑制が先に効いてもイベントは失われない。
            # キーは fastlane と共有するクエリ単位（canary_alert_key）。
            client, akey = canary_alert_key(identity, domain, last_seen)
            record_alert(conn, client, "CANARY", akey, now)
            queued += 1
    return queued


def flush_bridge_outbox(conn):
    """Send bridge_outbox rows oldest first. Never raises.

    R99 response contract (classify_activeban_response): a row is
    deleted only on a terminal outcome -- accepted, or definitively
    refused (logged as refused and not counted as sent, so a
    refusal is never recorded as success). Retryable refusals,
    malformed/unknown responses, and transport failures keep the
    row, with attempts/last_error recorded, for the next run; the
    stored JSON including its report_id is resent verbatim, so a
    lost ACK does not become a second detection. Rows queued
    before report_id existed get one assigned and persisted before
    their first send under this code, for the same reason.
    Returns (accepted count, remaining count).
    """
    rows = conn.execute(
        "SELECT id, identity, kind, event FROM bridge_outbox ORDER BY id"
    ).fetchall()
    sent = 0
    for row_id, identity, kind, event_json in rows:
        try:
            event = json.loads(event_json)
            if not (isinstance(event, dict)
                    and isinstance(event.get("report_id"), str)
                    and event["report_id"]):
                if not isinstance(event, dict):
                    raise ValueError("outbox event is not an object")
                _ensure_report_id(event)
                conn.execute(
                    "UPDATE bridge_outbox SET event = ? WHERE id = ?",
                    (json.dumps(event, ensure_ascii=False), row_id))
                conn.commit()
            res = send_activeban(event)
            outcome = classify_activeban_response(res)
            if outcome == "retryable":
                raise RuntimeError(
                    "retryable/unknown response: %s"
                    % json.dumps(res, ensure_ascii=False)[:200])
            if outcome == "refused":
                print("activeban report refused (%s, %s): %s"
                      % (identity, kind,
                         json.dumps(res, ensure_ascii=False)),
                      file=sys.stderr)
            else:
                print("activeban report (%s, %s): %s"
                      % (identity, kind,
                         json.dumps(res, ensure_ascii=False)),
                      file=sys.stderr)
                sent += 1
            conn.execute("DELETE FROM bridge_outbox WHERE id = ?",
                         (row_id,))
            conn.commit()
        except Exception as e:
            conn.execute(
                "UPDATE bridge_outbox SET attempts = attempts + 1, "
                "last_error = ? WHERE id = ?",
                (str(e)[:200], row_id))
            conn.commit()
            print("activeban report failed (%s, %s): %s"
                  % (identity, kind, e), file=sys.stderr)
    remaining = conn.execute(
        "SELECT COUNT(*) FROM bridge_outbox").fetchone()[0]
    return sent, remaining


# ---------------------------------------------------------------- 通知
# Nextcloud Talk は認証情報（Basic）を送る宛先なので、activeban の
# Nextcloud 通知と同じ契約に揃える（R101）: 設定読み込み時に URL を
# 検証し（https のみ、ホスト必須、userinfo/クエリ/フラグメント不可）、
# 通信では自動リダイレクトを追わない。Location は設定時検証を通らず、
# urllib の既定動作は別ホストや HTTPS→HTTP へも Authorization を
# 保持したまま追随するため。設定には最終 URL を指定する。検証失敗・
# 3xx とも通常の配信失敗として例外にし、既存の spool 処理に倒す
# （成功扱いで通知を消さない）。設定ファイルが無い場合だけ従来通り
# 標準出力への通知で成功扱い。
import ipaddress as _ipaddress
import urllib.error as _urllib_error
import urllib.parse as _urllib_parse

NEXTCLOUD_CONFIG_PATH = os.environ.get(
    "DRIFT2ALERT_NEXTCLOUD_CONFIG",
    os.path.expanduser("~/.config/drift2alert/nextcloud.json"),
)


def _valid_url_host(host):
    """ホスト名または IP リテラルとして有効か。単一ラベルの LAN 名
    と末尾ドット付き FQDN は可。アンダースコア等の DNS ホスト名に
    使えない文字、空ラベル、先頭・末尾ハイフンは不可。
    inet_aton 式の数値表記（2130706433、0x7f.1、127.1、999.1.1.1）は
    解決側が別のアドレスとして読む恐れがあるためホスト名として
    扱わない（正しい IPv4 リテラルは先に通る）。"""
    if not host or len(host) > 253 or "%" in host:
        return False
    try:
        _ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if ":" in host:
        return False
    name = host[:-1] if host.endswith(".") else host
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if all(re.fullmatch(r"0[xX][0-9A-Fa-f]+|[0-9]+", label)
           for label in labels):
        return False
    for label in labels:
        if not 1 <= len(label) <= 63 or label[0] == "-" \
                or label[-1] == "-" \
                or not all(c.isalnum() or c == "-" for c in label):
            return False
        try:
            if len(label.encode("idna")) > 63:
                return False
        except UnicodeError:
            return False
    return True


def validate_base_url(value, allowed_schemes):
    """認証情報を送る base URL を検証し、正規化した URL を返す。
    不正なら理由付き ValueError（値そのものは含めない: userinfo に
    パスワードが混ざっていてもログへ漏らさないため）。
    許可スキーム以外、ホスト無し、userinfo、クエリ/フラグメント、
    空・範囲外ポート、空白/制御文字/バックスラッシュは設定エラー。
    パス接頭辞（サブディレクトリ配備）は可。"""
    if not isinstance(value, str) or not value:
        raise ValueError("URL must be a non-empty string")
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in value) \
            or "\\" in value:
        raise ValueError(
            "URL contains whitespace, a control character, "
            "or a backslash")
    try:
        parts = _urllib_parse.urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ValueError("unparsable URL (%s)" % exc)
    scheme = parts.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError("URL scheme must be %s"
                         % "/".join(sorted(allowed_schemes)))
    if not parts.netloc or not host:
        raise ValueError("URL has no host")
    if parts.username is not None or parts.password is not None \
            or "@" in parts.netloc:
        raise ValueError("URL must not contain userinfo")
    if not _valid_url_host(host):
        raise ValueError(
            "URL host is not a valid hostname or IP literal")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("URL port out of range")
    # 空ポート "host:" や余分なコロン "host:443:80" を弾く
    # （urlsplit は前者を port=None として通してしまう）。
    if parts.netloc.startswith("["):
        rest = parts.netloc[parts.netloc.index("]") + 1:]
    elif ":" in parts.netloc:
        rest = ":" + parts.netloc.split(":", 1)[1]
    else:
        rest = ""
    if rest and not re.fullmatch(r":[0-9]+", rest):
        raise ValueError("URL port is invalid")
    if parts.query or parts.fragment:
        raise ValueError(
            "base URL must not contain a query or fragment")
    if any(ord(c) > 0x7e for c in parts.path):
        raise ValueError("URL path must be percent-encoded ASCII")
    netloc = "[%s]" % host if ":" in host else host
    if port is not None:
        netloc += ":%d" % port
    return _urllib_parse.urlunsplit(
        (scheme, netloc, parts.path.rstrip("/"), "", ""))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """リダイレクト要求を作らない: 3xx は HTTPError になる。
    同一オリジンでも追わない（最終 URL を設定する契約）。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_no_redirect(req, timeout):
    """認証付き HTTP 要求を自動リダイレクトなしで開く。
    3xx 応答では後続要求を一切出さず HTTPError を送出する。"""
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _nextcloud_config():
    """Nextcloud 共通設定を読む（他の監視ツールと共有できるファイル）。

    戻り値: (nextcloud_url, talk_token, username, app_password)。
    nextcloud_url は検証・正規化済み（https のみ）。
    ファイルが無ければ全て空文字（標準出力通知）。在るのに読めない・
    不正なら ValueError: 認証情報は送らず、呼び出し側の spool 処理に
    倒す。username / app_password は両方あるか両方無いかのどちらか。
    """
    try:
        with open(NEXTCLOUD_CONFIG_PATH, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return "", "", "", ""
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError("cannot read nextcloud config: %s" % e)
    if not isinstance(cfg, dict):
        raise ValueError("nextcloud config must be an object")
    values = {}
    for key in ("nextcloud_url", "talk_token",
                "username", "app_password"):
        value = cfg.get(key, "")
        if not isinstance(value, str) \
                or any(ord(c) <= 0x1f or ord(c) == 0x7f
                       for c in value):
            raise ValueError(
                "nextcloud config %s must be a string without "
                "control characters" % key)
        values[key] = value
    if not values["talk_token"]:
        raise ValueError(
            "nextcloud config talk_token must be non-empty")
    if bool(values["username"]) != bool(values["app_password"]):
        raise ValueError(
            "nextcloud config username and app_password must be "
            "set together")
    # activeban の Nextcloud 契約と同じく HTTPS のみ。http への
    # 格下げや file/ftp 等へ認証情報を送らない。
    base_url = validate_base_url(values["nextcloud_url"], {"https"})
    return (base_url, values["talk_token"],
            values["username"], values["app_password"])


def post_talk(message):
    """Nextcloud Talk に投稿する。共通設定ファイルが無ければ標準出力に
    出して成功扱い。設定不正・配信失敗（リダイレクト拒否を含む）は
    例外にし、呼び出し側が spool する。timeout は 45s。
    """
    base, token, user, password = _nextcloud_config()
    if not base or not token:
        print(message)
        return
    url = (base + "/ocs/v2.php/apps/spreed/api/v1/chat/"
           + _urllib_parse.quote(token, safe=""))
    body = json.dumps({"message": message}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("OCS-APIRequest", "true")
    req.add_header("Accept", "application/json")
    if user:
        cred = base64.b64encode(
            ("%s:%s" % (user, password)).encode("utf-8"))
        req.add_header("Authorization",
                       "Basic " + cred.decode("ascii"))
    try:
        with open_no_redirect(req, timeout=45) as resp:
            if resp.status >= 300:
                raise RuntimeError(
                    "Talk POST failed: HTTP %d" % resp.status)
    except _urllib_error.HTTPError as e:
        if 300 <= e.code < 400:
            # Location は記録しない（サーバー供給値のため）。
            raise RuntimeError(
                "Talk POST failed: HTTP %d redirect refused "
                "(configure the final nextcloud_url)" % e.code)
        raise


def _talk_spool_path():
    """未配信の Talk メッセージを溜めるスプール（state DB と同じディレクトリ）。"""
    return os.path.join(os.path.dirname(CONFIG["state_path"]),
                        "talk_spool.jsonl")


def spool_talk(message, now):
    """Talk に届かなかったメッセージをスプールへ verbatim で積む。"""
    path = _talk_spool_path()
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now, "message": message},
                           ensure_ascii=False) + "\n")


def flush_talk_spool():
    """スプールを古い順に全て送る。1件でも失敗したら残りを残して例外にする。

    呼び出し側は「スプールが空でなければ Talk は不調」と判断できる。
    順序を守るため、失敗した時点で打ち切り、未送信分はファイルを
    書き戻す（ha_monitor の通知スプールと同じ運用型）。
    """
    path = _talk_spool_path()
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
    sent = 0
    try:
        for ln in lines:
            post_talk(json.loads(ln)["message"])
            sent += 1
    finally:
        rest = lines[sent:]
        if rest:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(rest) + "\n")
        elif os.path.exists(path):
            os.unlink(path)
    if sent < len(lines):
        raise RuntimeError("Talk spool flush incomplete: %d/%d"
                           % (sent, len(lines)))


# ---------------------------------------------------------------- main
def _valid_cidr(ipa, cidr):
    try:
        ipa.ip_network(str(cidr), strict=False)
        return True
    except ValueError:
        return False


def _make_resolver(now, client_info=None):
    """lease-feed の Resolver を組み立てる（本線・fastlane 共通）。

    client_info（FTL 由来 {ip: {name, mac, last_seen}}）が渡されれば
    ftl_client 観測として取り込む。ULA の同定はこれが唯一の源になる。

    情報源は neighbor（状態付きで読む）→ DHCP リーススナップショット →
    静的マッピングの順（resolver.py）。スナップショットはイベント時刻
    以前で最新のものを使い、古いログの再処理に現在の対応表を使わない。
    feed の取得・読込の失敗は致命にしない: 取れた分だけで解決し、
    引けなかった分は未解決として扱う（feed の死は検知の死にしない）。

    取得時刻の契約（R07）: スナップショットの fetched_at は外部コレクタ
    が取得に成功した時刻であり、ソースファイルの mtime で表す。
    コレクタは取得成功時にだけファイルを原子的に置き換えること
    （tmp へ書いて rename）。drift2alert の実行時刻で代用すると、取得が
    止まっても残存ファイルを取り込むたびに鮮度が延びてしまうため、
    mtime が未来を指す場合は now に切り詰めて警告する。
    """
    lf = CONFIG["lease_feed"]
    store = resolver.SnapshotStore(
        lf["snapshot_dir"], freshness_seconds=lf["freshness_seconds"],
        retention_seconds=lf["retention_hours"] * HOUR)
    if lf["source_path"]:
        try:
            # mtime と内容は同じ fd から取る（R44）。別々に取ると、
            # 間にコレクタが原子的に置き換えた場合に古い取得時刻と
            # 新しい内容が組み合わさる。
            with open(lf["source_path"], encoding="utf-8",
                      errors="replace") as f:
                fetched_at = int(os.fstat(f.fileno()).st_mtime)
                lease_text = f.read()
            if fetched_at > now + 300:
                # 大幅に未来の mtime は鮮度延長になるため取り込まない
                # （R43/R37 と同じ構造）。数分のずれだけ吸収する。
                raise ValueError(
                    "lease source mtime far in the future (%d > %d)"
                    % (fetched_at, now))
            if fetched_at > now:
                fetched_at = now
            sid = store.ingest_text(lease_text, fetched_at)
            print("drift2alert: lease snapshot ingested: %s "
                  "(fetched_at=%d)" % (sid, fetched_at), file=sys.stderr)
            if store.last_bad_lines:
                print("drift2alert: lease source had %d malformed "
                      "line(s), ignored" % store.last_bad_lines,
                      file=sys.stderr)
        except Exception as e:
            print("drift2alert: lease snapshot ingest failed "
                  "(last-good kept): %s" % e, file=sys.stderr)
    static_map = {}
    if lf["static_map_path"]:
        try:
            with open(lf["static_map_path"], encoding="utf-8") as f:
                static_map = resolver.parse_static_map(f.read())
        except Exception as e:
            print("drift2alert: static map unreadable, ignored: %s" % e,
                  file=sys.stderr)
    observations = []
    if CONFIG["arp_learn"]:
        observations = resolver.neigh_observations(now)
        # 自ホストは neighbor テーブルに載らないので自情報で補う
        for ip, mac in _self_table().items():
            observations.append(resolver.AddressBindingObservation(
                "", ip, mac, "neighbor", now, None, "self"))
    if client_info:
        if not lf["ftl_direct_networks"]:
            print("drift2alert: lease_feed.ftl_direct_networks is not "
                  "configured; FTL client bindings are guarded only by "
                  "the next-hop count fallback (set the Pi-hole segment "
                  "CIDRs before VLAN segmentation)", file=sys.stderr)
        else:
            import ipaddress as _ipa
            bad = [c for c in lf["ftl_direct_networks"]
                   if not _valid_cidr(_ipa, c)]
            if bad:
                print("drift2alert: invalid ftl_direct_networks entries "
                      "%s; if none are valid the FTL source is disabled "
                      "rather than weakened" % bad, file=sys.stderr)
        observations += resolver.ftl_observations(
            client_info, now,
            direct_networks=lf["ftl_direct_networks"],
            next_hop_macs=lf["ftl_next_hop_macs"])
    if lf["router_neigh_path"]:
        if not lf["router_neigh_interfaces"]:
            print("drift2alert: router_neigh_path is set but "
                  "router_neigh_interfaces is not configured; router "
                  "neighbor source disabled (interface/CIDR constraints "
                  "are required, R39)", file=sys.stderr)
        else:
            try:
                # mtime と内容は同じ fd から取る（R44）
                with open(lf["router_neigh_path"],
                          encoding="utf-8", errors="replace") as f:
                    fetched_at = int(os.fstat(f.fileno()).st_mtime)
                    neigh_text = f.read()
                if fetched_at > now + 300:
                    print("drift2alert: router neigh mtime far in the "
                          "future (%d > %d); source dropped"
                          % (fetched_at, now), file=sys.stderr)
                rn_obs = resolver.router_neigh_observations(
                    neigh_text, fetched_at, now,
                    lf["router_neigh_interfaces"],
                    freshness_seconds=lf[
                        "router_neigh_freshness_seconds"])
                if not rn_obs and now - fetched_at > lf[
                        "router_neigh_freshness_seconds"]:
                    print("drift2alert: router neigh feed is stale "
                          "(fetched_at=%d); source dropped, freshness "
                          "not extended" % fetched_at, file=sys.stderr)
                observations += rn_obs
            except Exception as e:
                print("drift2alert: router neigh feed unreadable, "
                      "ignored: %s" % e, file=sys.stderr)
    return resolver.Resolver(
        observations=observations, store=store, static_map=static_map,
        scope_map=CONFIG["network_scopes"],
        default_scope=CONFIG["default_scope"])


def _lease_feed_resolver(combined, now):
    """(Resolver, {ip: mac}) を返す。辞書側は各 IP の最終イベント時刻で
    解決した「現在の対応」で、ip_mac への記録用。帰属そのものは
    merge() が Resolver をイベント時刻ごとに引いて決める（辞書で
    帰属すると最終時刻の対応が窓全体に広がり、時間軸が混ざる）。
    競合はジャーナルに残す。
    """
    res = _make_resolver(now, client_info=combined.get("client_info"))
    ip_ts = {}
    for (client, _d), (_c, _n, _f, last_ts) in combined["pairs"].items():
        if last_ts > ip_ts.get(client, 0):
            ip_ts[client] = last_ts
    for (client, hour) in combined["hourly"]:
        ts = hour + HOUR - 1
        if ts > ip_ts.get(client, 0):
            ip_ts[client] = ts
    out = res.resolve_many(ip_ts)
    for c in res.conflicts:
        print("drift2alert: resolver conflict: %s"
              % json.dumps(c, ensure_ascii=False), file=sys.stderr)
    return res, out


def _lease_feed_bindings(combined, now):
    """互換ラッパ: {ip: mac} だけが要る呼び出し向け。"""
    return _lease_feed_resolver(combined, now)[1]


def _backup_before_leasefeed_migration(state_path):
    """lease-feed 移行（unresolved_buckets 追加）の前に既存 DB を複写する。

    移行はテーブル追加のみで既存の MAC identity は消さないが、過去の
    ip->mac 昇格マージ済み履歴を含む DB を触る以上、移行前の姿を
    証拠として残す。既に移行済み（テーブルがある）なら何もしない。
    """
    if not os.path.exists(state_path):
        return
    try:
        probe = sqlite3.connect("file:%s?mode=ro" % state_path, uri=True)
        try:
            tables = {r[0] for r in probe.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            probe.close()
    except sqlite3.Error:
        return
    if "unresolved_buckets" in tables or "id_clients" not in tables:
        return
    stamp = datetime.now().strftime("%Y%m%d%H%M%S")
    dst = "%s.bak-leasefeed-%s" % (state_path, stamp)
    if not os.path.exists(dst):
        shutil.copy2(state_path, dst)
        print("drift2alert: state DB backed up before lease-feed "
              "migration: %s" % dst, file=sys.stderr)


def _open_state():
    """state DB を開き、スキーマと clients の列移行まで済ませて返す。"""
    state_path = CONFIG["state_path"]
    _backup_before_leasefeed_migration(state_path)
    state_dir = os.path.dirname(state_path)
    if state_dir:
        os.makedirs(state_dir, exist_ok=True)
        try:
            os.chmod(state_dir, 0o700)  # DNS の記録は家庭内の機微情報として扱う
        except OSError:
            pass
    conn = sqlite3.connect(state_path)
    conn.executescript(SCHEMA)
    # clients への name/mac 追加（既存 state の移行）
    _cols = {r[1] for r in conn.execute("PRAGMA table_info(clients)")}
    if "name" not in _cols:
        conn.execute("ALTER TABLE clients ADD COLUMN name TEXT")
    if "mac" not in _cols:
        conn.execute("ALTER TABLE clients ADD COLUMN mac TEXT")
    # ip_mac_history の種まき（既存 state の移行）: 履歴が無い IP は
    # 現在の ip_mac を「first_seen から継続中」の区間として登録する
    conn.execute(
        """
        INSERT OR IGNORE INTO ip_mac_history (ip, mac, valid_from, valid_to)
        SELECT ip, mac, first_seen, NULL FROM ip_mac
        WHERE mac IS NOT NULL AND mac != ''
          AND ip NOT IN (SELECT ip FROM ip_mac_history)
        """
    )
    conn.commit()
    return conn


def prune_state(conn, now):
    """古い履歴を捨てる。ベースラインは「最近の姿」であって生涯記録ではない。

    pairs / id_pairs は last_seen が保持期間（既定180日）を超えた行を、
    hourly は夜間判定が参照する数週間分（既定40日）を残して削除する。
    保持期間を長く取ってあるので、消えた宛先の再出現が「新規」として
    光るのは稀で、意味論としても正しい（半年消えていた宛先は新規同然）。
    破壊的なので dry-run では実行しない。
    """
    pair_cut = now - CONFIG["retention_days"] * DAY
    conn.execute("DELETE FROM pairs WHERE last_seen < ?", (pair_cut,))
    conn.execute("DELETE FROM id_pairs WHERE last_seen < ?", (pair_cut,))
    hour_cut = now - CONFIG["hourly_retention_days"] * DAY
    conn.execute("DELETE FROM hourly WHERE hour < ?", (hour_cut,))
    conn.execute("DELETE FROM id_hourly WHERE hour < ?", (hour_cut,))
    # 周辺テーブルの保持（R06）: alerts は抑制判定の記録で、参照される
    # 最長窓は30日。90日を超えた行は判定に一切影響しないので捨てる
    # （未解決アドレスの擬似 identity の行もここで一緒に落ちる）。
    conn.execute("DELETE FROM alerts WHERE ts < ?", (now - 90 * DAY,))
    # clients はラベル用のキャッシュ。pairs / hourly / ip_mac の
    # どこにも残っていない古い行は、再出現時に作り直せば済む
    # （identity の年齢は id_clients 側が持っており、ここは消えない）。
    conn.execute(
        "DELETE FROM clients WHERE first_seen < ? "
        "AND client NOT IN (SELECT client FROM pairs) "
        "AND client NOT IN (SELECT client FROM hourly) "
        "AND client NOT IN (SELECT ip FROM ip_mac)",
        (pair_cut,))
    # 未解決バケット: 最終通信からの無通信 TTL で削除する。再出現は
    # 同じキーの新規バケットとして始まる。現在の同定情報で掃除
    # した分だけ、処理済み時刻（R75）を有限期間残す。
    bucket_cut = now - CONFIG["unresolved"]["ttl_days"] * DAY
    conn.execute(
        "DELETE FROM unresolved_buckets WHERE last_seen < ?", (bucket_cut,))
    _enforce_bucket_caps(conn)
    # R75: 処理済み記録も再収集窓に応じた期限と件数上限で有限化。
    _retired_map(conn, now)
    _enforce_retired_caps(conn)


def _enforce_bucket_caps(conn):
    """未解決バケットの容量上限（スコープごと・全体）を効かせる。

    超過分は last_seen の古い方から消す。バケットは「アドレス単位の
    有限な集約」であり、上限で古いものが落ちるのは仕様のうち。
    """
    per = CONFIG["unresolved"]["max_per_scope"]
    total = CONFIG["unresolved"]["max_total"]
    scopes = [r[0] for r in conn.execute(
        "SELECT network_scope FROM unresolved_buckets "
        "GROUP BY network_scope HAVING COUNT(*) > ?", (per,)).fetchall()]
    for scope in scopes:
        conn.execute(
            "DELETE FROM unresolved_buckets WHERE network_scope = ? "
            "AND rowid NOT IN (SELECT rowid FROM unresolved_buckets "
            "WHERE network_scope = ? ORDER BY last_seen DESC LIMIT ?)",
            (scope, scope, per))
    n = conn.execute("SELECT COUNT(*) FROM unresolved_buckets").fetchone()[0]
    if n > total:
        conn.execute(
            "DELETE FROM unresolved_buckets WHERE rowid NOT IN "
            "(SELECT rowid FROM unresolved_buckets "
            "ORDER BY last_seen DESC LIMIT ?)", (total,))


def run(now, bootstrap=False, dry_run=False):
    global HONOR_ALERTS
    # dry-run はプレビュー専用: alerts の抑制を見ず、今マッチする所見を
    # 全部出す（記録もしない）。本番実行の検証が抑制に邪魔されないため。
    HONOR_ALERTS = not dry_run
    span = BOOTSTRAP_DAYS * DAY if bootstrap else RECENT_HOURS * HOUR
    start, end = now - span, now
    if not bootstrap:
        # 窓の開始を時間境界に切り下げる。部分的な先頭バケットが hourly
        # の確定値を上書きして痩せさせるのを防ぐ（収集は最大で1時間弱
        # 長くなるが、merge は時間帯ごとの確定値の置換なので安全）。
        start -= start % HOUR

    # 収集を先に全部済ませ、ノード間で合算する。1台でも失敗したら
    # state を進めずに異常終了。
    combined = collect_all(start, end)
    DEVICE_NAMES.clear()
    DEVICE_NAMES.update(_load_device_names())
    learned = learn_ip_mac(CONFIG["arp_sweep"]) if CONFIG["arp_learn"] else {}
    resolver_obj = None
    if CONFIG["lease_feed"]["enabled"]:
        # lease-feed 有効時は resolver の判定を正とする。ARP 学習の
        # スイープは neighbor テーブルを温める副作用として上で既に
        # 走っているが、状態（STALE 等）を見ない素の表は使わない
        # （neighbor は resolver 側が状態付きで読み直す）。帰属は
        # merge() が resolver をイベント時刻ごとに引いて決め、旧
        # ip_mac 区間モデルは lease-feed 有効時は一切参照しない。
        resolver_obj, learned = _lease_feed_resolver(combined, now)

    conn = _open_state()
    try:
        conn.execute("BEGIN")
        if bootstrap:
            # 種まきは常に更地から（再 bootstrap で壊れたベースラインを作り直せる）
            for table in ("pairs", "hourly", "clients", "alerts",
                          "id_pairs", "id_clients", "id_hourly"):
                conn.execute("DELETE FROM %s" % table)
        merge(conn, combined, learned, now, resolver=resolver_obj)

        if bootstrap:
            n_pairs = conn.execute("SELECT COUNT(*) FROM pairs").fetchone()[0]
            n_clients = conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
            conn.commit()
            print("bootstrap done: pairs=%d clients=%d" % (n_pairs, n_clients))
            return 0

        if not dry_run:
            prune_state(conn, now)

        findings = []
        findings += check_new_clients(conn, now)
        findings += check_unresolved_buckets(conn, now)
        new_ids = {f[0] for f in findings if f[1] == "NEW_CLIENT"}
        findings += check_new_pairs(
            conn, now, skip_identities=new_ids | known_released_identities(conn, now)
        )
        findings += check_nx_spike(conn, now)
        findings += check_night(conn, now)
        findings += check_intel(conn, now)
        findings += check_intel_health(conn, now)
        findings += check_new_pair_burst(
            conn, now,
            skip_identities=new_ids | known_released_identities(conn, now))
        findings += check_trend(conn, now)
        # リゾルバ自身 (127.0.0.1 等) は「クライアント」ではない。FTL が
        # 端末のホスト名を引く PTR 問い合わせ等がここに出るため丸ごと外す。
        findings = [f for f in findings if f[0] not in SELF_IPS]
        if CONFIG["ignore_clients"]:
            findings = [
                f for f in findings
                if f[1] == "NEW_CLIENT"
                or not _identity_matches_ips(conn, f[0], CONFIG["ignore_clients"])
            ]

        if dry_run:
            # プレビュー専用: 外部送信（Talk / 橋渡し / スプール処理）は
            # 一切しない。state は進めるが alerts は記録しない（調整用）。
            # （以前は no-findings 分岐だけ dry_run を見ておらず、カナリア
            # 経由で本物の BAN を飛ばし得た。ここで一元化して防ぐ。）
            if findings:
                print("[drift2alert] DNSベースライン逸脱を検知\n"
                      + "\n".join(f[3] for f in findings))
            conn.commit()
            return 0

        # 検知の記録と橋渡しイベントを同一トランザクションで確定させる。
        # この commit 以降は、どの配信が失敗しても記録が巻き戻って
        # 再検知したり、イベントだけが消えたりしない（通知と橋渡しの独立化）。
        queue_bridge_events(conn, findings, now)
        for client, kind, akeys, _text in findings:
            for akey in akeys:
                record_alert(conn, client, kind, akey, now)
        conn.commit()

        # commit 後の配信は互いに独立。橋渡しは outbox から送り、失敗分は
        # 次回実行で再試行する。Talk はスプール（過去の未配信分）を先に
        # 流し、今回分が届かなければスプールへ積んで exit 2 で知らせる。
        flush_bridge_outbox(conn)
        talk_ok = True
        try:
            flush_talk_spool()
        except Exception as e:
            print("drift2alert: Talk spool flush failed: %s" % e,
                  file=sys.stderr)
            talk_ok = False
        if findings:
            message = ("[drift2alert] DNSベースライン逸脱を検知\n"
                       + "\n".join(f[3] for f in findings))
            if talk_ok:
                try:
                    post_talk(message)
                except Exception as e:
                    print("drift2alert: Talk POST failed, spooled: %s" % e,
                          file=sys.stderr)
                    spool_talk(message, now)
                    talk_ok = False
            else:
                spool_talk(message, now)
        push_kuma_heartbeat()
        return 0 if talk_ok else 2
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def push_kuma_heartbeat():
    """Uptime Kuma のプッシュモニタへ生存通知を送る（任意設定）。

    送るのは本レーンが正常完了したときだけ。高速レーンからは送らない
    （本レーンの死を高速レーンの生存で隠してしまうため）。プッシュが
    途絶えたら Kuma 側が「監視が死んだ」と判断する — 2026-11 の
    3.5日間の無言死への対策。失敗しても実行結果には影響させない
    （監視の監視が本隊を道連れにしない）。
    """
    url = (CONFIG.get("kuma") or {}).get("push_url")
    if not url:
        return
    sep = "&" if "?" in url else "?"
    full = url + sep + "status=up&msg=OK&ping="
    try:
        with urllib.request.urlopen(full, timeout=5) as resp:
            resp.read()
    except Exception as e:
        print("drift2alert: Kuma push failed: %s" % e, file=sys.stderr)


def cmd_labels(now, only_ip=None):
    """名前解決だけを確認する（検知 state は進めない）。

    ARP 学習と ip_mac / clients.mac の同期だけを行ってラベルを表示する。
    所見の有無に左右されず、いつでも同定状況を点検できる。
    """
    DEVICE_NAMES.clear()
    DEVICE_NAMES.update(_load_device_names())
    learned = learn_ip_mac(CONFIG["arp_sweep"]) if CONFIG["arp_learn"] else {}
    conn = _open_state()
    for ip, mac in learned.items():
        _record_ip_mac(conn, ip, mac, now)
    conn.execute(
        """
        UPDATE clients SET mac = (
          SELECT mac FROM ip_mac WHERE ip_mac.ip = clients.client
        ) WHERE client IN (SELECT ip FROM ip_mac)
        """
    )
    conn.execute("UPDATE clients SET mac = NULL WHERE mac LIKE 'ip-%'")
    conn.commit()
    if only_ip:
        print(client_label(conn, only_ip))
    else:
        rows = conn.execute("SELECT client FROM clients ORDER BY client").fetchall()
        for (ip,) in rows:
            print(client_label(conn, ip))
    conn.close()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bootstrap", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--label", nargs="?", const="", default=None, metavar="IP")
    args = ap.parse_args()
    now = int(datetime.now().timestamp())
    if "dns" not in CONFIG.get("enabled_sensors", ["dns"]):
        print("drift2alert: dns sensor disabled by enabled_sensors",
              file=sys.stderr)
        return 0
    try:
        if args.label is not None:
            return cmd_labels(now, args.label or None)
        return run(now, bootstrap=args.bootstrap, dry_run=args.dry_run)
    except Exception as e:  # 収集の失敗は state を進めず exit 2
        print("drift2alert: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
