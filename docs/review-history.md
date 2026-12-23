# Review history: what the R-numbers mean

Code, tests, and commit messages in this repository cite findings as
`R73`, `R99-2`, and so on. Those are identifiers from external
implementation/design reviews conducted during development. The review
documents themselves are not in this repository; this page is the index
that lets a reader of only this repository look up what each cited
number referred to, what was done about it, and where it stands now.

## How to read this page

- **Numbering is not one clean global series.** Early rounds were run
  per project (drift2alert and its companion ban controller activeban
  each have their own R01…), and some numbers were reused in a later
  round for a different finding. Where that happened, both meanings
  are listed and the context (file / subsystem) disambiguates. From
  roughly R47 onward the rounds covered both projects together, so a
  number means the same finding in both repositories; each
  repository's copy of this page lists the side that lives there.
- **Sources.** Entries are reconstructed from what is in this
  repository: test docstrings and check names, code comments, docs,
  and commit messages. Where the repository does not say what a number
  meant, the entry says **unverified** rather than guessing. A number
  with no row was never cited in this repository.
- **Status** is one of: *fixed* (code/test in tree), *documented*
  (procedure or contract written down), *accepted* (known residual,
  deliberately not fixed), *superseded* (later finding replaced it),
  *deferred* (acknowledged, postponed), *unverified* (meaning not
  recoverable from this repository).

## R01–R10: first code review (2026-12-05, resolver and attribution)

| ID | Finding | Response / current state |
|---|---|---|
| R01 | Multiple leases in one scope could resolve to the wrong MAC; unregistered IPs could gain phantom conflicts. | Each lease resolves to its own MAC; unregistered IPs stay unresolved. Fixed; `tests/test_review_fixes.py`. |
| R02 | With the lease feed enabled, expired leases / stale feed / stale `ip_mac` rows could resurrect a binding the resolver had rejected. | Resolver verdict is authoritative when the feed is enabled; legacy (`resolver=None`) attribution unchanged. Fixed. Note: activeban's R02 is a different finding (vendoring this resolver). |
| R03 | Fastlane resolved identity differently from the main lane. | Fastlane uses the same resolver (parity on the same inputs); without it, legacy learned-table behaviour is kept. Fixed. |
| R04 | Traffic from an unresolved era could be re-attributed to a MAC learned later; a device's identity age could start before its own first observation. | Unresolved-era traffic is never re-attributed (duplicate re-collection included); identity age starts at the MAC's own first observation, also across IP reassignment. Fixed. |
| R05 | Re-processing the same log inflated bucket counts. | Bucket counts use window-replacement semantics. Fixed. |
| R06 | Peripheral tables (`alerts` / `clients`) had no retention; repeated merges of one unresolved IP grew row counts. | Retention story added; repeated merges do not grow rows. Fixed. |
| R07 | Snapshot freshness followed run time, so re-ingesting an unchanged file extended freshness. | Freshness follows the source file's mtime (last successful fetch); unchanged re-ingest neither extends freshness nor piles up files. Fixed. |
| R08 | Per-hour attribution could move when a binding changed later. | Attribution is fixed at merge time (`id_hourly`); later binding changes do not move already-fixed baseline hours. Fixed. |
| R09 | Partially malformed lease files were rejected wholesale or silently; an empty file was ambiguous. | Partially malformed files are accepted with the bad-line count surfaced; an empty file is a legitimate zero-lease snapshot. Fixed. |
| R10 | Snapshot index/JSON was reloaded repeatedly within a run. | Loads are cached within a run. Fixed. |

## R11–R24: re-review rounds 2–4 (identity age, fixed hours, reader side)

| ID | Finding | Response / current state |
|---|---|---|
| R11 | Identity age came from the IP-keyed `ip_mac` table, so an IP move/reassignment erased or inherited age evidence. | Age comes from identity-keyed `id_clients`; no inheritance across reassignment (R04 preserved). Fixed; `tests/test_review_round2.py`. |
| R12 | The unresolved-bucket summary accumulated across merges, including the `_other` overflow. | Summary is replaced wholesale from the current collection window; domains leaving the window leave the summary. Fixed. |
| R13 | Neighbor observations (the *current* table) resolved events older than the collection window. | Neighbor applies only inside its 25 h window; past events keep the attribution of their own time. Fixed. |
| R14 | Invalid MACs from a feed or static map could enter attribution. | MAC validity (format + all-zero/broadcast) enforced at the resolver boundary, main lane and fastlane alike. Fixed. |
| R15 | Not cited in this repository. | **Unverified.** |
| R16 | An aggregate straddling the unresolved/resolved boundary was attributed to one side or split. | Boundary-straddling aggregates are excluded from identity learning *and* from the unresolved bucket. Fixed; `tests/test_review_round3.py`. Note: activeban's R16 is a different finding (provisional-ban LLM verification). |
| R17 | Re-collecting a recorded hour with a different resolver verdict changed the recorded hour / pair learning. | Recorded `id_hourly` identity is fixed; a genuinely new hour still learns under the new verdict. Fixed. (The hourly-bucket REAL-timestamp bug that broke this lookup is pinned in `tests/test_hourly_bucket.py`.) |
| R18 | Fastlane fell back to the legacy `ip_mac` path when the resolver could not be built. | With the lease feed enabled there is no legacy fallback; clients are unresolved for that run. Fixed. |
| R19 | A changed neighbor verdict on re-collection could move already-fixed hours/pairs. | Neighbor may decide first-time attribution inside its window, but R17 fixedness means re-collection cannot move fixed hours/pairs. Fixed. |
| R20 | Test files assumed a fixed clone location. | Repository location is derived from the test file's own path. Fixed. |
| R21 | The learning-series reader took identity from `id_hourly` but counts from the IP-keyed `hourly` table, which re-collection overwrites — undoing R16/R17 on the read side. | With the lease feed enabled the series is built purely from `id_hourly` (identity *and* counts). Fixed; `tests/test_review_round4.py`. |
| R22 | The reader fell back to re-deriving identity for hours with no `id_hourly` row, resurrecting boundary hours R16 excluded. | No fallback reconstruction in the reader when the lease feed is enabled. Fixed. Legacy reading behaviour with the feed disabled is unchanged and pinned. |
| R23 | An A→B→A identity flip inside one hour is undetectable with start/end checks. | **Accepted** per the reviewer; documented in `tests/test_review_round4.py`. |
| R24 | Test files calling `sys.exit` break `unittest discover`. | **Deferred** to future CI work per the reviewer. |

## R25–R46: FTL client source, evidence queries, router-neighbor feed

| ID | Finding | Response / current state |
|---|---|---|
| R25–R27 | Not cited in this repository. | **Unverified.** |
| R28 | FTL bindings from behind a router (gateway MAC aggregating many clients) could misattribute all routed clients; an IP-count threshold alone cannot decide next-hop-ness. | `direct_networks` / `next_hop_macs` configuration is the primary condition; the count threshold is only a fallback when unconfigured. Fixed; `tests/test_ftl_client.py`. Note: activeban's R28 is a different finding (halted-state refusal). |
| R29 | A new identification source (FTL) could overwrite existing correct identification. | Source priority: DHCP lease outranks `ftl_client`; conflicts are logged. Fixed. Note: activeban's R29 is thread separation. |
| R30 | Two meanings. (a) Pi-hole pair merge of FTL bindings kept MAC and `last_seen` inconsistently depending on collection order. (b) NX evidence is fetched by an extra detection-time FTL query. | (a) `(mac, last_seen)` is kept as one pair, order-independent. (b) Implemented with partial-failure marking; failure never blocks the REPORT. Fixed; `tests/test_ftl_client.py`, `tests/test_nx_evidence.py`. Note: activeban's R30 is the evidence/prompt split. |
| R31 | Two meanings. (a) FTL bindings with unknown `last_seen` were usable for identification. (b) The SSH remote command for evidence collection broke when OpenSSH joined argv with spaces and the remote shell re-interpreted it. | (a) Unknown `last_seen` is never used for identification (also in the shared resolver: unknown time is not replaced with "now"). (b) Remote command is a single quoted string; JSON arguments and spaced/quoted DB paths arrive byte-for-byte. Fixed; `tests/test_ftl_client.py`, `tests/test_review_r31_r38_r39.py`. |
| R32 | FTL binding TTL and the neighbor past-event window were one constant, though they are different concepts. | Separate constants (`FTL_BINDING_TTL_SECONDS` vs `NEIGHBOR_WINDOW_SECONDS`). Fixed in the shared resolver. |
| R33 | FTL client info could pair an old MAC with a newer timestamp. | MAC and observation time are updated as one pair. Fixed in `pihole_collect.py`. |
| R34 | Cited only as part of the R28–R34 guard range in `tests/test_ftl_client.py`; no individual meaning is stated. | **Unverified** individually; the guards in that range are R28–R33 above. |
| R35 | Not cited in this repository. | **Unverified.** |
| R36 | All-invalid identification-source configuration (e.g. `direct_networks`, interface map) silently weakened the guard instead of disabling the source. | All-invalid configuration disables the source (fail-closed). Fixed. |
| R37 | Far-future `last_seen` / file mtimes were adopted, giving stale bindings a fresh lifetime. | Far-future timestamps are not adopted; small clock skew is absorbed. Fixed. |
| R38 | Two meanings. (a) Router-neighbor table is the only identification source for routed IPv6 dynamic addresses. (b) NX-evidence retrieval success and aggregation consistency were conflated. | (a) `router_neighbor` source added, priority above DHCP lease, below local neighbor. (b) `query_complete` and `nx_count_match` are recorded separately; partial results never claim a match. Fixed; `tests/test_router_neigh.py`, `tests/test_review_r31_r38_r39.py`. |
| R39 | Two meanings. (a) Router-neighbor adoption must be constrained to configured interface×CIDR. (b) Extra NX evidence queries waited per device, so total wait grew with device count. | (a) Interface×CIDR constraint, fail-closed when unconfigured/all-invalid; WAN next-hops never resolve. (b) One run's extra queries share a total time budget; every REPORT is still queued. Fixed. |
| R40 | Link-local addresses have no interface scope in the resolver and could confuse segments. | Link-local addresses are excluded from router-neighbor adoption. Fixed. |
| R41 | A stalled router-neighbor collector kept identifying from an old table; STALE could outrank valid sources. | Freshness drops the source; re-reading an old file never extends it; STALE never outranks a valid DHCP lease or static mapping. Fixed. |
| R42 | IPv6 notation differences (expanded vs compressed) broke address matching. | IP notation is normalized in the shared resolver, including static-map keys. Fixed. |
| R43 | Far-future router-neighbor fetch mtime was adopted as fresh. | Far-future `fetched_at` drops the source; small skew absorbed (same structure as R37). Fixed. |
| R44 | File mtime and content were read separately, so they could describe different snapshots. | Mtime and content are taken from the same fd. Fixed. |
| R45–R46 | Not cited in this repository (activeban-side findings: verification hold / history generation management; R45 also named removed resolver history helpers). | See activeban's page. |

## R47–R77: joint rounds with activeban (decoy sensor, correlation, buckets)

These rounds covered both projects. Rows below are the drift2alert
side; the activeban copy of this page has the daemon side.

| ID | Finding | Response / current state |
|---|---|---|
| R47–R52 | Daemon-side correlation/observation findings. | See activeban's page; not cited here. |
| R53 | Decoy sensor detection could block on SSH I/O, and its send queue was unbounded. | Bounded send queue with a single worker thread; detection/aggregation/heartbeat never block on SSH; full queue drops are counted/logged, no persistent queue. Fixed in `decoy_sensor.py`. |
| R54 | Decoy sensor log-subscription EOF (journalctl death) did not fail the process, so systemd never restarted it. | Unexpected EOF raises, so `Restart=on-failure` restarts the sensor; plain file streams opt out. Fixed. |
| R55 | The main process could run on a DNS-disabled host. | Guard prevents running the main processing where DNS is disabled. Fixed. (Exact original wording **unverified**; the guard is in `drift2alert.py`.) |
| R56–R57 | Not cited in this repository. | **Unverified.** |
| R58 | Decoy receiver could treat protected/infrastructure addresses as ban targets (activeban side). | See activeban's page. |
| R59 | A resent REPORT (ACK lost) could be treated as a new event; exit code alone does not distinguish accepted from definitively refused. | Persistent `report_id` registry on the daemon side; the sensor checks the response, not just the exit code. Fixed; sender contract completed by R99. |
| R60–R62 | Daemon-side findings (empty-executor bypass, cross-MAC prune, observation save failure). | See activeban's page; R62's retryable contract is what R99 relies on. |
| R63 | Decoy sensor read its log stream buffered, so `select()` missed lines already pre-read into Python's buffer and detection stalled. | Raw FD is read unbuffered and lines are split by the sensor; partial lines are held (bounded). Fixed. |
| R64 | Sensor and SSH receiver disagreed on the evidence port limit. | Both sides use the same 64-port limit and send/receive constraints. Fixed. |
| R65–R66 | Daemon-side observation-incomplete finiteness (R65) and duplicate/retryable response semantics (R66). | See activeban's page; on this side, a resend of a refused report must not become success (`tests/test_decoy_sensor.py`). |
| R67 | `enabled_sensors` was not respected on direct invocation, and stopping/disabling a disabled sensor could fail the install. | Fastlane/intel respect `enabled_sensors` even when run directly; a unit that cannot be stopped/disabled must not be treated as success. Fixed. |
| R68–R69 | Daemon-side observation-incomplete hold propagation / duplicate-observation correlation. | See activeban's page. |
| R70 | `install.sh`: stopping/disabling a disabled sensor must not fail, and a `systemctl cat` failure alone (daemon-reload OK) must not fail the install. | Error classification in `install.sh`. Fixed; `tests/test_decoy_sensor.py`. |
| R71 | Daemon-side provisional-merge flag inheritance. | See activeban's page. |
| R72 | `install.sh` misclassified systemctl errors: daemon-reload failure alone must fail the install, and systemctl not running at all is a failure, while error text containing certain strings was misread. | Classification fixed and pinned by reproduction tests. Fixed. |
| R73 | Unresolved-bucket cleanup used event-time identification; buckets could be deleted on stale identification or delete a newer observation. | Cleanup uses current identification (`resolve_current()`), works with no new DNS observation, never fires on stale/freshness-expired identification, and bucket history never transfers to the MAC identity. Fixed; `tests/test_review_r73.py`. |
| R74 | Daemon-side expired observation-incomplete flag revival. | See activeban's page. |
| R75 | After a bucket was cleaned by current identification, re-collecting the same old observations resurrected it once identification went stale. | Retired last-seen time is kept (bounded by retention and count caps); replay does not resurrect; a genuinely new observation still creates a bucket; no learning is inherited across IP reassignment. Fixed; `tests/test_review_r75.py`. |
| R76 | Daemon-side observation-incomplete expiry / generation bump. | See activeban's page. |
| R77 | Fractional FTL timestamps were truncated to int in the retired-bucket boundary, resurrecting cleaned observations. | Retired last-seen keeps fractional precision. Fixed; `tests/test_review_r77.py`. |

## R78–R98: activeban-side rounds (flint-kick, Unit executors)

Not cited in this repository except through the shared resolver.
Summaries are in activeban's `docs/review-history.md`: R78–R86
flint-kick forced-command/observation/timeout/external-ban/unit-set/
validation/release/TTL-wrap findings; R87 `release_unowned`; R88
pending applied retention; R89 SSH exit-code agreement; R90 Pi-hole
mechanism effectiveness; R91 timeout alignment; R92 stable Pi-hole
unit names; R93 executor retirement procedure; R94 Pi-hole response
validation; R95 **unverified**; R96 MAC-unit flap threshold; R97
`trigger_classes` warnings; R98 provisional-ban LLM verdict.

## R99–R106: REPORT delivery, deployment, HTTP, evidence, flint-kick acceptance

| ID | Finding | Response / current state |
|---|---|---|
| R99 | A retryable REPORT refusal, malformed/unknown response, or transport failure was recorded as delivered: the outbox row was deleted and fastlane suppression was recorded, losing the event. | Responses are classified (accepted / definitively refused / retryable-or-unknown); retryable keeps the `bridge_outbox` row and records no fastlane suppression; definitive refusals are terminal but logged as refused, never counted as sent; `report_id` is assigned at generation and retries resend the stored JSON verbatim. Fixed; `tests/test_review_r99_r103.py`. |
| R99-1 | The daemon's state-unconfirmed refusal had no `retryable` flag, so senders treated a transient failure as definitive. | Daemon now answers `retryable: true`; regression test drives a real halted daemon through this sender path (outbox kept, fastlane unsuppressed, same `report_id` accepted after recovery). Fixed on both sides. |
| R99-2 | Fastlane pending `report_id` reuse window was extended by every resend, so a new NX burst could be swallowed as a duplicate of an old one. | Window is measured from first generation, not latest resend; after it expires a new id is generated. Fixed. |
| R100 | Deployment procedure did not back up the complete previous generation, and rollback could delete live files when a backup was missing. | Procedure-only fix in the deployment sheet (not in this repository): whole-generation backup, stop senders before drain, restore as a set, delete only on explicit ABSENT; follow-up R100-1 covered backup-failure detection. Documented outside this repo; no code change. |
| R101 | Authenticated HTTP followed redirects, carrying credentials to another host or downgrading https→http; this repo's Nextcloud URL was also unvalidated. | Nextcloud URL is validated (https, valid host) and automatic redirects are refused; a redirect is a delivery failure and the notification spools. Fixed. |
| R102 | NIGHT/NX evidence collection waits before the REPORT is sent, delaying the ban. | Bounded wait explicitly **accepted** and documented in code, README, and config example (30-minute batch detection; existing collection cannot substitute — 25 h aggregates, hourly without domain dimension); no new state or second REPORT; evidence failure/budget exhaustion never blocks the REPORT. |
| R103 | NIGHT evidence completeness hid queries whose domain name could not be collected, and the prompt described any total mismatch as a lower bound. | Collector reports `unnamed_total`; evidence carries `unnamed_queries`; `query_complete` requires it to be zero; `count_match`/`count_delta` state total consistency including excess; prompt says incomplete/inconsistent, not lower bound. Fixed. |
| R104 | Pi-hole executor test import crash (activeban side). | See activeban's page. |
| R105–R106 | flint-kick agent `del_client` empty-stdout acceptance and mandatory `flock` (activeban side, with real-hardware gates). | See activeban's page. |
| R107–R108 | Duplicate LLM keep notifications after re-reports with changed counts, the MAC × `req` suppression scope, and the deploy script's rollback gaps (activeban side). | See activeban's page. No drift2alert code change: re-reporting changed material is by design; suppression lives in the daemon. |

## R109–R110: decoy scan escalation review

Origin: the operator's intent for the decoy sensor was "high-risk
port = immediate BAN, many ports in a short window = scan = BAN",
but warn/record contacts never escalated. Scan escalation by
distinct-port count (`scan_distinct_ports`, default 5) was added
2026-12-23 (`abdf63b`); R109 and R110 review that change.

| ID | Finding | Response / current state |
|---|---|---|
| R109 | The sensor added `evidence.trigger`, but the SSH receiver enforces an exact evidence key set, so **every** REPORT — ban-port ones included — was refused as `bad evidence`. Unit tests on both sides passed; the combination was untested. | `trigger` is no longer sent; it stays in the local audit log. Wire contract unchanged, fixed trigger/TTL untouched. Receiver reason reworded to cover scan reports. Contract test pins the exact evidence key set on the sensor side. Fixed. |
| R110 | `scan_distinct_ports` was converted per event with `int()`: 0/negative/1.9 turned a single warn contact into a REPORT; null/non-numeric crashed the detection loop on first contact. Config example lacked the key and described the old behaviour. | Threshold validated once at startup (int, 2..65535, bool rejected); bad config fails loudly at init. Config example and comments updated. Fixed. |

## Numbers with no entry above

Any missing number was not cited in this repository; its meaning is
**unverified** from here and may be explained in activeban's
`docs/review-history.md` if that side cites it.
