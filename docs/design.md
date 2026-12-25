# drift2alert design notes

## Evidence construction and delivery

The report carries the evidence a review needs: a counted `recent` block
(24 h query/NX counts, ratios, new destinations) and a `baseline`
block (30-day median volume, NX rate, established top domains)
computed from the same state the detection used. For `NX_SPIKE` the
recent block also carries `top_nx_domains` and `nx_distinct_domains`
(the character of the NX burst — OS resolver noise vs DGA-shaped
labels), fetched at detection time by an extra read-only FTL query to
each node over the same 24 h window and the same device attribution
the detection used (recorded client/hour segments, never today's
MAC/IP table applied to old logs). That query has a short per-device
timeout (`activeban.nx_evidence_timeout_seconds`, default 15) and an
overall budget per detection run
(`activeban.nx_evidence_total_timeout_seconds`, default 60), and its
failure never blocks the report: a partial result is marked as such in
`recent.nx_query` (`query_complete`, `nodes_queried`,
`nodes_succeeded`, `budget_exhausted`), and a total failure simply
omits the domain list. This bounded evidence wait is explicitly
accepted (R102): the main lane is a 30-minute batch and the NIGHT
window ended at least an hour before detection, so waiting up to
the per-device cap within the shared run budget does not delay
initial response in any meaningful sense, and the report still goes
out in the same run when the fetch fails. The existing collection
cannot substitute for the extra query -- pairs aggregate domains
over the whole 25-hour collection window and hourly counts have no
domain dimension, so a night-only domain breakdown cannot be
derived without misattributing daytime queries or adding
per-domain hourly state to every run. No new state and no second
report are introduced for this; the fast lane and the decoy sensor
are separate processes and are not delayed by the wait. `nx_query` also records aggregation
consistency separately from retrieval success (`detection_nx`,
`nx_total`, `nx_count_delta`, `nx_count_match`): even when every
node answers, a total that disagrees with the detection count is
marked `nx_count_match: false` instead of passing as complete.
For `NIGHT` the recent block carries the detection time, the
00:00–05:00 JST window, hourly counts, the sampled previous
nights with their maximum and the ratio to it, and a per-FQDN
breakdown fetched the same way over the night window and the same
attribution segments: at most 30 domains, with a reserved quota
for destinations first learned that night (or with no learning
record) so a flood of established destinations cannot push them
out of the evidence, plus unique/omitted counts, known/new/unknown
class totals, and raw FTL `reply_type` counts (only code 2,
NXDOMAIN, has a confirmed meaning). Domain names are untrusted
strings and are length-capped and stripped of control characters;
the whole evidence is size-capped with any truncation recorded in
the omitted counts. If that query fails or its budget runs out,
the report still goes out with the state-derived evidence and the
breakdown marked unknown (`null`, never zero or an empty list).
Queries whose domain name could not be collected (empty/non-string
in the FTL log) are counted explicitly as `unnamed_queries`:
`query_complete` is true only when that count is 0, so a total that
matches detection cannot masquerade as a complete breakdown, and
`count_match`/`count_delta` separately state whether the retrieved
total agrees with detection (an excess is inconsistency, not a
lower bound). Only MAC-identified devices are bridge-reported for
`NIGHT`; unidentified night traffic stays a notification.

Delivery of the two outputs is independent by design. Detection
results and bridge events are committed to the state database in one
transaction; Talk posting and bridge sending happen afterwards,
separately. A Talk outage can no longer suppress a report, and a
failed report can no longer be silently dropped: undelivered Talk
messages are queued verbatim in `talk_spool.jsonl` next to the state
database and flushed first on the next run, and undelivered bridge
events stay in a `bridge_outbox` table in the state database and are
retried on every run until the receiver accepts them. The response
body decides the outcome, not the exit code (the receiver CLI exits
normally even when refusing): `ok: true` is acceptance; `ok: false`
with `retryable: true`, a malformed/unknown response, and transport
failures keep the outbox row for resend; `ok: false` without
`retryable` is a definitive refusal (protected target, cooldown) --
terminal, logged as refused, and never counted as sent. Every
report carries a `report_id` assigned at generation, and retries
resend the stored JSON verbatim, so a lost ACK is recognised as the
same report rather than a new detection. The fast lane follows the
same contract: no suppression is recorded on a retryable/unknown
outcome, canary report ids are derived deterministically from the
query identity (shared with the main lane), and an NX burst's
pending report id is persisted in `fastlane_state.json` before
sending and cleared on a terminal outcome.

## Collection and identity in full

Nothing is installed on the Pi-hole nodes. Every run, `drift2alert.py`
pushes `pihole_collect.py` over SSH to each node; the collector reads
the Pi-hole FTL database **read-only** and returns aggregates (pairs,
hourly counts) as JSON. Raw queries never leave the node. Multiple
nodes (e.g. a redundant pair) are merged before analysis.

The monitor itself is read-only: it never changes Pi-hole, DHCP, or
firewall state. The optional activeban bridge is append-only
reporting over an SSH forced command — a one-way output, like the
Talk notification, that cannot reach back into the monitor.

### Device identity and its limits

Devices are identified by MAC address, because IPs are reassigned by
DHCP and IPv6 privacy addresses rotate. IP→MAC resolution goes
through the staged resolver described below. Two honest limits:

- Attribution is an approximation. Collection aggregates by IP, so
  when an IP changes hands inside a collection window, the window's
  traffic is attributed to the device that held the IP at the first
  query. DHCP reservations for fixed devices keep this rare in
  practice; treat identity as strong evidence, not proof.
- MACs can be randomized and spoofed. Phones randomize per network
  by default (stable on your own SSID, so home devices stay
  trackable), and a device already on the LAN can spoof another
  device's MAC. An attacker doing that is an active, targeted
  adversary — outside what this system is designed to handle.

### Resolution across routers (lease feed)

**Configuration requirement.** On a VLAN / multi-segment network,
set `ftl_direct_networks` to the Pi-hole segment CIDRs (IPv4 and
ULA): FTL client bindings outside them are routed clients wearing
the gateway MAC and are dropped. `ftl_next_hop_macs` lists router
MACs whose bindings are always excluded. Without
`ftl_direct_networks`, only a count-based fallback (one MAC seen
with many IPs, threshold 8) guards attribution — on a small VLAN
that alone cannot exclude gateway-MAC misattribution. Verify
identity in real notifications before enabling activeban
reporting; `--label` shows the learned table, not every resolver
decision.


A MAC is only visible inside its own L2 segment, so once the LAN is
split into VLANs, clients behind the router reach the Pi-hole with an
IP only. Dynamic IPv6 addresses (SLAAC / privacy / DHCPv6) are not in
DHCPv4 leases at all. The optional lease feed (`lease_feed` in the
config) closes those gaps with a staged fallback implemented in
`resolver.py`. A new source only ever *complements* the ones before
it — it never overwrites a correct attribution an existing source
already made:

1. the monitor's own neighbor table (state-filtered: FAILED/INCOMPLETE
   entries are dropped, STALE is demoted below every other source).
   The neighbor table is a *current* table, so it only speaks for
   events inside the current collection window (25 h); older events
   are decided by the timestamped sources below, never by today's
   neighbor state;
2. the router's neighbor table (ARP/NDP), fetched by an external
   collector into a file (`router_neigh_path`) under the same
   mtime-is-fetch-time contract as the lease feed. This is the one
   source that can attribute dynamic IPv6 addresses behind the
   router. It is constrained by administrator configuration
   (`router_neigh_interfaces`: interface → CIDRs) — entries on other
   interfaces (WAN next-hops) or outside the interface's CIDRs are
   dropped, link-local addresses are always excluded, and without
   the map the source stays disabled rather than guessing. STALE
   entries are demoted to the bottom tier, below DHCP leases and the
   static map;
3. DHCP lease snapshots in dnsmasq lease format, kept as timestamped
   files — an event is resolved with the newest snapshot at or before
   the event, so old logs are never re-attributed with today's table,
   and a corrupt ingest never destroys the last good snapshot. The
   snapshot's fetch time is the source file's mtime: the collector
   must replace that file atomically (temp file + rename) and only
   after a successful fetch, so a dead collector lets the feed go
   stale (default freshness bound: 1 hour) instead of keeping it
   artificially fresh;
4. Pi-hole FTL client bindings (IP→MAC from the FTL network table),
   which attribute same-segment IPv6 clients that DHCPv4 leases
   cannot. Guarded by `ftl_direct_networks` (the Pi-hole segment
   CIDRs): bindings outside them are routed clients wearing the
   gateway MAC and are dropped, as are bindings for configured
   next-hop MACs (`ftl_next_hop_macs`). Bindings with an unknown
   last-seen time are never used for identification;
5. a static IP→MAC map for hand-configured devices;
6. STALE neighbor entries (local and router), as a last resort.

IP addresses are normalized (IPv6 zero compression, leading zeros,
case) at registration and lookup, so notation differences between
the Pi-hole, the router, and the config cannot break attribution.
Collectors are deliberately separate per source, each behind its own
read-only forced-command key: one collector's death drops only its
own source (freshness expiry), never the others.

Attribution is decided per event by this resolver and recorded at
merge time (per-hour attribution is stored in `id_hourly`); it is
never reinterpreted later from whatever table happens to be current,
so a binding learned afterwards cannot rewrite an already-fixed
baseline, and time spent unresolved never counts toward a MAC
identity's age. The fast lane resolves through the same resolver, so
both lanes always agree on who a device is.

Operational alignment: the collector must fetch at least as often
as the fastest lane ingests (every 5 min in the reference deployment,
where the fast lane runs every 5 min and the main lane every 30 min).
Each run ingests one snapshot stamped with the source file's mtime
and keeps snapshots for 48 h by default, which covers the ~25 h log
re-collection window — an event near the start of that window still
finds the snapshot that was current when it happened. Bindings that
live shorter than the collector interval can be missed between
fetches; that polling race is accepted by design. If finer history
is ever needed, the collector can write snapshots directly through
the `SnapshotStore` API instead of handing over a lease file.

Conflicts between sources are resolved by that priority order and
logged. What cannot be resolved is never guessed: those observations
are aggregated into bounded *unresolved buckets* keyed by
`(network_scope, IP)` with an inactivity TTL and capacity caps.
Buckets carry no baseline, no identity age, and can never trigger an
activeban report — they only surface as "an address appeared"
notifications. History is never inherited between an IP and a MAC in
either direction: a device starts earning its baseline only once it
is observed under its own MAC.

## Canary probe in full

If the activeban bridge is enabled, the whole response chain can be
tested end to end (DNS observation → detection → report → ban → LLM
review → release) with no new listener: query a unique subdomain (e.g. `x1.canary.activeban.invalid`)
from a MAC-identified, non-protected test device that actually
uses the Pi-hole; a real ban is applied, and the receiver needs
the `test` class, this detector's prompt and a permitted executor. The lookup fails (`.invalid` never resolves); drift2alert
sees the query and reports it as `trigger: "canary"`, TTL 300 s.
Without the bridge, the probe name is just an ordinary failed lookup
and nothing is reported.

The probe's design and the receiving side are specified in §7
("Canary test probe") of
[activeban's integration guide](https://github.com/kure1919/activeban/blob/main/docs/integration.md).

## Companions in full

- `drift2alert.py` — the monitor (stdlib only)
- `resolver.py` — IP→MAC resolution across routers (lease feed,
  router neighbor-feed, FTL client bindings, static map)
- `tools/sync_resolver.py` — keeps the resolver body byte-identical
  with activeban's vendored `everytrust_resolver.py` (headers differ;
  run it after editing either copy, `--check` to verify)
- `fastlane.py` — the 5-minute tripwire lane (canary + NX bursts)
- `decoy_sensor.py` — standalone port-scan decoy sensor
  (`enabled_sensors: portscan`; can run without the DNS lane).
  Reads `DECOY:` nftables log lines from the journal (needs journal
  read permission), reports immediately on ban-class ports and when
  distinct touched ports reach the scan threshold across classes,
  via a dedicated SSH forced-command receiver on the activeban
  host. This is a current companion, not the roadmap's general
  firewall-drop-log sensor.
- `pihole_collect.py` — the on-node collector (read-only FTL queries)
- `intel_fetch.py` — daily threat-intel list refresh with sanity gates
- `prompts/activeban-verify-drift2alert.md` — the detector-specific
  LLM verification rules for drift2alert/fastlane reports, deployed
  to the activeban host (see the README Quick start)
- `tests/` — the test suite (run each `tests/test_*.py` directly)
- `dns_audit.py` — a one-shot full-history audit: cross-checks the
  whole FTL retention window (e.g. 91 days) against threat-intel and
  structural screening and writes a Markdown report. It answers "has
  anything in this house been talking to something bad, historically?"
  once, before you decide to automate responses. **Read its header
  before running**: it streams by design because the author's monitor
  host has 1 GB of RAM; a bulk in-memory version of this audit froze
  that box. That lesson is part of the tool.
