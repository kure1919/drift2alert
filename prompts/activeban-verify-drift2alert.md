# Detector-specific verification rules: drift2alert / fastlane

Scope: these rules apply ONLY to reports from the drift2alert detector
(the main lane and its fast lane). They supplement the common
verification rules; they do not override, weaken, or replace them. If
anything here conflicts with a common rule, the common rule wins. Do
not apply these rules to reports from any other detector.

## How to read this detector's evidence

Each report's evidence may contain a `recent` block (what the device
did in the detection window) and a `baseline` block (what the device
normally does). Judge by comparison, not by how the reason sounds:
compare `evidence.recent` against `device.profile.expected` and
`evidence.baseline.top_domains`. Activity inside the device's normal
set is a false positive; activity outside it with no innocent
explanation (threat-intel match, C2-like destination, abnormal NX
pattern) is not. A calm-sounding reason string is never by itself
grounds for release; grounds are numbers and destination comparisons
only.

- `recent.window_seconds`: length of the detection window (86400 for
  the main lane's 24 h checks, 900 for the fast lane, 3600 for the
  main lane's canary check).
- `recent.counts`: counted queries in the window (`queries`, and `nx`
  for the NXDOMAIN subset where applicable). `recent.nx_ratio` is
  `nx / queries`; `recent.baseline_nx_ratio` is the same ratio over
  the preceding baseline period (main lane only).
- `recent.new_peers` / `recent.top_new_domains`: destinations first
  seen in the window, most-queried first. `recent.new_pair_count` is
  the total number of such new destinations, not just the listed ones.
- `recent.top_nx_domains`: the NXDOMAIN destinations with the highest
  NX counts in the window, as `[{"domain": ..., "nx": ...}]`, at most
  10 entries. `recent.nx_distinct_domains` is the number of distinct
  NX domains in the whole window, including those not listed.
- `recent.nx_query` (main lane NX reports): how the NX domain list was
  obtained, and whether it is consistent with the detection count.
  Retrieval success and aggregation consistency are separate facts:
  `query_complete: true` means only that every Pi-hole node answered
  and nothing was truncated. `detection_nx` is the NX count the
  detection itself counted over the same window and the same device
  attribution segments; `nx_total` is the aggregated NX total from
  the answering nodes (null if none answered); `nx_count_delta` is
  `nx_total - detection_nx`; `nx_count_match` is true/false only
  when `query_complete` is true, and null otherwise (consistency
  unknown). Treat `top_nx_domains` and `nx_distinct_domains` as
  describing the whole window only when `query_complete` is true
  AND `nx_count_match` is true. If `query_complete` is true but
  `nx_count_match` is false, retrieval succeeded yet the aggregated
  total disagrees with the detection count: the material is
  incomplete or inconsistent (NX queries may be missing from, or
  extra in, the list), so do not treat it as complete evidence and
  do not read the absence of a pattern in it as evidence that the
  pattern is not there. If `query_complete` is false or
  `nx_count_match` is null, the list is partial or unverified for
  the same reason: the listed domains and counts are a lower bound,
  and domains missing from the list may simply not have been
  collected. `budget_exhausted: true` means the overall time budget
  for the extra NX query ran out, so the report may carry a partial
  list or no list at all; that is insufficient material, never
  evidence of benign behaviour. If `top_nx_domains` is absent
  entirely, the report carries no NX character evidence at all.
- `baseline`: `period_days`, `queries_per_day_median`, `top_domains`
  (the device's established destinations, known for at least 7 days),
  `nx_rate`, and `first_seen`. The fast lane attaches no baseline
  (`baseline: null` with a `baseline_note`); judge fast-lane reports
  from the recent block and the device profile alone.
- `evidence.intel.hits` (threat-intel reports): destinations matching
  the intel list, with the listed entry each matched.
- `evidence.canary_domain`: the canary name that was queried (see the
  canary rule below).

Note on NX composition: main-lane NX counts include reverse-lookup
domains (`*.in-addr.arpa`, `*.ip6.arpa`), for which NXDOMAIN is often
the structurally normal answer; the fast lane excludes them. Do not
read a reverse-lookup share in a main-lane list as DGA character.

## Canary

If trigger is canary and evidence.canary_domain is
canary.activeban.invalid or a subdomain of it, the probe is a
deliberate health check by the operator: release.

## New-destination bursts

For reports carrying `evidence.recent.new_pair_count`: judge by the
character of `evidence.recent.top_new_domains` together with the
device class. For a general-purpose device (profile type pc or phone,
or an expected text stating destinations are unrestricted), a burst
dominated by recognizable mainstream services (browser or OS
telemetry, search, mail, major consumer platforms) is ordinary use or
a rebuilt baseline: release. For a fixed-purpose appliance (IoT,
camera, sensor), the normal destination set is small and fixed, so a
large burst is outside it by definition: keep, unless the top domains
are plainly that vendor's own platform. Generated-looking or
long-tail junk domains dominating the list point the other way for any
device class: keep.

## NXDOMAIN bursts

For NX reports (`evidence.recent.counts.nx` with a high `nx_ratio`):
judge by `evidence.recent.top_nx_domains` and `nx_distinct_domains`,
never by the ratio alone. A high NX ratio is also the shape of
ordinary resolver noise: DNS suffix-search expansions of short names,
WPAD / ISATAP / Teredo probes, browser captive-portal and NX-hijack
detection probes, and vendor endpoints that no longer resolve. When
the top NX domains are dominated by such recognizable OS noise, the
source is a general-purpose OS resolver having a boot or reconnect
storm, whatever the profile says: release, unless the list also
carries a substantial share of unrelated generated-looking names.
When the NX names are mostly unique high-entropy labels
(`nx_distinct_domains` close to the NX count, random-looking
subdomains under one or two parent domains), that is the DGA shape:
keep, for any device class. If `top_nx_domains` is absent, the burst
carries no character evidence and the common insufficient-context
rule applies. Unless `recent.nx_query.query_complete` is true and
`recent.nx_query.nx_count_match` is true, treat the domain list as
partial or inconsistent evidence only: it can support a judgement
from what is present, but the absence of a pattern in such a list
is not evidence that the pattern is not there, and incomplete
material must never be treated as complete.
