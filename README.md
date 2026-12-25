# drift2alert

**drift2alert — 備えよ常に** (*be prepared, always*)

A **read-only baseline anomaly monitor for a home LAN** — the
lookout on the wall. Today its sensor is DNS (Pi-hole); the design
takes further sensors (router flow data, e.g. from an OpenWrt
gateway) without changing what the system *is*: per-device
behavioural baselines, and a voice when a device steps outside its
own.

It watches what every device on your network usually does, learns
the baseline, and speaks up when a device steps outside it — with
numbers, not vibes. It stands on its own as a notification system;
nothing else is required.

It can also *report* its dangerous signals to
[activeban](https://github.com/kure1919/activeban), the author's
companion ban controller — but that is an optional output, not its
identity. activeban's side of the contract is deliberately generic:
any detector that reports in the documented JSON shape can drive it,
and drift2alert is simply one such detector.

> **Status: v0.1 — in stable operation** since December 2026 on the
> author's own home network, alongside its companion
> [activeban](https://github.com/kure1919/activeban). Built for a
> small home or SOHO LAN and published for anyone running one like
> it. Issues and reports from real deployments are welcome; support
> is best-effort.
>
> **Stability:** only `main` is supported; there are no backports to
> old tags. Patch releases (0.1.x) keep compatibility. Breaking
> changes are reserved for the next minor version (0.2) and are
> documented with their update procedure instead of migrated.
>
> **Renamed:** this project was called *lanlookout* until December
> 2026. It was renamed to avoid confusion with an unrelated project
> of the same name — see [Related projects](#related-projects).

## Why this exists

Signature tools know what known-bad looks like; they say nothing
about a camera that suddenly resolves ten thousand nonexistent
domains at 3 a.m. A home LAN's devices each have a narrow normal —
a bulb talks to two domains, a printer to none — so deviation from
a device's *own* baseline is a strong, explainable signal that
needs no threat feed and no staffed SOC to interpret.

## What it is not

- **Not an IDS/IPS.** It does not inspect payloads or block traffic;
  it reads DNS aggregates and speaks up. Blocking, if wanted, is
  activeban's job.
- **Not a discovery tool that cries wolf.** Discovery signals
  (new device, new destination, unresolved address) are notified
  under suppression rules but never reported to activeban.
  *Quantitatively abnormal* is the ban-report condition.
- **Not proof of identity.** MAC-keyed attribution is strong
  evidence, not proof; randomized and spoofed MACs are a stated
  limit (see [`docs/design.md`](docs/design.md)).

## What it detects

Per device (identity is **MAC-first**: IP↔MAC history is tracked over
time, so a DHCP move does not make a known device "new", and a recycled
IP does not inherit another device's history):

| Signal | Meaning | Reportable to activeban? |
|---|---|---|
| `NEW_CLIENT` | A device that was not in the baseline appeared | No — discovery |
| `NEW_PAIR` | A machine-like device (small destination set) queried a domain it never queried before | No — discovery |
| `NX_SPIKE` | NXDOMAIN count/ratio jumped far above the device's own baseline (DGA / misconfiguration signature) | **Yes** |
| `NIGHT` | 00:00–05:00 traffic far above the device's previous busiest night | **Yes** (configurable; MAC-identified devices only, trigger `night`) |
| `NEW_PAIR_BURST` | A machine-like device touched an abnormal *number* of new destinations in 24 h (one-shot-each spray that per-pair detection misses). Bridge-reported only once the identity is 7+ days old: a younger identity has no established destinations by definition, so its first-day all-new traffic is not a burst (it is still notified) | **Yes** (configurable) |
| `INTEL` | A destination touched in the last 24 h matches a threat-intel domain list (optional; use high-precision malware/C2/phishing feeds only) | **Yes** (configurable) |
| `TREND` | Query volume or new-destination count keeps rising across 10-day buckets (slow-drift poisoning that short-window comparisons absorb into the baseline). Machine-like devices only, known for 40+ days | No — notify only |
| `UNRESOLVED_*` | Traffic from an address that cannot be attributed to a MAC (appearance / new destination) | No — notify only; never used for per-MAC learning while unresolved |
| canary | A query for `*.canary.activeban.invalid` | **Yes** (test probe) |

The `INTEL` check deliberately ignores `first_seen`: a C2 domain that
has been in a device's baseline for months is invisible to every
baseline-based signal, but a static list still catches it.
`intel_fetch.py` refreshes the list daily from `intel_sources` with
sanity gates (a failed or implausible feed never replaces the
existing list).

Discovery signals are deliberately **not** ban triggers. New is not
dangerous; *quantitatively abnormal* is. When the optional activeban
bridge is enabled, `NX_SPIKE` and `NIGHT` are reported by default
(an explicit `report_kinds` in config always wins, so an existing
config without `NIGHT` keeps night deviation notify-only until it
is added), and the
report carries counted evidence (`recent` + `baseline` blocks,
including top NX domains for `NX_SPIKE` and a per-domain breakdown
for `NIGHT`), computed from the same state and attribution the
detection used. Construction rules, budgets and partial-failure
marking: [`docs/design.md`](docs/design.md#evidence-construction-and-delivery).

Notifications go to Nextcloud Talk (or stdout when unconfigured).
Domains in notifications are defanged (`example[.]com`) so chat
clients do not auto-fetch the very domains being reported.

## Fast lane

The main run is a 30-minute batch, so a tripwire signal can wait up to
30 minutes to be reported. `fastlane.py` is a companion on a 5-minute
timer that looks only at the last 15 minutes and checks only two
things: queries for the activeban canary domain, and NXDOMAIN bursts
(>= 20 NX and >= 50% of a device's queries in the window; the report
evidence includes the top NX domains and the distinct NX domain
count, so the verifier can tell OS resolver noise from DGA-shaped
labels). It reuses
the same collector and bridge, keeps no baseline state (suppression
timestamps live in `fastlane_state.json` next to the state database),
and reports directly; activeban itself announces the resulting bans
and releases. The main lane remains the system of record — the fast
lane only shortens the tripwire's detection latency.

## How it collects, in brief

Nothing is installed on the Pi-hole nodes: each run pushes a
collector over SSH that reads the FTL database **read-only** and
returns aggregates; raw queries never leave the node. Identity is
MAC-first with IP↔MAC history, so a DHCP move does not make a known
device "new". Evidence construction, delivery guarantees, identity
limits, the canary probe and the companion programs are detailed in
[`docs/design.md`](docs/design.md).

## Quick start

Order matters: `install.sh` enables timers for the sensors in the
current config immediately, so configure and bootstrap **before**
running it (or stop already-running timers first). It creates the
config/state directories, copies the example config only if none
exists, and generates + installs the systemd units.

1. Python 3 on the monitoring host; SSH access to your Pi-hole
   node(s) for a user that can read the FTL database (or use sudo:
   `use_sudo`).
2. Copy `examples/config.example.json` to
   `~/.config/drift2alert/config.json` and set `nodes`, `ssh_user`,
   `ftl_db`. (`DRIFT2ALERT_CONFIG` overrides the path.) Verify SSH
   and FTL read access (non-interactive sudo if `use_sudo`) before
   going further. **VLAN / multi-segment networks:** MAC attribution
   across segments needs `lease_feed` enabled with its collector
   and CIDR / next-hop-MAC settings, plus `ftl_direct_networks` —
   see [`docs/design.md`](docs/design.md). Decide this before
   bootstrap; without it, routed traffic can be misattributed to
   the gateway MAC. Keep `activeban.enabled` off for now.
3. Optionally copy `examples/nextcloud-config.example.json` to
   `~/.config/drift2alert/nextcloud.json` (or set
   `DRIFT2ALERT_NEXTCLOUD_CONFIG`) for Talk notifications; without it,
   findings are printed to stdout.
4. Optionally create `device_names.json` (MAC → human name, see
   `examples/device_names.example.json`) so notifications say
   "Living room bulb" instead of an IP. Key by MAC: IPs rot under
   DHCP, and a stale IP→name map misidentifies devices in security
   notifications.
5. Seed the baseline — first install only. `--bootstrap` deletes
   and rebuilds baseline/alert state from up to 30 days of FTL
   logs; learning is limited by FTL retention and by how far back
   identity attribution reaches, so 30 days of logs does not
   guarantee 30 days of per-MAC learning. Re-running it is
   re-learning, not a refresh.

   ```sh
   python3 drift2alert.py --bootstrap
   python3 drift2alert.py --dry-run   # no sending, but learning state is committed
   python3 drift2alert.py             # a normal run
   ```

   Check the notifications identify devices correctly before
   enabling any reporting.
6. Now run `sh install.sh` to install and enable the timers
   (30-minute main lane etc.). Detection state and the bridge
   outbox are committed before delivery; if Talk delivery fails,
   the message is spooled and retried next run, and the run exits
   non-zero. Talk and activeban reporting succeed or fail
   independently. This is retry, not a delivery guarantee.
7. Optional — to also report to an activeban host: in `config.json`,
   set `activeban.enabled` and `activeban.ssh_host` to that host's
   forced-command account (see §2 of
   [activeban's integration guide](https://github.com/kure1919/activeban/blob/main/docs/integration.md)),
   and deploy the receiver there. Test with the canary from a
   MAC-identified, non-protected test device that actually queries
   Pi-hole (a unique subdomain per attempt, e.g.
   `x1.canary.activeban.invalid`): the receiver needs the `test`
   class, this detector's prompt, and a permitted executor, and a
   real ban will be applied. See activeban's integration guide §7.
   drift2alert works exactly the same with this left off.

   Also deploy the detector-specific verification prompt,
   `prompts/activeban-verify-drift2alert.md` from this repo, to the
   activeban host (e.g. `/etc/activeban/prompts/`), owned by root /
   the administrator and **writable only by the administrator** — the
   prompt is part of the judgement rules, so neither the detector nor
   the report path may be able to modify it, and a report must never
   be able to select or alter its own prompt. On the activeban side,
   the LLM configuration's `detector_prompts` must map this detector
   to that file, and the policy's `detectors` registration must agree
   with it (same detector id, resolved from the authenticated report
   sender — if the main lane and fastlane report under the same UID
   they are one detector and share this one prompt file; under
   separate UIDs, register both ids against the same file). Without
   that mapping activeban holds automatic LLM release for these
   reports (the ban stands until TTL or a human releases it), so
   deploy the prompt and the mapping together with, or before,
   enabling the bridge.

Thresholds are constants at the top of `drift2alert.py`, with comments
explaining how each was chosen. Device identity, alert suppression
windows, and the ignore lists (`ignore_clients`,
`ignore_new_pair`, `ignore_domain_patterns`) are all in the config
file; the config example documents each key.

## Review history

Code, tests, and commit messages cite external-review findings as
`R73`, `R99-2`, and so on. [`docs/review-history.md`](docs/review-history.md)
explains what each cited number meant, what was done about it, and
where it stands now — including the early rounds where the same
number meant different things in this project and in activeban.

## Privacy note

A household's DNS history is sensitive. The state database directory
is created mode `0700`, raw queries never leave the Pi-hole nodes, and
the real config / registry / state files are all in `.gitignore`.
What you do with the aggregates is your responsibility.

## Related projects

- [lanlookout](https://github.com/sarat03/lanlookout) by sarat03 —
  an unrelated project that shares this project's former name. It is
  a LAN discovery and identification tool with a Web UI, and it also
  checks internet health. drift2alert is a different shape: a DNS-only
  sensor that learns each device's DNS baseline and reports
  deviations from it. This project was renamed (lanlookout →
  drift2alert) so the two are not confused with each other.

## Companions

This repo also ships a standalone **decoy port-scan sensor**
(`decoy_sensor.py`, `enabled_sensors: portscan`) that can run on a
host without the DNS lane. It is a current companion, distinct from
the roadmap's general firewall-log sensor. Contract and operating
conditions: [`docs/design.md`](docs/design.md).

## Roadmap

Direction only — no dates, no promises:

- **Router flow sensor** — a second sensor beside DNS, same
  baseline model.
- **Port-scan tripwire reporting** — forwarding firewall drop logs
  into the same report contract (with activeban's integrated
  sensor work).
- **Suricata as a sensor** — alert kinds mapped into baseline
  deviation, not raw alert forwarding.

## License

MIT — see `LICENSE`.
