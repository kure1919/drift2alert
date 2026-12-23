#!/usr/bin/env python3
"""Port-scan decoy sensor core (Pi Zero W / main sensor host, config-switchable).

Reads nftables log lines carrying the prefix DECOY: with IN=/SRC=/DST=/DPT=
fields, classifies destination ports from config, and emits at most one
immediate REPORT per source per dedup window for ban-class ports.
Warn/record-class contacts alone never produce a REPORT (design S02);
they are aggregated locally and attached as evidence context when a
ban-class contact from the same source follows within the window.
Port-scan escalation: touching `scan_distinct_ports` or more distinct
ports within the window is itself a REPORT, whatever their classes —
that is the scan this sensor exists to catch.

This module is the mechanical core only: no network I/O except through the
injected `send` callable, so classification/bundling/suppression are unit
testable off-device. The on-device wrapper tails the kernel log and sends
the JSON event to the activeban host over SSH forced-command.
"""
import argparse
import ipaddress
import json
import os
import queue
import re
import select
import subprocess
import sys
import threading
import time
import uuid

DEFAULT_CONFIG = {
    "enabled_sensors": ["portscan"],
    "faces": [
        {"interface": "wlan0", "cidr": "192.168.200.0/24",
         "decoy_ip": "192.168.200.10"},
        {"interface": "wlan1", "cidr": "192.168.100.0/24",
         "decoy_ip": "192.168.100.10"},
    ],
    "ban_ports": [22, 23, 445, 3389, 5900, 6379, 27017],
    "warn_ports": [80, 443, 8080, 8443],
    # Distinct ports touched within the window that count as a scan.
    "scan_distinct_ports": 5,
    # Maintenance suppression (S06): source + receiving interface must
    # both match. Notebook is 192.168.150.8, arriving routed on the
    # human-VLAN face; confirm the face name on the real device.
    "suppress": [{"src": "192.168.150.8", "interface": "wlan1"}],
    # Bundling window (design): ends at max 120s from first contact
    # or 30s without contact, whichever comes first.
    "dedup_window_seconds": 120,
    "idle_window_seconds": 30,
    "max_tracked_sources": 256,
    "ttl_seconds": 21600,
    # SSH forced-command reporting to the activeban host (qsensor account).
    # The receiver fixes trigger/TTL server-side; the sensor only
    # sends {ip, evidence, report_id}.
    "ssh_host": "qsensor@activeban-host",
    "ssh_key": "",
    "ssh_timeout_seconds": 15,
    "send_retries": 3,
    "send_queue_max": 64,
    # Liveness: mtime of this file is the sensor heartbeat (log
    # subscription self-check), never the last detection time.
    "heartbeat_path": "~/.local/state/drift2alert/decoy-heartbeat",
}

_FIELD = re.compile(r"\b(IN|SRC|DST|DPT|PROTO)=(\S*)")

# Must match the SSH receiver's evidence port limit (R64).
MAX_EVIDENCE_PORTS = 64


def parse_log_line(line):
    """Return dict(interface, src, dst, dport) or None if not a decoy hit."""
    if "DECOY:" not in line:
        return None
    fields = dict(_FIELD.findall(line))
    try:
        dport = int(fields["DPT"])
        src = str(ipaddress.ip_address(fields["SRC"]))
        dst = str(ipaddress.ip_address(fields["DST"]))
    except (KeyError, ValueError):
        return None
    if fields.get("PROTO", "TCP") != "TCP":
        return None
    # Only an initial SYN is a decoy contact. SYN-ACK / ACK lines
    # are return or established traffic and never evidence (M24).
    flags = set(re.findall(r"\b(SYN|ACK|FIN|RST|PSH|URG)\b", line))
    if "SYN" not in flags or "ACK" in flags:
        return None
    return {"interface": fields.get("IN", ""), "src": src,
            "dst": dst, "dport": dport}


class DecoySensor:
    def __init__(self, config=None, send=None, clock=time.monotonic,
                 wall_clock=time.time, audit=None):
        cfg = dict(DEFAULT_CONFIG)
        if config:
            cfg.update(config)
        self.cfg = cfg
        self.send = send or (lambda event: None)
        # Window arithmetic uses a monotonic clock (immune to wall
        # clock steps); evidence timestamps use wall time.
        self.clock = clock
        self.wall_clock = wall_clock
        self.audit = audit or self._default_audit
        self.faces = {f["interface"]: f for f in cfg["faces"]}
        self.ban_ports = set(cfg["ban_ports"])
        self.warn_ports = set(cfg["warn_ports"])
        self.suppress = {(s["src"], s["interface"])
                         for s in cfg.get("suppress", [])}
        # R110: validate once at startup; a bad threshold must fail
        # loudly here, never silently become single-contact BAN or
        # crash the detection loop on first contact.
        scan = cfg.get("scan_distinct_ports", 5)
        if isinstance(scan, bool) or not isinstance(scan, int) \
                or not 2 <= scan <= 65535:
            raise ValueError(
                "scan_distinct_ports must be an int in 2..65535, "
                "got %r" % (scan,))
        self.scan_distinct_ports = scan
        # src -> aggregation record for the current bundling window
        self.tracked = {}

    @staticmethod
    def _default_audit(record):
        print("decoy audit: %s" % json.dumps(record, sort_keys=True),
              file=sys.stderr)

    def _face_ok(self, hit):
        face = self.faces.get(hit["interface"])
        if face is None or hit["dst"] != face["decoy_ip"]:
            return False
        return ipaddress.ip_address(hit["src"]) in \
            ipaddress.ip_network(face["cidr"])

    def _classify(self, dport):
        if dport in self.ban_ports:
            return "ban"
        if dport in self.warn_ports:
            return "warn"
        return "record"

    def _window_expired(self, rec, now):
        max_window = float(self.cfg["dedup_window_seconds"])
        idle_window = float(self.cfg.get("idle_window_seconds", 30))
        return (now - rec["first_mono"] >= max_window
                or now - rec["last_mono"] >= idle_window)

    def _audit_window_end(self, src, rec):
        # Subsequent contacts in the window are not re-reported;
        # their aggregate lands in the audit log at window end.
        self.audit({
            "event": "decoy_window_end", "source_ip": src,
            "interface": rec["interface"],
            "destination_ip": rec["dst"],
            "first_seen": int(rec["first_seen"]),
            "last_seen": int(rec["last_seen"]),
            "destination_ports": sorted(rec["ports"]),
            "ban_ports": sorted(rec["ban_ports"]),
            "warn_ports": sorted(rec["warn_ports"]),
            "record_ports": sorted(rec["record_ports"]),
            "syn_count": rec["syn_count"],
            "reported": rec["reported"],
        })

    def flush_expired(self, now=None):
        """Close bundling windows whose max/idle limit has passed,
        emitting the aggregate audit record. Called from the run
        loop so windows close even without new contacts."""
        now = self.clock() if now is None else now
        for src in list(self.tracked):
            rec = self.tracked[src]
            if self._window_expired(rec, now):
                self._audit_window_end(src, rec)
                del self.tracked[src]

    def _prune(self, now):
        self.flush_expired(now)
        while len(self.tracked) > self.cfg["max_tracked_sources"]:
            oldest = min(self.tracked,
                         key=lambda s: self.tracked[s]["last_mono"])
            self._audit_window_end(oldest, self.tracked[oldest])
            del self.tracked[oldest]

    def handle_line(self, line):
        """Process one log line. Returns the REPORT event sent, or None."""
        if "portscan" not in self.cfg.get("enabled_sensors", []):
            return None
        hit = parse_log_line(line)
        if hit is None:
            return None
        # Suppression first (S06): maintenance contact is never evidence,
        # even if face/CIDR rules are widened later.
        if (hit["src"], hit["interface"]) in self.suppress:
            return None
        if not self._face_ok(hit):
            return None
        now = self.clock()
        wall = self.wall_clock()
        self._prune(now)
        rec = self.tracked.get(hit["src"])
        if rec is None:
            rec = {"first_mono": now, "last_mono": now,
                   "first_seen": wall, "last_seen": wall,
                   "ports": set(), "ban_ports": set(),
                   "warn_ports": set(), "record_ports": set(),
                   "syn_count": 0, "reported": False,
                   "warn_logged": False,
                   "interface": hit["interface"], "dst": hit["dst"]}
            self.tracked[hit["src"]] = rec
        rec["last_mono"] = now
        rec["last_seen"] = wall
        rec["ports"].add(hit["dport"])
        cls = self._classify(hit["dport"])
        rec[cls + "_ports"].add(hit["dport"])
        rec["syn_count"] += 1
        if cls == "warn" and not rec["warn_logged"]:
            # Warn-class contacts never REPORT; they are logged
            # (once per window) and aggregated as evidence context.
            rec["warn_logged"] = True
            self.audit({
                "event": "decoy_warn", "source_ip": hit["src"],
                "interface": hit["interface"],
                "destination_ip": hit["dst"],
                "destination_port": hit["dport"],
            })
        # S03: report on first ban-class contact, or when the distinct
        # port count in the window reaches the scan threshold; later
        # contacts only update local state, never re-REPORT.
        scan = len(rec["ports"]) >= self.scan_distinct_ports
        if rec["reported"] or (cls != "ban" and not scan):
            return None
        trigger = "ban_port" if cls == "ban" else "port_scan"
        # R109: trigger stays local (audit log). The receiver enforces
        # an exact evidence key set; adding a wire key breaks every
        # REPORT, ban-port ones included.
        self.audit({"event": "decoy_report", "source_ip": hit["src"],
                    "trigger": trigger,
                    "distinct_ports": len(rec["ports"])})
        rec["reported"] = True
        # R64: 受付側の上限（64ポート）と送受信制約を一致させる。
        # 即BAN根拠ポート（今回の接触含む）を必ず保持し、warn ->
        # record の順に残り枠を埋める。全量は窓終了監査ログに残る。
        ban_sorted = sorted(rec["ban_ports"])
        if hit["dport"] in ban_sorted:
            ban_sorted.remove(hit["dport"])
            ban_sorted.insert(0, hit["dport"])
        ordered = ban_sorted + sorted(rec["warn_ports"]) \
            + sorted(rec["record_ports"])
        sent_ports = sorted(ordered[:MAX_EVIDENCE_PORTS])
        sent_set = set(sent_ports)
        event = {
            "ip": hit["src"],
            "report_id": uuid.uuid4().hex,
            "evidence": {
                "source_ip": hit["src"],
                "destination_ip": hit["dst"],
                "interface": hit["interface"],
                "protocol": "tcp",
                "first_seen": int(rec["first_seen"]),
                "last_seen": int(wall),
                "destination_ports": sent_ports,
                "warn_ports": sorted(rec["warn_ports"] & sent_set),
                "record_ports": sorted(rec["record_ports"] & sent_set),
                "syn_count": rec["syn_count"],
                "distinct_ports": len(sent_ports),
                "ports_truncated": len(rec["ports"]) - len(sent_ports),
                "connection_established": False,
            },
        }
        self.send(event)
        return event

def load_config(path):
    """Load sensor config.

    Accepts either a standalone decoy config object or the shared
    drift2alert config.json with a "decoy" section and a top-level
    "enabled_sensors" list (the main sensor host runs dns+portscan, Pi Zero W runs
    portscan only; the flag decides, no code change per host).
    """
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if isinstance(raw, dict) and isinstance(raw.get("decoy"), dict):
        cfg = dict(raw["decoy"])
        if "enabled_sensors" in raw and "enabled_sensors" not in cfg:
            cfg["enabled_sensors"] = raw["enabled_sensors"]
        return cfg
    return raw


def make_ssh_sender(config, runner=subprocess.run, sleep=time.sleep):
    """Return a send(event) callable reporting over SSH forced-command.

    Finite retries with backoff. The daemon response JSON is
    verified (R59): exit code alone does not distinguish accepted,
    refused (cooldown/protected/unresolved), and duplicate. A
    definitive JSON response is never retried; only transport
    failures, unparseable responses, and responses explicitly
    marked retryable (e.g. daemon state-save failure) consume the
    retry budget. The same report_id is resent on retry, so a lost
    response does not create a second detection. Returns True only
    when the report was accepted (including a duplicate of an
    originally accepted report); a duplicate of a refused report
    is a definitive refusal, not a success (R66).
    """
    cfg = dict(DEFAULT_CONFIG)
    if config:
        cfg.update(config)
    host = cfg["ssh_host"]
    timeout = float(cfg.get("ssh_timeout_seconds", 15))
    retries = max(1, int(cfg.get("send_retries", 3)))

    def send(event):
        argv = ["ssh", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "ConnectTimeout=%d" % max(1, int(timeout))]
        if cfg.get("ssh_key"):
            argv += ["-i", os.path.expanduser(cfg["ssh_key"])]
        argv.append(host)
        payload = json.dumps(event).encode()
        delay = 1.0
        for attempt in range(retries):
            try:
                proc = runner(argv, input=payload, capture_output=True,
                              timeout=timeout)
                stdout = (proc.stdout or b"").decode(
                    "utf-8", "replace").strip()
                response = None
                if stdout:
                    try:
                        # CLI may pretty-print; take the whole body
                        # first, then the last JSON-looking line.
                        response = json.loads(stdout)
                    except ValueError:
                        for line in reversed(stdout.splitlines()):
                            try:
                                response = json.loads(line)
                                break
                            except ValueError:
                                continue
                if isinstance(response, dict) \
                        and "ok" in response:
                    if response.get("ok"):
                        return True
                    if response.get("retryable"):
                        print("decoy report retryable failure: %s"
                              % str(response.get("error", ""))[:200],
                              file=sys.stderr)
                        # fall through to the retry budget
                    else:
                        print("decoy report refused%s: %s"
                              % (" (duplicate of refused report)"
                                 if response.get("duplicate") else "",
                                 str(response.get("error")
                                     or response.get("original_result")
                                     or "")[:200]),
                              file=sys.stderr)
                        return False
                print("decoy report failed rc=%s: %s"
                      % (proc.returncode,
                         (proc.stderr or b"").decode(
                             "utf-8", "replace")[:200]),
                      file=sys.stderr)
            except Exception as exc:  # timeout, ssh missing, ...
                print("decoy report error: %s" % exc, file=sys.stderr)
            if attempt + 1 < retries:
                sleep(delay)
                delay *= 2
        return False

    return send


class QueuedSender:
    """Bounded send queue with a single worker thread (R53).

    Detection, aggregation, and heartbeat never block on SSH I/O:
    handle_line only enqueues. When the queue is full the event is
    dropped and counted/logged (finite memory on a 1GB-class host;
    no persistent queue). close() drains with a finite timeout.
    """

    def __init__(self, send, maxsize=64):
        self._send = send
        self._queue = queue.Queue(maxsize=max(1, int(maxsize)))
        self.dropped = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._worker, name="decoy-sender", daemon=True)
        self._thread.start()

    def __call__(self, event):
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            self.dropped += 1
            print("decoy report queue full; dropped=%d"
                  % self.dropped, file=sys.stderr)
            return False

    def _worker(self):
        while not self._stop.is_set() or not self._queue.empty():
            try:
                event = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._send(event)
            except Exception as exc:
                print("decoy sender error: %s" % exc,
                      file=sys.stderr)
            finally:
                self._queue.task_done()

    def close(self, timeout=10.0):
        self._stop.set()
        self._thread.join(timeout=timeout)
        return not self._thread.is_alive()

def touch_heartbeat(path):
    path = os.path.expanduser(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a"):
        os.utime(path, None)


def run(sensor, stream, heartbeat_path=None, heartbeat_interval=30.0,
        clock=time.monotonic, eof_is_error=True):
    """Consume log lines from stream until EOF.

    The heartbeat is refreshed on a timer while the log subscription
    is alive, independent of whether any decoy contact occurs.
    Bundling windows are flushed on the same cadence so aggregate
    audit records appear even without new contacts.

    An unexpected EOF (journalctl died, permission lost) raises
    RuntimeError so systemd Restart=on-failure actually restarts
    the sensor (R54); a plain file stream passes eof_is_error=False.
    """
    # R63: read the raw FD unbuffered and split lines ourselves.
    # select() on a buffered text stream misses lines already
    # pre-read into Python's internal buffer, stalling detection
    # until more input arrives. A partial line is held (bounded)
    # until its newline; EOF with a partial line still processes it.
    raw_fd = stream.fileno() if hasattr(stream, "fileno") else None
    if raw_fd is None:
        raise ValueError("log stream must have a file descriptor")
    pending = b""
    last_beat = None
    while True:
        now = clock()
        if heartbeat_path and (last_beat is None
                               or now - last_beat
                               >= heartbeat_interval):
            try:
                touch_heartbeat(heartbeat_path)
            except OSError as exc:
                print("decoy heartbeat failed: %s" % exc,
                      file=sys.stderr)
            last_beat = now
        sensor.flush_expired()
        ready, _, _ = select.select([raw_fd], [], [], 1.0)
        if not ready:
            continue
        chunk = os.read(raw_fd, 65536)
        if not chunk:
            if pending:
                sensor.handle_line(
                    pending.decode("utf-8", "replace"))
                pending = b""
            if eof_is_error:
                raise RuntimeError(
                    "log subscription EOF (journalctl exited?)")
            return
        pending += chunk
        while b"\n" in pending:
            raw_line, pending = pending.split(b"\n", 1)
            sensor.handle_line(raw_line.decode("utf-8", "replace"))
        if len(pending) > 1048576:
            # Bounded memory: an unterminated megabyte is not a log
            # line; drop it rather than grow without limit.
            print("decoy: dropping overlong partial log line",
                  file=sys.stderr)
            pending = b""

def main(argv=None):
    ap = argparse.ArgumentParser(prog="decoy_sensor")
    ap.add_argument("--config",
                    default=os.environ.get(
                        "DRIFT2ALERT_CONFIG",
                        os.path.expanduser(
                            "~/.config/drift2alert/config.json")))
    ap.add_argument("--log-file",
                    help="read log lines from this file instead of stdin "
                         "(default: stdin, e.g. journalctl -kf | ...)")
    args = ap.parse_args(argv)
    config = {}
    if args.config and os.path.exists(args.config):
        config = load_config(args.config)
    cfg = dict(DEFAULT_CONFIG)
    cfg.update(config)
    if "portscan" not in cfg.get("enabled_sensors", []):
        print("decoy sensor disabled by enabled_sensors",
              file=sys.stderr)
        return 0
    sender = QueuedSender(
        make_ssh_sender(config),
        maxsize=cfg.get("send_queue_max", 64))
    sensor = DecoySensor(config=config, send=sender)
    stream = open(args.log_file, "rb") if args.log_file \
        else sys.stdin.buffer
    try:
        run(sensor, stream, heartbeat_path=cfg.get("heartbeat_path"),
            eof_is_error=not args.log_file)
    except KeyboardInterrupt:
        sender.close()
        return 0
    except RuntimeError as exc:
        print("decoy sensor: %s" % exc, file=sys.stderr)
        sender.close()
        return 1
    sender.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
