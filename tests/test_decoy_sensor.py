import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import decoy_sensor as ds


def line(src="192.168.200.100", dst="192.168.200.10", dport=22,
         iface="wlan0"):
    return ("kernel: DECOY: IN=%s OUT= SRC=%s DST=%s PROTO=TCP "
            "SPT=40000 DPT=%d SYN" % (iface, src, dst, dport))


class SensorTest(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.audits = []
        self.now = [1000.0]
        self.sensor = ds.DecoySensor(
            send=self.sent.append, clock=lambda: self.now[0],
            wall_clock=lambda: 1700000000.0 + self.now[0],
            audit=self.audits.append)

    def test_ban_port_reports_immediately_once(self):
        self.assertIsNotNone(self.sensor.handle_line(line()))
        self.now[0] += 5
        self.assertIsNone(self.sensor.handle_line(line(dport=445)))
        self.assertEqual(len(self.sent), 1)
        ev = self.sent[0]["evidence"]
        self.assertEqual(ev["destination_ports"], [22])
        self.assertEqual(self.sent[0]["ip"], "192.168.200.100")

    def test_warn_and_record_ports_never_report(self):
        for p in (80, 443, 8080, 12345):
            self.assertIsNone(self.sensor.handle_line(line(dport=p)))
        self.assertEqual(self.sent, [])
        # ...but they are attached as context when a ban port follows
        ev = self.sensor.handle_line(line(dport=23))
        self.assertEqual(ev["evidence"]["destination_ports"],
                         [23, 80, 443, 8080, 12345])

    def test_scan_distinct_ports_escalates(self):
        # warn/record ports only, but 5 distinct in the window = scan
        for p in (80, 443, 8080, 8443):
            self.assertIsNone(self.sensor.handle_line(line(dport=p)))
        ev = self.sensor.handle_line(line(dport=12345))
        self.assertIsNotNone(ev)
        # R109: no trigger key on the wire (receiver exact key set)
        self.assertNotIn("trigger", ev["evidence"])
        self.assertEqual(len(self.sent), 1)
        # no re-report inside the window
        self.assertIsNone(self.sensor.handle_line(line(dport=9999)))

    def test_evidence_keys_match_receiver_contract(self):
        # R109 contract: activeban-decoy-ssh requires this exact set
        ev = self.sensor.handle_line(line())
        self.assertEqual(set(ev["evidence"]), {
            "source_ip", "destination_ip", "interface", "protocol",
            "first_seen", "last_seen", "destination_ports",
            "warn_ports", "record_ports", "syn_count",
            "distinct_ports", "ports_truncated",
            "connection_established"})

    def test_bad_scan_threshold_rejected_at_init(self):
        for bad in (0, 1, -1, 1.9, None, "bad", True, 65536):
            with self.assertRaises(ValueError):
                ds.DecoySensor(config={"scan_distinct_ports": bad})

    def test_suppression_needs_src_and_interface(self):
        maint = line(src="192.168.150.8", dst="192.168.100.10",
                     iface="wlan1")
        # src outside face CIDR is rejected before suppression anyway;
        # suppression guards the routed-maintenance case in config.
        self.assertIsNone(self.sensor.handle_line(maint))
        self.assertEqual(self.sent, [])

    def test_face_dst_and_cidr_mismatch_rejected(self):
        self.assertIsNone(self.sensor.handle_line(
            line(dst="192.168.20.99")))                 # not the decoy
        self.assertIsNone(self.sensor.handle_line(
            line(src="192.168.100.100")))                # wrong VLAN src
        self.assertIsNone(self.sensor.handle_line(
            line(iface="wlan9")))                       # unknown face
        self.assertIsNone(self.sensor.handle_line("unrelated log"))
        self.assertEqual(self.sent, [])

    def test_new_window_reports_again(self):
        self.sensor.handle_line(line())
        self.now[0] += 121
        self.assertIsNotNone(self.sensor.handle_line(line()))
        self.assertEqual(len(self.sent), 2)

    def test_disabled_sensor_is_silent(self):
        s = ds.DecoySensor(config={"enabled_sensors": ["dns"]},
                           send=self.sent.append)
        self.assertIsNone(s.handle_line(line()))



class SenderConfigTest(unittest.TestCase):
    def test_event_carries_report_id(self):
        sent = []
        s = ds.DecoySensor(send=sent.append, clock=lambda: 1000.0,
                           audit=lambda r: None)
        s.handle_line(line())
        self.assertTrue(sent[0].get("report_id"))

    def test_ssh_sender_retries_then_succeeds(self):
        calls = []

        class Proc:
            def __init__(self, rc):
                self.returncode = rc
                self.stderr = b"boom"
                self.stdout = (b'{"ok": true, "result": "banned"}'
                               if rc == 0 else b"")

        def runner(argv, input, capture_output, timeout):
            calls.append((argv, json.loads(input)))
            return Proc(1 if len(calls) < 3 else 0)

        send = ds.make_ssh_sender(
            {"ssh_host": "qsensor@activeban-host", "ssh_key": "~/.ssh/decoy"},
            runner=runner, sleep=lambda _: None)
        self.assertTrue(send({"ip": "192.168.200.100", "evidence": {}}))
        self.assertEqual(len(calls), 3)
        argv = calls[0][0]
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertEqual(argv[-1], "qsensor@activeban-host")

    def test_ssh_sender_gives_up_after_budget(self):
        def runner(argv, input, capture_output, timeout):
            raise TimeoutError("dead")

        send = ds.make_ssh_sender({"send_retries": 2}, runner=runner,
                                  sleep=lambda _: None)
        self.assertFalse(send({"ip": "192.168.200.100"}))

    def test_load_config_shared_drift2alert_shape(self):
        import tempfile
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as f:
            json.dump({"enabled_sensors": ["dns", "portscan"],
                       "decoy": {"ban_ports": [22]}}, f)
            path = f.name
        cfg = ds.load_config(path)
        self.assertEqual(cfg["enabled_sensors"], ["dns", "portscan"])
        self.assertEqual(cfg["ban_ports"], [22])

class WindowAndClassificationTest(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.audits = []
        self.now = [1000.0]
        self.sensor = ds.DecoySensor(
            send=self.sent.append, clock=lambda: self.now[0],
            wall_clock=lambda: 1700000000.0 + self.now[0],
            audit=self.audits.append)

    def test_idle_window_closes_at_30s(self):
        self.sensor.handle_line(line())
        self.now[0] += 29
        self.assertIsNone(self.sensor.handle_line(line(dport=445)))
        self.now[0] += 30
        # idle >= 30 since last contact: new window, reports again
        self.assertIsNotNone(self.sensor.handle_line(line()))
        self.assertEqual(len(self.sent), 2)
        ends = [a for a in self.audits
                if a["event"] == "decoy_window_end"]
        self.assertEqual(len(ends), 1)
        self.assertEqual(ends[0]["destination_ports"], [22, 445])
        self.assertEqual(ends[0]["syn_count"], 2)

    def test_max_window_closes_despite_continuous_contact(self):
        self.sensor.handle_line(line())
        for step in range(1, 12):
            self.now[0] = 1000.0 + step * 10
            self.sensor.handle_line(line(dport=445))
        self.now[0] = 1000.0 + 120
        self.assertIsNotNone(self.sensor.handle_line(line()))
        self.assertEqual(len(self.sent), 2)

    def test_warn_logged_once_record_aggregated(self):
        self.sensor.handle_line(line(dport=80))
        self.sensor.handle_line(line(dport=443))
        self.sensor.handle_line(line(dport=12345))
        warns = [a for a in self.audits if a["event"] == "decoy_warn"]
        self.assertEqual(len(warns), 1)
        self.assertEqual(self.sent, [])
        self.now[0] += 31
        self.sensor.flush_expired()
        ends = [a for a in self.audits
                if a["event"] == "decoy_window_end"]
        self.assertEqual(len(ends), 1)
        self.assertEqual(ends[0]["warn_ports"], [80, 443])
        self.assertEqual(ends[0]["record_ports"], [12345])
        self.assertFalse(ends[0]["reported"])

    def test_ack_lines_are_not_contacts(self):
        ack = line().replace(" SYN", " SYN ACK")
        self.assertIsNone(self.sensor.handle_line(ack))
        self.assertEqual(self.sent, [])


class QueuedSenderTest(unittest.TestCase):
    def test_detection_not_blocked_by_slow_send(self):
        release = threading.Event()
        sent = []

        def slow_send(event):
            release.wait(timeout=5)
            sent.append(event)
            return True

        sender = ds.QueuedSender(slow_send, maxsize=4)
        sensor = ds.DecoySensor(send=sender, audit=lambda r: None)
        start = time.monotonic()
        self.assertIsNotNone(sensor.handle_line(line()))
        self.assertLess(time.monotonic() - start, 1.0)
        release.set()
        self.assertTrue(sender.close(timeout=5))
        self.assertEqual(len(sent), 1)

    def test_queue_full_drops_and_counts(self):
        release = threading.Event()
        sender = ds.QueuedSender(
            lambda e: release.wait(timeout=5), maxsize=1)
        results = [sender({"n": i}) for i in range(5)]
        self.assertIn(False, results)
        self.assertGreater(sender.dropped, 0)
        release.set()
        sender.close(timeout=5)


class ResponseJudgementTest(unittest.TestCase):
    def _sender(self, responses):
        calls = []

        class Proc:
            def __init__(self, rc, stdout):
                self.returncode = rc
                self.stdout = stdout
                self.stderr = b""

        def runner(argv, input, capture_output, timeout):
            calls.append(json.loads(input))
            rc, stdout = responses[min(len(calls) - 1,
                                        len(responses) - 1)]
            return Proc(rc, stdout)

        return ds.make_ssh_sender({"send_retries": 3},
                                  runner=runner,
                                  sleep=lambda _: None), calls

    def test_refusal_json_not_retried(self):
        send, calls = self._sender(
            [(0, b'{"ok": false, "error": "cooldown"}')])
        self.assertFalse(send({"report_id": "evt-1"}))
        self.assertEqual(len(calls), 1)

    def test_duplicate_of_accepted_counts_as_delivered(self):
        send, calls = self._sender(
            [(0, b'{"ok": true, "result": "duplicate",'
                 b' "duplicate": true, "original_ok": true}')])
        self.assertTrue(send({"report_id": "evt-1"}))
        self.assertEqual(len(calls), 1)

    def test_duplicate_of_refused_is_not_success(self):
        # R66: a resend of a refused report must not become success.
        send, calls = self._sender(
            [(0, b'{"ok": false, "result": "duplicate",'
                 b' "duplicate": true, "original_ok": false,'
                 b' "accepted": []}')])
        self.assertFalse(send({"report_id": "evt-1"}))
        self.assertEqual(len(calls), 1)  # definitive: no retry

    def test_retryable_response_retried_same_id(self):
        send, calls = self._sender(
            [(0, b'{"ok": false, "retryable": true,'
                 b' "error": "state save failed"}'),
             (0, b'{"ok": true, "result": "banned"}')])
        self.assertTrue(send({"report_id": "evt-1"}))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["report_id"],
                         calls[1]["report_id"])

    def test_garbage_response_retried_with_same_report_id(self):
        send, calls = self._sender(
            [(0, b"not json"),
             (0, b'{"ok": true, "result": "banned"}')])
        self.assertTrue(send({"report_id": "evt-1"}))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["report_id"],
                         calls[1]["report_id"])


class RunEofTest(unittest.TestCase):
    def test_eof_is_error_for_subscription(self):
        sensor = ds.DecoySensor(send=lambda e: None,
                                audit=lambda r: None)
        with tempfile.TemporaryFile("w+") as stream:
            with self.assertRaises(RuntimeError):
                ds.run(sensor, stream, heartbeat_path=None)

    def test_eof_ok_for_file(self):
        sent = []
        sensor = ds.DecoySensor(send=sent.append,
                                audit=lambda r: None)
        with tempfile.TemporaryFile("w+") as stream:
            stream.write(line() + "\n")
            stream.seek(0)
            ds.run(sensor, stream, heartbeat_path=None,
                   eof_is_error=False)
        self.assertEqual(len(sent), 1)


class EvidencePortCapTest(unittest.TestCase):
    def test_many_record_ports_still_report_ban_port(self):
        sent = []
        # scan escalation off: this test is about the evidence cap
        sensor = ds.DecoySensor(
            config={"scan_distinct_ports": 1000},
            send=sent.append, clock=lambda: 1000.0,
            audit=lambda r: None)
        for port in range(10000, 10064):  # 64 record ports first
            sensor.handle_line(line(dport=port))
        ev = sensor.handle_line(line(dport=22))
        self.assertIsNotNone(ev)
        evidence = ev["evidence"]
        self.assertLessEqual(len(evidence["destination_ports"]), 64)
        self.assertIn(22, evidence["destination_ports"])
        self.assertEqual(evidence["distinct_ports"],
                         len(evidence["destination_ports"]))
        self.assertEqual(evidence["ports_truncated"], 1)
        self.assertTrue(set(evidence["record_ports"])
                        <= set(evidence["destination_ports"]))


class PipeReadTest(unittest.TestCase):
    def test_batched_lines_all_processed_without_more_input(self):
        # R63: multiple lines in one write, writer stays open, no
        # further input: every line must be handled promptly.
        sent = []
        sensor = ds.DecoySensor(send=sent.append,
                                audit=lambda r: None)
        read_fd, write_fd = os.pipe()
        stream = os.fdopen(read_fd, "rb")
        errors = []

        def consume():
            try:
                ds.run(sensor, stream, heartbeat_path=None)
            except RuntimeError:
                pass
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=consume, daemon=True)
        thread.start()
        payload = (line(dport=22) + "\n"
                   + line(src="192.168.200.101", dport=23) + "\n"
                   + line(src="192.168.200.102", dport=445))
        os.write(write_fd, payload.encode())  # last line partial
        deadline = time.time() + 5
        while len(sent) < 2 and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(len(sent), 2, errors)
        os.write(write_fd, b"\n")  # complete the split line
        deadline = time.time() + 5
        while len(sent) < 3 and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(len(sent), 3, errors)
        os.close(write_fd)  # EOF -> RuntimeError in thread
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        stream.close()


class InstallSensorsTest(unittest.TestCase):
    def _run_install(self, sensors, fail_disable=False,
                     expect_rc=0, fail_cat=False, fail_reload=False,
                     unrunnable=False, return_proc=False):
        tmp = tempfile.mkdtemp()
        home = os.path.join(tmp, "home")
        unit_dir = os.path.join(tmp, "units")
        bin_dir = os.path.join(tmp, "bin")
        for d in (home, unit_dir, bin_dir):
            os.makedirs(d)
        cfg_dir = os.path.join(home, ".config", "drift2alert")
        os.makedirs(cfg_dir)
        with open(os.path.join(cfg_dir, "config.json"), "w") as f:
            json.dump({"enabled_sensors": sensors}, f)
        log = os.path.join(tmp, "systemctl.log")
        fake = os.path.join(bin_dir, "systemctl")
        with open(fake, "w") as f:
            f.write('#!/bin/sh\necho "$@" >> "%s"\n' % log)
            if fail_disable:
                f.write('case "$1" in disable) exit 1;; esac\n')
            if fail_cat:
                # R72 reproduction: error text contains
                # "not found" but is not a missing unit.
                f.write('case "$1" in cat) '
                        'echo "sudo: systemctl: command not found" '
                        '>&2; exit 1;; esac\n')
            if fail_reload:
                f.write('case "$1" in daemon-reload) '
                        'echo "Failed to connect to bus" >&2; '
                        'exit 1;; esac\n')
            if unrunnable:
                f.write('echo "sudo: systemctl: command not found" '
                        '>&2\nexit 127\n')
        os.chmod(fake, 0o755)
        env = dict(os.environ, HOME=home,
                   DRIFT2ALERT_UNIT_DIR=unit_dir,
                   PATH=bin_dir + ":" + os.environ["PATH"])
        repo = os.path.join(os.path.dirname(__file__), "..")
        proc = subprocess.run(["sh", "install.sh"], cwd=repo,
                              env=env, capture_output=True,
                              text=True, timeout=60)
        self.assertEqual(proc.returncode, expect_rc,
                         proc.stdout + proc.stderr)
        with open(log) as f:
            log_text = f.read()
        if return_proc:
            return log_text, proc
        return log_text

    def test_portscan_only_disables_dns_timers(self):
        log = self._run_install(["portscan"])
        self.assertIn("enable --now drift2alert-decoy.service", log)
        self.assertIn("disable --now drift2alert.timer", log)
        self.assertNotIn("enable --now drift2alert.timer", log)

    def test_dns_only_disables_decoy(self):
        log = self._run_install(["dns"])
        self.assertIn("enable --now drift2alert.timer", log)
        self.assertIn(
            "disable --now drift2alert-decoy.service", log)
        self.assertNotIn(
            "enable --now drift2alert-decoy.service", log)

    def test_disable_failure_fails_install(self):
        # R67: a unit that cannot be stopped/disabled must not be
        # reported as a successful install.
        self._run_install(["portscan"], fail_disable=True,
                          expect_rc=1)

    def test_cat_failure_fails_install(self):
        # R70/R72: systemctl cat failure alone (daemon-reload OK)
        # is not proof the unit is absent, even when the error
        # text contains "not found"; install must not succeed
        # or claim the timers were stopped/disabled.
        log, proc = self._run_install(
            ["portscan"], fail_cat=True, expect_rc=1,
            return_proc=True)
        self.assertNotIn("disable --now", log)
        self.assertNotIn("timers stopped/disabled", proc.stdout)

    def test_daemon_reload_failure_fails_install(self):
        # R72: daemon-reload failure alone must fail the install.
        self._run_install(["portscan"], fail_reload=True,
                          expect_rc=1)

    def test_systemctl_unrunnable_fails_install(self):
        # R72: systemctl itself cannot run (command not found);
        # unit state cannot be verified, so no success report.
        log, proc = self._run_install(
            ["portscan"], unrunnable=True, expect_rc=1,
            return_proc=True)
        self.assertNotIn("timers stopped/disabled", proc.stdout)

    def test_both_enabled(self):
        log = self._run_install(["dns", "portscan"])
        self.assertIn("enable --now drift2alert.timer", log)
        self.assertIn("enable --now drift2alert-decoy.service", log)


class DnsEntrypointGuardTest(unittest.TestCase):
    """R67: fastlane/intel respect enabled_sensors on direct run."""

    def test_fastlane_and_intel_skip_when_dns_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "config.json")
            with open(cfg, "w") as f:
                json.dump({"enabled_sensors": ["portscan"]}, f)
            env = dict(os.environ, DRIFT2ALERT_CONFIG=cfg)
            repo = os.path.join(os.path.dirname(__file__), "..")
            for script in ("fastlane.py", "intel_fetch.py"):
                proc = subprocess.run(
                    [sys.executable, script], cwd=repo, env=env,
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("dns sensor disabled", proc.stderr)


if __name__ == "__main__":
    unittest.main()
