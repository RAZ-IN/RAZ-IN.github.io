"""Run with: python -m unittest"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import detect_failed_logins as detector

SAMPLES = Path(__file__).parent / "samples"
START = datetime(2026, 12, 28, 9, 0)
HEAD = "Dec 28 09:00:00 server sshd[1]: "


def fail(seconds, user="root", source="203.0.113.1"):
    return detector.LoginEvent(START + timedelta(seconds=seconds), source, user, False)


def login(seconds, user="root", source="203.0.113.1"):
    return detector.LoginEvent(START + timedelta(seconds=seconds), source, user, True)


def rules(events, **options):
    return [a.rule for a in detector.find_attacks(events, **options)]


def read_ssh(*messages):
    return detector.read_ssh_log([HEAD + m for m in messages], now=datetime(2026, 12, 30))


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = detector.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class RuleTests(unittest.TestCase):
    def test_four_failures_is_quiet_and_five_is_an_alert(self):
        self.assertEqual(rules([fail(i) for i in range(4)]), [])
        self.assertEqual(rules([fail(i) for i in range(5)]), ["BRUTE FORCE"])

    def test_slow_failures_are_not_grouped(self):
        self.assertEqual(rules([fail(i * 300) for i in range(20)]), [])

    def test_failures_from_different_addresses_are_not_grouped(self):
        self.assertEqual(rules([fail(i, source=f"192.0.2.{i}") for i in range(9)]), [])

    def test_many_usernames_is_a_spray(self):
        self.assertIn("PASSWORD SPRAY", rules([fail(i, user=f"user{i}") for i in range(5)]))

    def test_login_after_failures_is_first_and_high(self):
        alerts = detector.find_attacks([fail(i) for i in range(5)] + [login(10)])
        self.assertEqual((alerts[0].severity, alerts[0].rule), ("HIGH", "LOGIN AFTER FAILURES"))

    def test_one_typo_then_login_is_quiet(self):
        self.assertEqual(rules([fail(0), login(5)]), [])

    def test_login_long_after_failures_is_not_high(self):
        self.assertEqual(rules([fail(i) for i in range(5)] + [login(3600)]), ["BRUTE FORCE"])

    def test_events_can_be_out_of_order(self):
        events = [login(10)] + [fail(i) for i in reversed(range(5))]
        self.assertIn("LOGIN AFTER FAILURES", rules(events))

    def test_limits_can_be_changed(self):
        self.assertEqual(rules([fail(i) for i in range(3)], max_failures=3), ["BRUTE FORCE"])


class SshTests(unittest.TestCase):
    def test_failed_and_accepted(self):
        events = read_ssh(
            "Failed password for invalid user admin from 203.0.113.1 port 22 ssh2",
            "Accepted publickey for ben from 192.0.2.1 port 22 ssh2: ED25519 SHA256:abc",
        )
        self.assertEqual([(e.user, e.source, e.success) for e in events],
                         [("admin", "203.0.113.1", False), ("ben", "192.0.2.1", True)])

    def test_repeated_message_is_counted(self):
        line = "message repeated 3 times: [ Failed password for root from 203.0.113.1 port 22 ssh2]"
        self.assertEqual(len(read_ssh(line)), 3)

    def test_fake_address_in_username_is_not_trusted(self):
        events = read_ssh("Failed password for invalid user x from 192.0.2.1 port 22 ssh2"
                          " from 203.0.113.9 port 22 ssh2")
        self.assertEqual(events[0].source, "203.0.113.9")

    def test_failed_keys_are_ignored(self):
        self.assertEqual(read_ssh("Failed publickey for ben from 192.0.2.1 port 22 ssh2"), [])

    def test_december_log_read_in_january_gets_last_year(self):
        line = HEAD + "Failed password for root from 203.0.113.1 port 22 ssh2"
        events = detector.read_ssh_log([line], now=datetime(2027, 1, 5))
        self.assertEqual(events[0].time.year, 2026)


class WindowsTests(unittest.TestCase):
    HEADER = "TimeCreated,EventId,User,SourceIP"

    def test_services_and_computer_accounts_are_ignored(self):
        events = detector.read_windows_csv([
            self.HEADER,
            "2026-12-28T09:00:00,4624,SYSTEM,-",
            "2026-12-28T09:00:00,4624,PC1$,192.0.2.1",
            "2026-12-28T09:00:00,4625,ben,::ffff:192.0.2.2",
        ])
        self.assertEqual([(e.user, e.source) for e in events], [("ben", "192.0.2.2")])

    def test_missing_column_is_an_error(self):
        with self.assertRaises(detector.LogError):
            detector.read_windows_csv(["TimeCreated,User", "x,y"])


class CommandTests(unittest.TestCase):
    def test_linux_sample(self):
        code, out, _ = run(SAMPLES / "auth.log", "--json")
        found = {(a["rule"], a["source"]) for a in json.loads(out)}
        self.assertEqual(code, 1)
        self.assertEqual(found, {
            ("BRUTE FORCE", "203.0.113.45"),
            ("BRUTE FORCE", "198.51.100.23"),
            ("PASSWORD SPRAY", "198.51.100.23"),
            ("BRUTE FORCE", "203.0.113.99"),
            ("LOGIN AFTER FAILURES", "203.0.113.99"),
        })

    def test_windows_sample(self):
        code, out, _ = run(SAMPLES / "windows-logins.csv")
        self.assertEqual(code, 1)
        self.assertIn("BRUTE FORCE from 198.51.100.77", out)

    def test_unknown_or_missing_file_is_never_all_clear(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "notes.txt")
            Path(path).write_text("hello\n")
            self.assertEqual(run(path)[0], 2)
            self.assertEqual(run(os.path.join(folder, "missing.log"))[0], 2)

    def test_control_characters_are_removed_from_report(self):
        self.assertEqual(detector.safe("a\x1b[2Jb"), "a?[2Jb")


if __name__ == "__main__":
    unittest.main()
