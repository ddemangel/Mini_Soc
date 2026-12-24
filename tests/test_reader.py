import io
import json
import unittest
from datetime import datetime, timedelta, timezone

from soc.engine import analyse, parse
from soc.reader import MAX_LINE, offset, read_line, records

PREFIX = "2026-03-01T10:00:00Z Edge sshd-session[14]: "
LOGIN = "Accepted publickey for alice from 2001:db8::3 port 30100 ssh2: ED25519 local"
FAIL = "Failed password for alice from 2001:db8::3 port 30100 ssh2"


class ReaderTests(unittest.TestCase):
    def test_journal_and_iso_represent_same_time(self):
        stamp = datetime(2026, 3, 1, 10, tzinfo=timezone.utc)
        record = {
            "__REALTIME_TIMESTAMP": str(int(stamp.timestamp()) * 1_000_000),
            "_HOSTNAME": "edge",
            "_COMM": "sshd-session",
            "MESSAGE": LOGIN,
        }
        self.assertEqual(read_line(PREFIX + LOGIN, 2026), read_line(json.dumps(record), 2000))

    def test_short_date_offset_and_locale_independence(self):
        event = read_line("Mar  1 11:00:00 EDGE sshd[1]: " + LOGIN, 2026, offset("+01:00"))
        self.assertEqual(event.time, read_line(PREFIX + LOGIN, 2026).time)
        self.assertTrue(event.assumed_zone and event.assumed_year)
        self.assertEqual(event.host, "edge")

    def test_explicit_zone_overrides_default(self):
        explicit = PREFIX.replace("10:00:00Z", "03:00:00-07:00")
        self.assertEqual(
            read_line(explicit + FAIL, 2001, offset("+04:00")).time,
            read_line(PREFIX + FAIL, 2001).time,
        )

    def test_mapped_ipv4_and_pam(self):
        line = LOGIN.replace("2001:db8::3", "::ffff:192.0.2.1").replace(
            "publickey", "keyboard-interactive/pam"
        )
        value = read_line(PREFIX + line, 2001)
        self.assertEqual((value.ip, value.method), ("192.0.2.1", "keyboard-interactive"))

    def test_bad_values_and_unrelated_ignored(self):
        lines = [
            "",
            "system boot",
            "{}",
            "{bad json",
            "Dec  1 00:00:00 host cron: OK",
            PREFIX + "session closed",
            PREFIX + LOGIN.replace("30100", "0"),
            PREFIX + LOGIN.replace("2001:db8::3", "invalid"),
            PREFIX + FAIL.replace("ssh2", "extra"),
            PREFIX.replace("03-01", "02-30") + FAIL,
            PREFIX + FAIL.replace("2001:db8::3", "fe80::1%25"),
            PREFIX + "Accepted password for invalid user x from 192.0.2.1 port 50000",
        ]
        self.assertEqual(list(parse(lines, 2026)), [])

    def test_zone_validation(self):
        self.assertEqual(offset("-0430").utcoffset(None), -timedelta(hours=4, minutes=30))
        for zone in ("x", "+0163", "+25:00", "01:40", "GMT"):
            with self.subTest(zone=zone), self.assertRaises(ValueError):
                offset(zone)

    def test_untrusted_web_query_not_retained(self):
        line = '198.51.100.10 - - [07/Nov/2026:12:34:10 -0530] "GET /.env?token=private HTTP/1.1" 404 10'
        value = read_line(line, 2001)
        self.assertEqual(value.detail, "/.env")
        self.assertEqual(value.time.utcoffset(), timedelta(hours=-5, minutes=-30))
        self.assertIsNone(read_line(line.replace("/.env", "/news"), 2026))

    def test_oversize_records_do_not_split_into_new_events(self):
        file = io.BytesIO(b"x" * (MAX_LINE * 3) + b"\nOK\n" + b"x" * MAX_LINE)
        rows = list(records(file))
        self.assertEqual(rows[:2], [None, b"OK\n"])
        self.assertEqual(len(rows[2]), MAX_LINE)

    def test_scan_does_not_merge_hosts(self):
        events = parse([PREFIX + FAIL] * 4 + [PREFIX.replace("Edge", "other") + FAIL], 2026)
        self.assertEqual(analyse(events), [])

    def test_scan_other_account_is_not_high_severity(self):
        events = parse([PREFIX + FAIL] * 5 + [PREFIX + LOGIN.replace("alice", "bob")], 2026)
        self.assertEqual(analyse(events)[0].severity, 2)

    def test_scan_ignores_invalid_accounts_in_identity_match(self):
        bad = PREFIX + FAIL.replace("alice", "invalid user alice")
        self.assertEqual(analyse(parse([bad] * 5 + [PREFIX + LOGIN], 2026))[0].severity, 2)

    def test_scan_expires_and_validates_window(self):
        later = PREFIX.replace("10:00", "10:10")
        self.assertEqual(analyse(parse([PREFIX + FAIL] * 4 + [later + FAIL], 2026)), [])
        with self.assertRaises(ValueError):
            analyse([], threshold=0)
