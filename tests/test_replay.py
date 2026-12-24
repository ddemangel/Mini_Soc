import gzip
import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from soc.__main__ import EXAMPLES
from soc.output import html, write_review
from soc.policy import CASE_LIMIT, Policy, passes_case
from soc.reader import MAX_LINE, UTC
from soc.replay import SAMPLE, Options, accounts, compare

A, B = Policy(), Policy(3, 300, 120)


def event(second, user="tenant-secret", outcome="Failed", host="secret-host", ip="192.0.2.33"):
    return (
        f"2026-03-08T11:00:{second:02d}+00:00 {host} sshd[1]: {outcome} password "
        f"for {user} from {ip} port 30100 ssh2\n"
    )


def example():
    return [event(i) for i in range(3)] + [event(5, outcome="Accepted")]


class ReplayTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def store(self, lines, name="tenant-name.log"):
        path = self.root / name
        path.write_text("".join(lines), encoding="utf-8")
        return str(path)

    def test_equal_totals_can_hide_a_change(self):
        data, cases, _ = compare(
            [str(EXAMPLES / "ssh.txt")],
            A,
            B,
            Options(protected=frozenset(["deploy"]), gate="protected"),
        )
        self.assertEqual(data["changes"], {"new": 2, "released": 2, "both": 1, "clear": 13})
        self.assertEqual(data["protected"]["new"], 1)
        self.assertEqual(data["baseline"]["accepted_inside"], 3)
        self.assertEqual(data["candidate"]["accepted_inside"], 3)
        self.assertEqual(data["candidate"]["failures_inside"], 21)
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(len(cases), 2)
        for fixture in cases.values():
            self.assertTrue(passes_case(A, fixture))
            self.assertFalse(passes_case(B, fixture))

    def test_unordered_gzip_and_rotations(self):
        lines = example()
        archive = self.root / "rotation.gz"
        archive.write_bytes(gzip.compress((lines[3] + lines[0]).encode()))
        paths = [str(archive), self.store([lines[2], lines[1]])]
        data, cases, refs = compare(paths, A, B)
        self.assertEqual(data["changes"]["new"], 1)
        self.assertEqual(refs["E0001"], (1, 1))
        self.assertEqual(len(cases), 1)
        self.assertEqual(data["examples"][0]["b"]["relation"], "same")

    def test_reproducible_despite_random_scratch_keys(self):
        paths = [str(EXAMPLES / "ssh.txt")]
        self.assertEqual(compare(paths, A, B), compare(paths, A, B))

    def test_separate_domains_and_normalization(self):
        rows = example()[:3] + [
            event(4, outcome="Accepted", host="alt"),
            event(5, outcome="Accepted", ip="192.0.2.77"),
            event(6, outcome="Accepted", ip="::ffff:192.0.2.33"),
        ]
        data, _, _ = compare([self.store(rows)], A, B)
        self.assertEqual(data["input"]["streams"], 3)
        self.assertEqual(data["changes"]["new"], 1)
        self.assertEqual(data["changes"]["clear"], 2)

    def test_exclude_loopback_and_cidr(self):
        rows = example() + [
            event(8, ip=ip) for ip in ("127.0.0.2", "::1", "::ffff:127.0.0.1", "2001:db8::1")
        ]
        settings = Options(exclude=(ipaddress.ip_network("2001:db8::/32"),))
        data, _, _ = compare([self.store(rows)], A, B, settings)
        self.assertEqual(data["input"]["excluded"], 4)
        self.assertEqual(data["input"]["streams"], 1)

    def test_empty_duplicate_and_unusable_inputs(self):
        for lines in ([], ["hello"], [event(1, ip="::1")]):
            with self.assertRaises(ValueError):
                compare([self.store(lines)], A, B)
        one = self.store(example())
        with self.assertRaises(ValueError):
            compare([one, one], A, B)
        with self.assertRaises(ValueError):
            compare([one], A, B, Options(gate="protected"))

    def test_invalid_protection_inputs(self):
        for raw in ("[]", '[""]', '["a","a"]', '[" user"]', "{}", "[true]"):
            with self.assertRaises(ValueError):
                accounts(Path(self.store([raw])))

    def test_unusable_ssh_sources_and_bad_lines_prevent_green_gate(self):
        inputs = [
            self.store(example() + ["broken\n", "x" * MAX_LINE + "\n", event(6, ip="bad")]),
            self.store(["unrelated"], "empty.log"),
        ]
        data, _, _ = compare(inputs, A, A, Options(gate="new"))
        self.assertEqual(data["exit_code"], 3)
        self.assertEqual(set(data["warnings"]), {"rejected", "oversize", "empty_inputs"})
        self.assertEqual(data["input"]["unrelated"], 2)

    def test_failure_at_same_instant_marks_uncertainty_in_both_orders(self):
        for last in (
            [event(3), event(3, outcome="Accepted")],
            [event(3, outcome="Accepted"), event(3)],
        ):
            data, cases, _ = compare([self.store(example()[:3] + last)], A, B, Options(gate="new"))
            self.assertEqual(data["input"]["tied_accepts"], 1)
            self.assertEqual(cases, {})
            self.assertEqual(data["exit_code"], 3)

    def test_short_dates_require_explicit_year_and_zone_for_a_gate(self):
        path = self.store(["Mar  8 11:00:" + line[17:19] + " " + line[26:] for line in example()])
        data, _, _ = compare([path], A, B, Options(gate="new"))
        self.assertEqual(data["exit_code"], 3)
        self.assertEqual(data["warnings"], ["implicit_year", "implicit_zone"])
        data, _, _ = compare([path], A, B, Options(year=2026, zone=UTC, gate="new"))
        self.assertEqual(data["exit_code"], 1)

    def test_coverage_of_protected_account_required(self):
        protected = Options(gate="protected", protected=frozenset(["deployment"]))
        data, _, _ = compare([self.store(example())], A, B, protected)
        self.assertEqual(data["exit_code"], 3)
        data, _, _ = compare(
            [
                self.store(
                    example() + [event(20, user="deployment", outcome="Accepted", host="second")]
                )
            ],
            A,
            B,
            protected,
        )
        self.assertEqual(data["exit_code"], 0)
        self.assertEqual(data["changes"]["new"], 1)

    def test_missing_outcomes_are_reported(self):
        for lines, key in [(example()[:3], "no_accepts"), (example()[3:], "no_failures")]:
            data, _, _ = compare([self.store(lines)], A, B, Options(gate="new"))
            self.assertEqual(data["warnings"], [key])
            self.assertEqual(data["exit_code"], 3)

    def test_sampling_never_hides_counts_or_protected_events(self):
        rows = example()[:3] + [event(4, outcome="Accepted") for _ in range(SAMPLE + 9)]
        rows.append(event(5, user="priority", outcome="Accepted"))
        data, cases, _ = compare(
            [self.store(rows)], A, B, Options(protected=frozenset(["priority"]), gate="protected")
        )
        self.assertEqual(data["changes"]["new"], SAMPLE + 10)
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(len(cases), SAMPLE)
        self.assertTrue(data["examples"][0]["protected"])

    def test_long_history_is_not_exported_as_if_complete(self):
        path = self.store([event(0)] * (CASE_LIMIT + 1) + [event(1, outcome="Accepted")])
        data, cases, _ = compare([path], Policy(5000), B)
        self.assertTrue(data["examples"][0]["truncated"])
        self.assertEqual(data["changes"]["new"], 1)
        self.assertFalse(cases)

    def test_no_direct_identifiers_or_network_in_outputs(self):
        rows = example()[:3] + [event(3, user="</script><img src=x>"), example()[-1]]
        with patch("socket.socket", side_effect=AssertionError("network call")):
            data, cases, _ = compare([self.store(rows)], A, B)
            out = self.root / "review"
            write_review(out, data, cases, "fr")
        files = [x for x in out.rglob("*") if x.is_file()]
        self.assertEqual(len(files), 4)
        for path in files:
            text = path.read_text(encoding="utf-8")
            for marker in (
                "secret-host",
                "tenant-secret",
                "192.0.2.33",
                "tenant-name.log",
                "2026-03-08",
                "<img src=x>",
                "11:00:",
                "30100",
                "https://",
            ):
                self.assertNotIn(marker, text)
        with self.assertRaises(FileExistsError):
            write_review(out, data, cases, "fr")

    def test_script_data_escaping(self):
        page = html({"marker": "</script><x>"}, {}, "en")
        self.assertNotIn("</script><x>", page)
        self.assertIn(r"\u003c/script\u003e", page)
        self.assertIn("connect-src 'none'", page)
        self.assertNotIn("@@", page)
