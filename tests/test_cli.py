import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from demo import ssh, web
from soc.__main__ import EXAMPLES, main

BASE = str(EXAMPLES / "baseline.json")
CANDIDATE = str(EXAMPLES / "candidate.json")
REVISED = str(EXAMPLES / "revised.json")
DEMO = str(EXAMPLES / "ssh.txt")


class CommandTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.out = self.root / "output"

    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(buf):
            code = main([str(arg) for arg in args])
        self.message = buf.getvalue()
        return code

    def test_demo_guard_and_distill(self):
        self.assertEqual(self.run_cli("demo", "--lang", "fr", "--out", self.out), 0)
        self.assertIn('lang="fr"', (self.out / "report.html").read_text(encoding="utf-8"))
        self.assertIn("**2 newly affected**", (self.out / "summary.md").read_text(encoding="utf-8"))
        cases = sorted((self.out / "cases").glob("*.case.json"))
        self.assertEqual(len(cases), 2)
        self.assertEqual(self.run_cli("guard", "--policy", CANDIDATE, *cases), 1)
        self.assertEqual(self.run_cli("guard", "--policy", REVISED, *cases), 0)
        reduced = self.root / "patterns"
        self.assertEqual(
            self.run_cli(
                "distill", "--baseline", BASE, "--candidate", CANDIDATE, "--out", reduced, *cases
            ),
            0,
        )
        fixture_paths = sorted(reduced.glob("*.case.json"))
        self.assertEqual(len(fixture_paths), 2)
        self.assertEqual(self.run_cli("guard", "--policy", CANDIDATE, *fixture_paths), 1)
        self.assertEqual(self.run_cli("guard", "--policy", REVISED, *fixture_paths), 0)
        self.assertEqual(self.run_cli("demo", "--out", self.out), 2)
        self.assertIn("output exists", self.message)

    def test_locations_are_separate_from_output(self):
        code = self.run_cli(
            "compare",
            DEMO,
            "--baseline",
            BASE,
            "--candidate",
            CANDIDATE,
            "--out",
            self.out,
            "--locate",
            "--gate",
            "protected",
            "--protect-file",
            EXAMPLES / "protect.json",
        )
        self.assertEqual(code, 1)
        self.assertIn("E0004  input #1  line 4", self.message)
        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        self.assertNotIn("line", report["examples"][0])
        self.assertEqual(report["exit_code"], 1)

    def test_private_stdin(self):
        with patch("sys.stdin", io.TextIOWrapper(io.BytesIO(Path(DEMO).read_bytes()))):
            self.assertEqual(
                self.run_cli(
                    "compare", "-", "--candidate", REVISED, "--out", self.out, "--gate", "new"
                ),
                0,
            )

    def test_bad_input_returns_two(self):
        path = self.root / "invalid.gz"
        path.write_text("invalid", encoding="utf-8")
        for args in [
            ("compare", path, "--candidate", BASE),
            ("compare", DEMO, "--candidate", path),
            ("scan", path),
            ("scan", "--annee", "10000", DEMO),
            ("guard", "--policy", BASE, BASE),
            ("compare", DEMO, "--candidate", BASE, "--gate", "protected"),
            ("compare", self.root / "missing", "--candidate", BASE),
        ]:
            with self.subTest(args=args):
                self.assertEqual(self.run_cli(*args), 2)
                self.assertIn("Error", self.message)

    def test_scan_and_legacy_are_consistent(self):
        path = self.root / "auth.log"
        path.write_text("\n".join(ssh + web), encoding="utf-8")
        self.assertEqual(self.run_cli("scan", path, "--year", 2026), 1)
        reference = self.message
        for technique in ("T1110", "T1078", "T1595"):
            self.assertIn(technique, reference)
        self.assertEqual(self.run_cli(path, "--annee", 2026), 1)
        self.assertEqual(reference, self.message)
        path.write_text(ssh[0], encoding="utf-8")
        self.assertEqual(self.run_cli(path), 0)
        path.write_bytes(b"\xff\n")
        self.assertEqual(self.run_cli(path), 2)

    def test_scan_validation_never_writes_shell(self):
        path = self.root / "auth.log"
        path.write_text("\n".join(ssh), encoding="utf-8")
        old = Path.cwd()
        try:
            os.chdir(self.root)
            with patch("builtins.input", return_value="o") as ask:
                self.assertEqual(
                    self.run_cli(path, "--valider", "--autoriser", "203.0.113.0/24"), 1
                )
                ask.assert_not_called()
                self.assertEqual(self.run_cli(path, "--valider"), 1)
                ask.assert_called_once()
            self.assertFalse(Path("reponses.sh").exists())
            self.assertEqual(
                json.loads(Path("review.json").read_text(encoding="utf-8"))[0]["severity"], 3
            )
        finally:
            os.chdir(old)
