import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ActionTests(unittest.TestCase):
    def execute(self, policy, cases="examples/regression"):
        with tempfile.TemporaryDirectory() as work:
            summary = Path(work) / "summary.md"
            result = subprocess.run(
                [sys.executable, "-I", str(ROOT / "tools" / "guard_action.py")],
                cwd=work,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                env={
                    **os.environ,
                    "GITHUB_WORKSPACE": str(ROOT),
                    "REPLAY_POLICY": policy,
                    "REPLAY_CASES": cases,
                    "GITHUB_STEP_SUMMARY": str(summary),
                },
            )
            content = summary.read_text(encoding="utf-8") if summary.is_file() else ""
            return result.returncode, content

    def test_action_success_in_isolated_process(self):
        code, text = self.execute("soc/examples/revised.json")
        self.assertEqual(code, 0)
        self.assertIn("2/2", text)

    def test_action_regression(self):
        code, text = self.execute("soc/examples/candidate.json")
        self.assertEqual(code, 1)
        self.assertIn("0/2", text)

    def test_action_rejects_empty_and_outside_paths(self):
        for cases in (".github", "..", str(ROOT)):
            with self.subTest(cases=cases):
                self.assertEqual(self.execute("soc/examples/revised.json", cases), (2, ""))
