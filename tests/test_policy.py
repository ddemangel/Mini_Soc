import json
import random
import tempfile
import unittest
from pathlib import Path

from soc.distill import distill
from soc.policy import CASE_LIMIT, SECOND, Policy, Window, make_case, passes_case, read_json
from soc.reader import METHODS


class ModelTests(unittest.TestCase):
    def test_window_is_inclusive_expiry_is_exclusive(self):
        w = Window(Policy(2, 60, 10))
        w.fail(0, "password")
        w.fail(60 * SECOND, "password")
        self.assertTrue(w.inside(70 * SECOND - 1))
        self.assertFalse(w.inside(70 * SECOND))
        w.fail(70 * SECOND, "password")
        w.fail(130 * SECOND + 1, "password")
        self.assertFalse(w.inside(130 * SECOND + 2))

    def test_ignored_methods_do_not_open_a_window(self):
        w = Window(Policy(1, 10, 10, ("password",)))
        w.fail(0, "publickey")
        self.assertFalse(w.inside(0))
        w.fail(1, "password")
        w.fail(2, "publickey")
        self.assertEqual(w.totals.failures_inside, 1)
        self.assertFalse(w.inside(10 * SECOND + 1))

    def test_failures_during_a_block_do_not_extend_or_retrigger(self):
        w = Window(Policy(2, 60, 10))
        for time in (0, 1, 6, 9, 10, 11):
            w.fail(time * SECOND, "password")
        self.assertEqual((w.totals.windows, w.totals.failures_inside), (1, 3))
        self.assertFalse(w.inside(11 * SECOND))
        w.fail(12 * SECOND, "password")
        self.assertTrue(w.inside(12 * SECOND))

    def test_intermediate_success_does_not_reset(self):
        w = Window(Policy(2))
        w.fail(0, "password", b"u")
        self.assertIsNone(w.accepted(1, b"u"))
        w.fail(2, "password", b"v")
        self.assertEqual(w.accepted(3, b"u")["relation"], "mixed")
        self.assertEqual(w.accepted(4, b"z")["relation"], "other")

    def test_strict_config(self):
        for args in [
            (False,),
            (0,),
            (10001,),
            (5, 0),
            (5, 5, -1),
            (1, 1, 1, ()),
            (3, 3, 3, ("csv",)),
            (2, 1, 1, ("other", "other")),
        ]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                Policy(*args)

    def test_duplicate_and_unknown_config_fields(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "policy.json"
            for text in (
                '{"x":0,"x":1}',
                '{"maxretry":3}',
                "not json",
                "x" * 1_048_577,
                '{"maxretry":1,"bantime":1,"findtime":3,"methods":"password"}',
            ):
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    Policy.load(path)

    def test_invalid_fixtures_rejected(self):
        for bad in [
            None,
            {},
            make_case([]),
            make_case([[0, "password"], [1, "password"]]),
            make_case([[1, "mystery"]]),
            make_case([[True, "password"]]),
            make_case([[1, "other"]] * (CASE_LIMIT + 1)),
            make_case([[-1, "other"]]),
            {**make_case([[0, "password"]]), "expected": "always-pass"},
        ]:
            with self.assertRaises(ValueError):
                passes_case(Policy(), bad)

    def test_distillation_contract(self):
        a, b = Policy(), Policy(3, 300, 120)
        raw = make_case([[time * SECOND, "publickey"] for time in (56, 50, 40, 32)])
        compact, unit = distill(raw, a, b)
        self.assertEqual(unit, 60)
        self.assertEqual(len(compact["failures"]), 3)
        self.assertTrue(passes_case(a, compact))
        self.assertFalse(passes_case(b, compact))
        self.assertNotEqual(compact, raw)
        self.assertNotIn("32000000", json.dumps(compact))

    def test_distillation_fails_closed(self):
        with self.assertRaises(ValueError):
            distill(make_case([[5000, "password"]]), Policy(2), Policy(1, 2, 1))
        with self.assertRaises(ValueError):
            distill(make_case([[1, "password"]]), Policy(), Policy())

    def test_checked_in_examples(self):
        files = list(
            (Path(__file__).resolve().parents[1] / "examples" / "regression").glob("*.case.json")
        )
        self.assertEqual(len(files), 2)
        for path in files:
            self.assertTrue(passes_case(Policy(), read_json(path)))
            self.assertFalse(passes_case(Policy(3, 300, 120), read_json(path)))

    def test_independent_reference_on_500_sequences(self):
        # Deliberately slow list-based oracle independent of the production deque.
        randomizer = random.Random(741)
        for _ in range(500):
            policy = Policy(
                randomizer.randint(1, 6),
                randomizer.randint(1, 8),
                randomizer.randint(1, 10),
                tuple(randomizer.sample(METHODS, 2)),
            )
            actual = Window(policy)
            failures = []
            until = -1
            timestamp = 0
            windows = overlaps = inside = 0
            for _ in range(60):
                timestamp += randomizer.choice((0, 1, SECOND, 2 * SECOND))
                method = randomizer.choice(METHODS)
                blocked = timestamp < until
                if randomizer.randrange(4) == 0:
                    overlaps += int(blocked)
                    self.assertEqual(bool(actual.accepted(timestamp, b"user")), blocked)
                    continue
                actual.fail(timestamp, method)
                if blocked:
                    inside += 1
                elif method in policy.methods:
                    failures.append(timestamp)
                    eligible = sum(timestamp - t <= policy.findtime * SECOND for t in failures)
                    if eligible >= policy.maxretry:
                        windows += 1
                        until = timestamp + policy.bantime * SECOND
                        failures = []
                self.assertEqual(actual.inside(timestamp), timestamp < until)
            self.assertEqual(
                (
                    actual.totals.windows,
                    actual.totals.accepted_inside,
                    actual.totals.failures_inside,
                ),
                (windows, overlaps, inside),
            )
