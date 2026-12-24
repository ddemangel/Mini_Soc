"""One model for log comparisons and portable regression tests."""

from __future__ import annotations

import json
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .reader import METHODS

SECOND = 1_000_000
CASE_LIMIT = 2048
CASE_FORMAT = "minisoc.case.v1"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key in JSON")
        obj[key] = value
    return obj


def read_json(path: Path) -> Any:
    with path.open("rb") as file:
        raw = file.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError("JSON file exceeds 1 MiB")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("invalid UTF-8 JSON") from error


def exact_keys(obj: Any, keys: set[str]) -> None:
    if not isinstance(obj, dict) or set(obj) != keys:
        raise ValueError(f"expected exactly these JSON keys: {', '.join(sorted(keys))}")


def integer(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"expected integer between {low} and {high}")
    return value


@dataclass(frozen=True)
class Policy:
    maxretry: int = 5
    findtime: int = 300
    bantime: int = 600
    methods: tuple[str, ...] = METHODS

    def __post_init__(self) -> None:
        integer(self.maxretry, 1, 10_000)
        integer(self.findtime, 1, 31_536_000)
        integer(self.bantime, 1, 31_536_000)
        if (
            not self.methods
            or any(m not in METHODS for m in self.methods)
            or len(set(self.methods)) != len(self.methods)
        ):
            raise ValueError("methods must be a non-empty, unique subset of " + ", ".join(METHODS))

    @classmethod
    def load(cls, path: Path) -> Policy:
        obj = read_json(path)
        exact_keys(obj, set(asdict(cls())))
        if not isinstance(obj["methods"], list):
            raise ValueError("methods must be a JSON array")
        return cls(obj["maxretry"], obj["findtime"], obj["bantime"], tuple(obj["methods"]))


@dataclass
class Totals:
    windows: int = 0
    failures_inside: int = 0
    accepted_inside: int = 0


class Window:
    """One host/source pair. Events must arrive in time and input order."""

    def __init__(self, policy: Policy, totals: Totals | None = None):
        self.policy = policy
        self.totals = totals if totals is not None else Totals()
        self.pending: deque[tuple[int, bytes | None]] = deque()
        self.start: int | None = None
        self.trigger_id: int | None = None
        self.accounts: set[bytes | None] = set()

    def inside(self, at: int) -> bool:
        return self.start is not None and at < self.start + self.policy.bantime * SECOND

    def fail(
        self, at: int, method: str, account: bytes | None = None, event_id: int | None = None
    ) -> None:
        if self.inside(at):
            self.totals.failures_inside += 1
            return
        if method not in self.policy.methods:
            return
        cutoff = at - self.policy.findtime * SECOND
        while self.pending and self.pending[0][0] < cutoff:
            self.pending.popleft()
        self.pending.append((at, account))
        if len(self.pending) >= self.policy.maxretry:
            self.start = at
            self.trigger_id = event_id
            self.accounts = {user for _, user in self.pending}
            self.totals.windows += 1
            self.pending.clear()

    def accepted(self, at: int, account: bytes) -> dict | None:
        if self.start is None or not self.inside(at):
            return None
        self.totals.accepted_inside += 1
        relation = "other"
        if account in self.accounts:
            relation = "same" if len(self.accounts) == 1 else "mixed"
        return {"trigger_ago_us": at - self.start, "relation": relation, "trigger": self.trigger_id}


def make_case(failures: list[list]) -> dict:
    """The accepted event is time zero. Earlier successes never mutate this model."""
    return {"schema": CASE_FORMAT, "failures": failures, "expected": "outside"}


def passes_case(policy: Policy, case: Any) -> bool:
    exact_keys(case, {"schema", "failures", "expected"})
    if case["schema"] != CASE_FORMAT or case["expected"] != "outside":
        raise ValueError("unsupported case schema or expectation")
    failures = case["failures"]
    if not isinstance(failures, list) or not 1 <= len(failures) <= CASE_LIMIT:
        raise ValueError(f"expected 1 to {CASE_LIMIT} failures")
    window = Window(policy)
    previous = 10**18
    for pair in failures:
        if not isinstance(pair, list) or len(pair) != 2 or pair[1] not in METHODS:
            raise ValueError("expected [microseconds_before_success, method]")
        age = integer(pair[0], 0, previous)
        previous = age
        window.fail(-age, pair[1])
    return not window.inside(0)
