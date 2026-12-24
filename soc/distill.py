"""Prepare reduced, coarsened cases for review before committing them."""

from __future__ import annotations

from pathlib import Path

from .output import dump
from .policy import SECOND, Policy, make_case, passes_case, read_json


def distill(case: dict, baseline: Policy, candidate: Policy) -> tuple[dict, int]:
    """Preserve the paired outcome. Never silently fall back to the private history."""

    def reproduces(sample: dict) -> bool:
        return passes_case(baseline, sample) and not passes_case(candidate, sample)

    if not reproduces(case):
        raise ValueError("case must pass the baseline and fail the candidate")

    def reduce_rows(rows: list) -> list:
        # First test contiguous chunks, then individual failures. Bound work for long histories.
        width, checks = max(1, len(rows) // 2), 0
        while width and checks < 256:
            start = 0
            while start < len(rows) and checks < 256:
                proposal = rows[:start] + rows[start + width :]
                checks += 1
                if proposal and reproduces(make_case(proposal)):
                    rows = proposal
                else:
                    start += width
            width //= 2
        return rows

    reduced = reduce_rows(case["failures"])
    for seconds in (60, 30, 10, 5, 1):
        unit = seconds * SECOND
        # Round away from success, preserving a strict chronological order.
        newer, rounded = 0, []
        for age, method in reversed(reduced):
            older = max(newer + unit, ((age + unit - 1) // unit) * unit)
            rounded.append([older, method])
            newer = older
        rounded.reverse()
        if newer <= 10**18 and reproduces(make_case(rounded)):
            result = make_case(reduce_rows(rounded))
            if result != case and reproduces(result):
                return result, seconds
    raise ValueError("no changed whole-second case preserves both outcomes. Keep this case local")


def export(paths: list[Path], baseline: Policy, candidate: Policy, out: Path) -> int:
    """Validate all inputs before publishing any reduced cases to a new directory."""
    results = [distill(read_json(path), baseline, candidate) for path in paths]
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for index, (case, unit) in enumerate(results, 1):
        name = f"pattern-{index:03d}.case.json"
        with (out / name).open("x", encoding="utf-8") as file:
            file.write(dump(case))
        print(f"{name} · {len(case['failures'])} failures · {unit}s grid · both decisions verified")
    print("Review methods and relative timings before sharing. Keep original cases private.")
    return 0
