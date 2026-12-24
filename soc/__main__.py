"""CLI for policy replay, regression cases and the original local scan workflow."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sqlite3
import sys
import zlib
from datetime import datetime
from pathlib import Path

from . import __version__
from .distill import export
from .engine import analyse, parse
from .output import write_review
from .policy import Policy, passes_case, read_json
from .reader import UTC, offset, records, source
from .replay import Options, accounts, compare, excluded

EXAMPLES = Path(__file__).parent / "examples"


def response(ip: str, allowed: list) -> str | None:
    """Compatibility helper. Only suggest human checks, never shell commands."""
    if excluded(ip, allowed):
        return None
    return "Confirm the source and verify the session with the account owner."


def _scan(args: argparse.Namespace) -> int:
    events = []
    skipped = 0
    for path in args.logs:
        with source(path) as file:
            for raw in records(file):
                if raw is None:
                    skipped += 1
                    continue
                try:
                    line = raw.decode("utf-8")
                except UnicodeError:
                    skipped += 1
                    continue
                events.extend(
                    parse([line], args.year or datetime.now(UTC).year, args.offset or UTC)
                )
    if skipped:
        print(f"Oversize / non-UTF-8 lines skipped: {skipped}", file=sys.stderr)
    if not events:
        raise ValueError("no events recognized. Check input format")
    findings = analyse(events)
    reviews = []
    for inc in findings:
        print(f"[{('LOW', 'MEDIUM', 'HIGH')[inc.severity - 1]}] {ascii(inc.host)} {inc.ip}")
        for technique, proof in inc.findings.items():
            print(f"  {technique} · {proof}")
        advice = response(inc.ip, args.exclude) if inc.severity >= 2 else None
        if advice:
            print("  " + advice)
            if args.valider and input("  Add to review.json? [y/N] ").strip().lower() in ("y", "o"):
                reviews.append(
                    {
                        "host": inc.host,
                        "ip": inc.ip,
                        "severity": inc.severity,
                        "signals": list(inc.findings),
                    }
                )
    if reviews:
        with open(
            "review.json",
            "x",
            encoding="utf-8",
            opener=lambda path, flags: os.open(path, flags, 0o600),
        ) as file:
            json.dump(reviews, file, indent=2)
        print("Private local review saved to review.json")
    print(f"{len(events)} events · {len(findings)} findings")
    return int(bool(findings))


def _review(args: argparse.Namespace) -> int:
    if args.command == "demo":
        paths = [str(EXAMPLES / "ssh.txt")]
        baseline, candidate = [
            Policy.load(EXAMPLES / f"{name}.json") for name in ("baseline", "candidate")
        ]
        options = Options(protected=accounts(EXAMPLES / "protect.json"), demo=True)
    else:
        paths = args.logs
        baseline = Policy.load(args.baseline) if args.baseline else Policy()
        candidate = Policy.load(args.candidate)
        options = Options(
            args.year,
            args.offset,
            tuple(args.exclude),
            accounts(args.protect_file) if args.protect_file else frozenset(),
            args.gate,
        )
    if args.out.exists():
        raise ValueError("output exists. Choose a new --out directory")
    data, cases, locations = compare(paths, baseline, candidate, options)
    write_review(args.out, data, cases, args.lang)
    changes, protected = data["changes"], data["protected"]["new"]
    before, after = [data[k]["accepted_inside"] for k in ("baseline", "candidate")]
    print(f"MiniSOC Replay {__version__}" + (" · synthetic demo" if options.demo else ""))
    print(f"Accepted inside a simulated block: {before} -> {after}")
    print(
        f"New: {changes['new']} ({protected} protected) | Released: {changes['released']} | "
        f"Both: {changes['both']} | Neither: {changes['clear']}"
    )
    if data["warnings"]:
        print("Evidence warnings: " + ", ".join(data["warnings"]), file=sys.stderr)
    if getattr(args, "locate", False):
        for ref, (source_id, line) in locations.items():
            print(f"{ref}  input #{source_id}  line {line}")
    print(
        f"Cases: {len(cases)}/{changes['new']} | Gate: {options.gate} | Exit: {data['exit_code']}"
    )
    print("Report: " + ascii(str(args.out / "report.html")))
    return data["exit_code"]


def _guard(args: argparse.Namespace) -> int:
    policy = Policy.load(args.policy)
    failed = 0
    for path in args.cases:
        passed = passes_case(policy, read_json(path))
        failed += int(not passed)
        print(("PASS " if passed else "REVIEW ") + ascii(path.name))
    print(f"{len(args.cases) - failed}/{len(args.cases)} cases outside simulated blocks")
    return int(bool(failed))


def _log_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("logs", nargs="+", help="text logs, .gz or - for stdin")
    parser.add_argument("--year", "--annee", type=int, help="year for short syslog dates")
    parser.add_argument(
        "--offset", type=offset, help="naive dates: UTC or a fixed offset, e.g. +01:00"
    )
    parser.add_argument(
        "--exclude",
        "--autoriser",
        type=ipaddress.ip_network,
        action="append",
        default=[],
        metavar="CIDR",
        help="exclude from replay or scan review prompts",
    )


def _output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--out", type=Path, default=Path("review"), help="new report directory")
    parser.add_argument(
        "--lang", choices=("en", "fr"), default="en", help="initial report language"
    )


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="mini-soc", description="Offline SSH policy review")
    root.add_argument("--version", action="version", version=__version__)
    sub = root.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="run a synthetic policy comparison")
    _output_args(demo)
    review = sub.add_parser("compare", help="compare two policies against the same SSH events")
    _output_args(review)
    _log_args(review)
    review.add_argument("--baseline", type=Path, help="reference JSON (default: 5 / 300s / 600s)")
    review.add_argument("--candidate", type=Path, required=True, help="proposed policy JSON")
    review.add_argument("--protect-file", type=Path, help="private JSON list of critical accounts")
    review.add_argument(
        "--gate",
        choices=("off", "new", "protected"),
        default="off",
        help="fail a check on new overlaps or only protected new overlaps",
    )
    review.add_argument(
        "--locate", action="store_true", help="print file numbers and lines for examples"
    )
    guard = sub.add_parser("guard", help="check a policy against saved regression cases")
    guard.add_argument("--policy", type=Path, required=True)
    guard.add_argument("cases", type=Path, nargs="+")
    compact = sub.add_parser("distill", help="reduce cases and coarsen their timings")
    compact.add_argument("--baseline", type=Path, required=True)
    compact.add_argument("--candidate", type=Path, required=True)
    compact.add_argument("--out", type=Path, required=True, help="new directory for reduced tests")
    compact.add_argument("cases", type=Path, nargs="+")
    scan = sub.add_parser("scan", help="local SSH and HTTP triage. Shows source addresses")
    _log_args(scan)
    scan.add_argument("--valider", action="store_true", help="interactive local human review")
    return root


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in (
        "scan",
        "demo",
        "compare",
        "guard",
        "distill",
        "--help",
        "-h",
        "--version",
    ):
        argv.insert(0, "scan")
    args = parser().parse_args(argv)
    try:
        if getattr(args, "year", None) is not None and not 1 <= args.year <= 9999:
            raise ValueError("year must be between 1 and 9999")
        if args.command == "distill":
            return export(
                args.cases, Policy.load(args.baseline), Policy.load(args.candidate), args.out
            )
        return {"scan": _scan, "demo": _review, "compare": _review, "guard": _guard}[args.command](
            args
        )
    except (OSError, EOFError, zlib.error, sqlite3.Error, ValueError) as error:
        print("Error: " + ascii(str(error)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
