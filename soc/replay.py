"""Disk-backed, chronologically ordered A/B replay with bounded report examples."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import sqlite3
import tempfile
from collections.abc import Iterable
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import lru_cache
from itertools import groupby
from pathlib import Path

from . import __version__
from .policy import CASE_LIMIT, Policy, Totals, Window, make_case, passes_case, read_json
from .reader import BAD_RECORD, UTC, micros, read_line, records, source

SAMPLE = 16  # Per category. All rows still count towards totals and gates.
CATEGORIES = ("new", "released", "both", "clear")


@dataclass(frozen=True)
class Options:
    year: int | None = None
    zone: timezone | None = None
    exclude: tuple = ()
    protected: frozenset[str] = frozenset()
    gate: str = "off"
    demo: bool = False


def accounts(path: Path) -> frozenset[str]:
    value = read_json(path)
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(s, str) and s and s.strip() == s and "\x00" not in s for s in value)
    ):
        raise ValueError("the protection file needs an array of nonempty account names")
    if len(set(value)) != len(value):
        raise ValueError("duplicate protected account")
    return frozenset(value)


def excluded(ip: str, networks: Iterable) -> bool:
    item = ipaddress.ip_address(ip)
    return item.is_loopback or any(item in net for net in networks)


def _load(db: sqlite3.Connection, paths: list[str], options: Options) -> dict:
    db.executescript("""
        PRAGMA cache_size = -8192;
        PRAGMA temp_store = FILE;
        CREATE TABLE streams (id INTEGER PRIMARY KEY, digest BLOB NOT NULL UNIQUE);
        CREATE TABLE events (
            id INTEGER PRIMARY KEY, stream INTEGER, at INTEGER, failed INTEGER,
            method TEXT, account BLOB, protected INTEGER, src INTEGER, line INTEGER
        );
    """)
    # Salted identifiers stay in the private scratch DB. No original strings in reports.
    salt = os.urandom(32)

    @lru_cache(maxsize=4096)
    def stream_id(host: str, ip: str) -> int | None:
        if excluded(ip, options.exclude):
            return None
        token = hashlib.blake2b((host + "\0" + ip).encode(), key=salt, digest_size=16).digest()
        db.execute("INSERT OR IGNORE INTO streams (digest) VALUES (?)", (token,))
        return db.execute("SELECT id FROM streams WHERE digest=?", (token,)).fetchone()[0]

    @lru_cache(maxsize=4096)
    def account_id(name: str) -> bytes:
        return hashlib.blake2b(name.encode(), key=salt, digest_size=16).digest()

    year = options.year if options.year is not None else datetime.now(UTC).year
    zone = options.zone or UTC
    observed: set[str] = set()
    counts = dict.fromkeys(
        (
            "lines",
            "failed",
            "accepted",
            "excluded",
            "unrelated",
            "rejected",
            "oversize",
            "inferred_year",
            "inferred_zone",
            "web_markers",
            "tied_accepts",
            "empty_inputs",
        ),
        0,
    )
    seen_files = set()
    for number, path in enumerate(paths, 1):
        if path == "-":
            key = "-"
        else:
            stat = Path(path).stat()
            key = (stat.st_dev, stat.st_ino)
        if key in seen_files:
            raise ValueError("same input twice")
        seen_files.add(key)
        recognized = 0
        with source(path) as file:
            for index, raw in enumerate(records(file), 1):
                counts["lines"] += 1
                if raw is None:
                    counts["oversize"] += 1
                    continue
                try:
                    event = read_line(raw.decode("utf-8"), year, zone)
                    if event is not None:
                        event.host.encode("utf-8")
                        event.detail.encode("utf-8")
                except BAD_RECORD:
                    counts["rejected"] += 1
                    continue
                if event is None:
                    counts["unrelated"] += 1
                    continue
                if event.kind == "web_probe":
                    counts["web_markers"] += 1
                    continue
                recognized += 1
                stream = stream_id(event.host, event.ip)
                if stream is None:
                    counts["excluded"] += 1
                    continue
                failed = event.kind == "ssh_fail"
                protected = event.detail in options.protected and not event.invalid_user
                if protected and not failed:
                    observed.add(event.detail)
                counts["failed" if failed else "accepted"] += 1
                counts["inferred_year"] += event.assumed_year
                counts["inferred_zone"] += event.assumed_zone
                db.execute(
                    "INSERT INTO events VALUES (NULL,?,?,?,?,?,?,?,?)",
                    (
                        stream,
                        micros(event.time),
                        failed,
                        event.method,
                        None if event.invalid_user else account_id(event.detail),
                        protected,
                        number,
                        index,
                    ),
                )
        if not recognized:
            counts["empty_inputs"] += 1
    stream_id.cache_clear()
    account_id.cache_clear()
    counts["protected_requested"] = len(options.protected)
    counts["protected_seen"] = len(observed)
    counts["streams"] = db.execute("SELECT count(*) FROM streams").fetchone()[0]
    counts["files"] = len(paths)
    if not counts["streams"]:
        raise ValueError(
            "no usable SSH events after filtering. Check the log format and exclusions"
        )
    counts["year"] = year if counts["inferred_year"] else None
    counts["offset"] = str(zone) if counts["inferred_zone"] else None
    db.execute("CREATE INDEX chronological ON events(stream, at, id)")
    db.commit()
    return counts


def _quality(options: Options, counts: dict) -> list[str]:
    warnings = [k for k in ("rejected", "oversize", "tied_accepts", "empty_inputs") if counts[k]]
    if not counts["accepted"]:
        warnings.append("no_accepts")
    if not counts["failed"]:
        warnings.append("no_failures")
    if counts["protected_seen"] < counts["protected_requested"]:
        warnings.append("missing_protected")
    if counts["inferred_year"] and options.year is None:
        warnings.append("implicit_year")
    if counts["inferred_zone"] and options.zone is None:
        warnings.append("implicit_zone")
    return warnings


def _collect(
    db: sqlite3.Connection, baseline: Policy, candidate: Policy, options: Options, counts: dict
) -> tuple[dict, dict, dict]:
    totals_a, totals_b = Totals(), Totals()
    changes = {key: 0 for key in CATEGORIES}
    protected = {key: 0 for key in CATEGORIES}
    samples: dict[str, list] = {key: [] for key in CATEGORIES}
    rows = db.execute(
        "SELECT stream,at,id,failed,method,account,protected,src,line "
        "FROM events ORDER BY stream, at, id"
    )
    for stream, group in groupby(rows, key=lambda row: row[0]):
        a, b = Window(baseline, totals_a), Window(candidate, totals_b)
        for _, at, uid, failed, method, user, saved, src, line in group:
            if failed:
                a.fail(at, method, user, uid)
                b.fail(at, method, user, uid)
                continue
            left, right = a.accepted(at, user), b.accepted(at, user)
            category = ("both" if right else "released") if left else ("new" if right else "clear")
            changes[category] += 1
            protected[category] += saved
            tied = bool(
                db.execute(
                    "SELECT 1 FROM events WHERE stream=? AND at=? AND failed=1 LIMIT 1",
                    (stream, at),
                ).fetchone()
            )
            counts["tied_accepts"] += tied
            group_samples = samples[category]
            if len(group_samples) >= SAMPLE and not saved:
                continue
            # Keep the first protected events, then the earliest remaining examples.
            sample = dict(
                stream=stream,
                event=uid,
                category=category,
                method=method,
                protected=bool(saved),
                tied=tied,
                a=left,
                b=right,
            )
            group_samples.append((sample, at, src, line))
            group_samples.sort(key=lambda item: not item[0]["protected"])
            del group_samples[SAMPLE:]

    cases, locations, examples = {}, {}, []
    for category in CATEGORIES:
        for sample, at, file_no, line in samples[category]:
            ref = f"E{sample['event']:04d}"
            locations[ref] = (file_no, line)
            history = db.execute(
                "SELECT at,method,id FROM events WHERE stream=? AND failed=1 AND (at,id)<(?,?) "
                "ORDER BY at DESC,id DESC LIMIT ?",
                (sample["stream"], at, sample["event"], CASE_LIMIT + 1),
            ).fetchall()
            sample["ref"] = ref
            sample["truncated"] = len(history) > CASE_LIMIT
            failures = [[at - time, method] for time, method, _ in reversed(history[:CASE_LIMIT])]
            sample["recent"] = failures[-12:]
            sample["recent_ids"] = [uid for _, _, uid in reversed(history[:12])]
            sample["more"] = len(failures) > 12
            sample["case"] = None
            if category == "new" and not sample["tied"] and not sample["truncated"]:
                fixture = make_case(failures)
                if not passes_case(baseline, fixture) or passes_case(candidate, fixture):
                    raise RuntimeError("exported case did not reproduce both decisions")
                sample["case"] = ref + ".case.json"
                cases[sample["case"]] = fixture
            examples.append(sample)
    warnings = _quality(options, counts)
    trigger = protected["new"] if options.gate == "protected" else changes["new"]
    code = 0 if options.gate == "off" else 3 if warnings else int(bool(trigger))
    report = {
        "schema": "minisoc.review.v1",
        "version": __version__,
        "demo": options.demo,
        "input": counts,
        "warnings": warnings,
        "gate": options.gate,
        "exit_code": code,
        "baseline": {"policy": asdict(baseline), **asdict(totals_a)},
        "candidate": {"policy": asdict(candidate), **asdict(totals_b)},
        "changes": changes,
        "protected": protected,
        "examples": examples,
        "sample_limit": SAMPLE,
        "case_count": len(cases),
    }
    return report, cases, locations


def compare(
    paths: list[str], baseline: Policy, candidate: Policy, options: Options = Options()
) -> tuple[dict, dict, dict]:
    if options.gate not in ("new", "protected", "off"):
        raise ValueError("unknown gate")
    if options.gate == "protected" and not options.protected:
        raise ValueError("--gate protected requires --protect-file")
    with (
        tempfile.TemporaryDirectory(prefix="minisoc-") as work,
        closing(sqlite3.connect(str(Path(work) / "events.db"))) as db,
    ):
        counts = _load(db, paths, options)
        return _collect(db, baseline, candidate, options, counts)
