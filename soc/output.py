"""Portable offline review. Only structured, redacted projections are serialized."""

from __future__ import annotations

import json
from pathlib import Path


def dump(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def summary(data: dict) -> str:
    a, b = data["baseline"], data["candidate"]
    d, p, c = data["changes"], data["protected"], data["input"]
    title = "MiniSOC Replay · SSH policy review"
    if data["demo"]:
        title += " (synthetic)"
    rows = [
        f"## {title}",
        "",
        f"**{d['new']} newly affected** ({p['new']} protected), {d['released']} released, "
        f"{d['both']} in both, {d['clear']} in neither.",
        "",
        "| Metric | Baseline | Candidate |",
        "|:--|--:|--:|",
    ]
    for key, label in (
        ("maxretry", "Failure threshold"),
        ("findtime", "Lookback (s)"),
        ("bantime", "Block duration (s)"),
    ):
        rows.append(f"| {label} | {a['policy'][key]} | {b['policy'][key]} |")
    rows.append(
        f"| Counted methods | {', '.join(a['policy']['methods'])} | "
        f"{', '.join(b['policy']['methods'])} |"
    )
    for key, label in (
        ("windows", "Simulated blocks"),
        ("failures_inside", "Later failures inside"),
        ("accepted_inside", "Accepted events inside"),
    ):
        rows.append(f"| {label} | {a[key]} | {b[key]} |")
    rows += [
        "",
        f"{c['accepted']} accepted and {c['failed']} failed events across "
        f"{c['streams']} host/source pairs. {c['excluded']} SSH events excluded.",
        f"Protected accounts observed: {c['protected_seen']}/{c['protected_requested']}. "
        f"Regression cases exported: {data['case_count']}/{d['new']}.",
        f"Gate: `{data['gate']}` · Exit: `{data['exit_code']}` · "
        f"Warnings: {', '.join(data['warnings']) or 'none'}.",
        "",
        "An overlap is a review signal. The logs cannot establish who controlled an account "
        "or what would have happened with enforcement enabled.",
        "",
    ]
    return "\n".join(rows)


def html(data: dict, cases: dict, language: str) -> str:
    assets = Path(__file__).parent / "assets"
    template = (assets / "review.html").read_text(encoding="utf-8")
    style = (assets / "review.css").read_text(encoding="utf-8")
    script = (assets / "review.js").read_text(encoding="utf-8")
    payload = json.dumps({"report": data, "cases": cases}, separators=(",", ":"), ensure_ascii=True)
    for symbol in ("<", ">", "&"):
        payload = payload.replace(symbol, f"\\u{ord(symbol):04x}")
    return (
        template.replace("@@LANG@@", language)
        .replace("@@STYLE@@", style)
        .replace("@@SCRIPT@@", script)
        .replace("@@DATA@@", payload)
    )


def _write(path: Path, content: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(content)


def write_review(out: Path, data: dict, cases: dict, language: str) -> None:
    # Render before creating anything. A new private directory avoids accidental overwrites.
    page = html(data, cases, language)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / "cases").mkdir(mode=0o700)
    for name, content in cases.items():
        _write(out / "cases" / name, dump(content))
    _write(out / "report.json", dump(data))
    _write(out / "summary.md", summary(data))
    _write(out / "report.html", page)
