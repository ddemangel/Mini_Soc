"""The original SSH and web triage API. Separate detection from policy replay."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .reader import Event, parse

__all__ = ["Event", "Incident", "analyse", "parse"]


@dataclass
class Incident:
    ip: str
    first: datetime
    findings: dict[str, str] = field(default_factory=dict)
    severity: int = 1
    host: str = ""


def analyse(
    events: Iterable[Event], threshold: int = 5, window: timedelta = timedelta(minutes=5)
) -> list[Incident]:
    """Triage by host and source. A high-priority match requires the same account."""
    if threshold < 1 or window.total_seconds() <= 0:
        raise ValueError("positive threshold and window required")
    results: dict[tuple[str, str], Incident] = {}
    failures: dict[tuple[str, str], deque] = defaultdict(deque)

    def report(event: Event, technique: str, proof: str, severity: int) -> None:
        key = (event.host, event.ip)
        inc = results.setdefault(key, Incident(event.ip, event.time, host=event.host))
        inc.findings[technique] = proof
        inc.severity = max(inc.severity, severity)

    for event in sorted(events, key=lambda e: e.time):
        if event.kind == "web_probe":
            report(event, "T1595", f"HTTP path marker {event.detail!r}", 1)
            continue
        recent = failures[event.host, event.ip]
        while recent and event.time - recent[0].time > window:
            recent.popleft()
        if event.kind == "ssh_fail":
            recent.append(event)
            if len(recent) >= threshold:
                report(event, "T1110", f"{len(recent)} SSH failures in window", 2)
        elif event.kind == "ssh_ok" and len(recent) >= threshold:
            same = sum(not e.invalid_user and e.detail == event.detail for e in recent)
            if same >= threshold:
                report(
                    event, "T1078", "SSH accepted after repeated same-account failures. Verify.", 3
                )
            else:
                report(
                    event, "Review", "SSH accepted from a source with other account failures.", 2
                )
    return sorted(results.values(), key=lambda i: (-i.severity, i.first))
