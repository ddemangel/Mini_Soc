"""Parse local OpenSSH and HTTP logs without relying on the process locale."""

from __future__ import annotations

import gzip
import ipaddress
import json
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO

UTC = timezone.utc
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
MAX_LINE = 65_536
METHODS = ("password", "publickey", "keyboard-interactive", "other")
DAEMONS = ("sshd", "sshd-session")
PROBES = ("../", "..%2f", "/.env", "/.git/", "/wp-login.php", "/phpmyadmin")


@dataclass(frozen=True)
class Event:
    time: datetime
    ip: str
    kind: str
    detail: str
    host: str = ""
    method: str = "other"
    assumed_zone: bool = False
    assumed_year: bool = False
    invalid_user: bool = False


def micros(time: datetime) -> int:
    delta = time - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def offset(value: str) -> timezone:
    if value in ("UTC", "Z"):
        return UTC
    plain = value.replace(":", "")
    if (
        len(plain) != 5
        or plain[0] not in "+-"
        or not plain[1:].isdigit()
        or value not in (plain, plain[:3] + ":" + plain[3:])
        or int(plain[3:]) > 59
    ):
        raise ValueError("use UTC or a fixed offset such as +01:00")
    shift = timedelta(hours=int(plain[1:3]), minutes=int(plain[3:]))
    return timezone(shift if plain[0] == "+" else -shift)


def address(raw: str) -> str:
    if "%" in raw:
        raise ValueError("scoped address")
    ip = ipaddress.ip_address(raw)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _ssh(
    message: str, host: str, stamp: datetime, zone: timezone, inferred_year: bool = False
) -> Event | None:
    if not message.startswith(("Failed ", "Accepted ")):
        return None
    outcome, method, keyword, rest = message.split(" ", 3)
    if keyword != "for" or not method or not host or any(c.isspace() for c in host):
        raise ValueError("invalid SSH fields")
    # Anchor on the final peer field. Invalid usernames can contain spaces and "from".
    account, sep, peer = rest.rpartition(" from ")
    ip, port_key, tail = peer.partition(" port ")
    port, _, suffix = tail.partition(" ")
    if (
        not sep
        or not port_key
        or not port.isascii()
        or not port.isdigit()
        or len(port) > 5
        or not 1 <= int(port) <= 65535
        or (suffix not in ("", "ssh2", "ssh2 [preauth]") and not suffix.startswith("ssh2:"))
    ):
        raise ValueError("invalid SSH peer")
    invalid = account.startswith("invalid user ")
    if invalid:
        account = account.removeprefix("invalid user ")
    if not account or (invalid and outcome == "Accepted"):
        raise ValueError("unknown account")
    method = method.partition("/")[0]
    kind = "ssh_fail" if outcome == "Failed" else "ssh_ok"
    return Event(
        stamp if stamp.tzinfo else stamp.replace(tzinfo=zone),
        address(ip),
        kind,
        account,
        host.lower(),
        method if method in METHODS else "other",
        stamp.tzinfo is None,
        inferred_year,
        invalid,
    )


def _journal(line: str) -> Event | None:
    data = json.loads(line)
    if not isinstance(data, dict):
        return None
    if data.get("_COMM") not in DAEMONS and data.get("SYSLOG_IDENTIFIER") not in DAEMONS:
        return None
    message = data["MESSAGE"]
    if not isinstance(message, str) or not isinstance(data["_HOSTNAME"], str):
        raise ValueError("invalid journal entry")
    instant = EPOCH + timedelta(microseconds=int(data["__REALTIME_TIMESTAMP"]))
    return _ssh(message, data["_HOSTNAME"], instant, UTC)


def _web(line: str) -> Event | None:
    before, _, request = line.partition('"')
    prefix = before.split()
    if len(prefix) != 5 or not prefix[3].startswith("[") or not prefix[4].endswith("]"):
        return None
    query, sep, response = request.partition('"')
    if not sep:
        return None
    status = response.strip().split(" ", 1)[0]
    if len(status) != 3 or not status.isdigit():
        return None
    parts = query.split()
    if len(parts) < 2:
        return None
    # Keep only a fixed category, never the full URL or query string.
    marker = next((p for p in PROBES if p in parts[1].lower()), None)
    if not marker:
        return None
    day, month, rest = prefix[3][1:].split("/")
    when = datetime.fromisoformat(
        f"{rest[:4]}-{MONTHS.index(month) + 1:02d}-{int(day):02d}T{rest[5:]}"
    ).replace(tzinfo=offset(prefix[4][:-1]))
    return Event(when, address(prefix[0]), "web_probe", marker)


def read_line(line: str, year: int, zone: timezone = UTC) -> Event | None:
    """Return None for unrelated input. Raise ValueError for malformed candidates."""
    line = line.rstrip("\r\n")
    if line.startswith("{"):
        return _journal(line)
    if " sshd" not in line:
        return _web(line) if '" ' in line and " [" in line else None
    if not ("Accepted " in line or "Failed " in line):
        return None
    fields = line.split(None, 3)
    if len(fields) < 4:
        raise ValueError("incomplete record")
    inferred = fields[0] in MONTHS
    if inferred:
        month, day, clock, body = fields
        host, proc, message = body.split(None, 2)
        value = f"{year:04d}-{MONTHS.index(month) + 1:02d}-{int(day):02d}T{clock}"
    else:
        value, host, proc, message = fields
    name, bracket, pid = proc.removesuffix(":").partition("[")
    if name not in DAEMONS:
        return None
    if not proc.endswith(":") or (bracket and not (pid.endswith("]") and pid[:-1].isdigit())):
        raise ValueError("invalid daemon")
    if len(value) < 19 or value[10] != "T":
        raise ValueError("missing timestamp")
    stamp = datetime.fromisoformat(
        value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else "")
    )
    return _ssh(message, host, stamp, zone, inferred)


BAD_RECORD = (ValueError, KeyError, TypeError, OverflowError, RecursionError)


def parse(lines: Iterable[str], year: int, zone: timezone = UTC) -> Iterator[Event]:
    """Compatibility iterator. The command-line replay also counts rejections."""
    for line in lines:
        try:
            event = read_line(line, year, zone)
        except BAD_RECORD:
            continue
        if event is not None:
            yield event


@contextmanager
def source(path: str) -> Iterator[BinaryIO]:
    if path == "-":
        yield sys.stdin.buffer
        return
    file = Path(path)
    if not file.is_file():
        raise ValueError("expected a readable regular file or -")
    with gzip.open(file, "rb") if file.suffix == ".gz" else file.open("rb") as handle:
        yield handle


def records(handle: BinaryIO) -> Iterator[bytes | None]:
    """One bounded record per physical line. Drain oversized lines in chunks."""
    while chunk := handle.readline(MAX_LINE + 1):
        if len(chunk) > MAX_LINE:
            while chunk and not chunk.endswith(b"\n"):
                chunk = handle.readline(MAX_LINE + 1)
            yield None
        else:
            yield chunk
