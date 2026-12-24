"""Reproducible, private, end-to-end benchmark using only generated addresses."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lines", type=int, default=100_000)
    rows = parser.parse_args().lines
    if rows < 10:
        parser.error("use at least 10 lines")
    root = Path(__file__).resolve().parents[1]
    fixture = root / "soc" / "examples"
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "bench.txt"
        output = Path(work) / "review"
        with source.open("w", encoding="utf-8") as file:
            for index in reversed(range(rows)):
                stamp = (base + timedelta(seconds=index)).isoformat()
                ip = f"2001:db8::{index // 10 % 1024 + 1:x}"
                result = "Accepted" if index % 10 == 4 else "Failed"
                file.write(
                    f"{stamp} host sshd[1]: {result} password for demo from {ip} port 30100 ssh2\n"
                )
        before = time.perf_counter()
        subprocess.run(
            [
                sys.executable,
                "-m",
                "soc",
                "compare",
                str(source),
                "--out",
                str(output),
                "--candidate",
                str(fixture / "candidate.json"),
            ],
            check=True,
            cwd=root,
        )
        duration = time.perf_counter() - before
        data = json.loads((output / "report.json").read_text(encoding="utf-8"))
        if data["input"]["lines"] != rows or data["changes"]["new"] != (rows + 5) // 10:
            raise RuntimeError("unexpected replay result")
        print(
            f"Python {sys.version.split()[0]} · {rows:,} input lines · {duration:.3f}s · "
            f"{rows / duration:,.0f} lines/s including report output"
        )
        if sys.platform.startswith("linux"):
            import resource

            peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
            print(f"Child peak RSS: {peak / 1024:.1f} MiB")


if __name__ == "__main__":
    main()
