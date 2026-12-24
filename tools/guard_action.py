"""GitHub composite action entry point. Run only on an explicit case directory."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from soc.policy import Policy, passes_case, read_json  # noqa: E402


def local(workspace: Path, name: str) -> Path:
    if not name or Path(name).is_absolute():
        raise ValueError("relative path required")
    result = (workspace / name).resolve(strict=True)
    if not result.is_relative_to(workspace):
        raise ValueError("path outside workspace")
    return result


def main() -> int:
    try:
        workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
        policy_path = local(workspace, os.environ["REPLAY_POLICY"])
        case_dir = local(workspace, os.environ["REPLAY_CASES"])
        if not case_dir.is_dir() or not policy_path.is_file():
            raise ValueError("invalid input types")
        policy = Policy.load(policy_path)
        cases = sorted(case_dir.glob("*.case.json"))
        if not cases:
            raise ValueError("empty case directory")
        failed = 0
        for index, path in enumerate(cases, 1):
            if path.is_symlink() or not path.is_file():
                raise ValueError("expected regular files")
            passed = passes_case(policy, read_json(path))
            print(f"Case {index:03d} · {ascii(path.name)} · {'PASS' if passed else 'REVIEW'}")
            failed += int(not passed)
    except (OSError, ValueError, KeyError, RuntimeError):
        print(
            "Invalid policy, case or workspace path. Check required inputs and JSON.",
            file=sys.stderr,
        )
        return 2
    message = (
        f"MiniSOC Replay · {len(cases) - failed}/{len(cases)} login cases outside simulated blocks"
    )
    print(message)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as file:
            file.write(f"### {message}\n\n")
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
