# MiniSOC Replay

**Which successful SSH logins would fall inside a block if you changed the rule?**

Replay two policies against the same logs. Inspect the logins that change sides. Turn a reviewed example into a regression test for your next pull request.

[Français](README.fr.md) · [Decision model](docs/model.md) · [GitHub Actions](docs/ci.md) · [Data handling](SECURITY.md)

In the included example, both policies affect **3 of 18** accepted logins. The total looks unchanged. Two logins leave a simulated block and two others enter one, including a deployment account. An administrator reviewing only the count would miss that change.

![Synthetic SSH comparison showing two new overlaps, two released logins and one protected account](docs/replay.png)

## Try it locally

From the repository root, use Python 3.10+ with SQLite. The tool has no third-party runtime dependencies. The demo needs no privileged access, network connection or real logs.

```bash
python3 -m soc demo --out review
```

Open `review/report.html` in a browser. Select **Newly affected**, then **E0004**. Three failed attempts for another username triggered a simulated block 30 seconds before a successful public-key login. The new policy would put that login inside the block. The first operational question is whether those accounts share a network address.

| What changed in the example? | Baseline | Candidate |
|---|---:|---:|
| Failures within five minutes | 5 | 3 |
| Block duration | 10 min | 2 min |
| Simulated blocks | 4 | 6 |
| Later failures inside blocks | 12 | 21 |
| Accepted logins inside blocks | 3 | 3 |

The proposed rule covers more subsequent failures in this sample. Verify affected logins with their owners before drawing a conclusion. A successful authentication can also be unauthorized.

## Turn that decision into a test

The demo creates two cases in `review/cases/`. The first command below intentionally returns 1. The revised example returns 0. Both examples are synthetic and illustrate the trade-off.

```bash
python3 -m soc guard --policy soc/examples/candidate.json review/cases/*.case.json
python3 -m soc guard --policy soc/examples/revised.json review/cases/*.case.json
```

For a case you want to keep, remove redundant failures and round relative times. The reducer checks both original decisions again before exporting.

```bash
python3 -m soc distill review/cases/*.case.json \
  --baseline soc/examples/baseline.json \
  --candidate soc/examples/candidate.json \
  --out patterns
```

Review the reduced patterns for relevance and privacy. Commit only approved examples. The [included GitHub Action](docs/ci.md) checks those cases without access to the original logs. Re-run a full comparison before a real change. A reduced pattern can behave differently under a third policy.

## Use your own logs

Keep operational data in a private directory. Use distinct copies of the logs for one administrative environment. Adjust both [policy files](soc/examples/) to match the change under review. For short syslog dates specify the correct year and fixed UTC offset.

```bash
python3 -m soc compare private/auth.log.1.gz private/auth.log \
  --year 2026 --offset +01:00 \
  --baseline private/current.json --candidate private/proposed.json \
  --protect-file private/accounts.json --gate protected \
  --locate --out private/review-01
```

The optional accounts file is a JSON list such as `["deploy", "backup"]`. Matching is exact and case-sensitive across the supplied hosts. Use `--locate` to print the input number and line of each displayed example on your terminal. Use `--exclude CIDR` only for networks outside the scope of the comparison. Exclusion removes those observations entirely.

- **Inputs** include OpenSSH text records with ISO or short syslog dates, journal JSON lines, plain files, gzip and stdin. The replay sorts per host and source using temporary SQLite.
- **Outputs** include a bilingual offline HTML review, a JSON report, a Markdown summary and selected test cases. The full counts drive the check. The report shows up to 16 examples per category, prioritizing protected accounts.
- **Exit codes** are 0 for a completed review or passing check, 1 for a matching regression, 2 for invalid inputs or an I/O error, and 3 for insufficient evidence with a gate enabled. Reporting alone is the default.
- **Privacy** matters even after identifiers are removed. Relative timing and authentication methods can still reveal behavior. Keep the report and original cases private. See [SECURITY.md](SECURITY.md).

## Scope

This is a fixed-window SSH policy model for offline review. It applies no firewall rules. It does not emulate every Fail2ban filter, CrowdSec scenario, existing session, or network delay. The [model guide](docs/model.md) explains the exact assumptions, sampling and uncertainty checks.

The original mini-soc triage remains available through `python3 -m soc scan auth.log access.log`. It displays source addresses locally and flags SSH bursts, subsequent logins and selected HTTP path markers. Interactive validation now writes a private JSON review instead of generating firewall scripts. See the [migration notes](CHANGELOG.md).

## Install and verify

For a `mini-soc` command, run `python3 -m pip install .` inside a virtual environment. Build tools may be downloaded during installation. Running from a checkout works offline.

```bash
python3 -m unittest discover -v
python3 tools/benchmark.py --lines 200000
```

The benchmark creates reverse-ordered synthetic logs, times the full comparison including output, verifies the expected result and removes temporary data. See [validation](docs/validation.md) for reproduction details.

**Public preview · 0.1.0** · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
