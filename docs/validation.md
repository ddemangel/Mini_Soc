# Validation record for 0.1.0

Local checks performed on Linux x86-64 on 24 December 2026. All logs were generated for this project. The results describe this environment and dataset. Production traffic and a hosted GitHub Actions run remain untested.

| Check | Result |
|---|---|
| Standard library suite | 52 tests passed on each of CPython 3.10.22, 3.11.18, 3.12.16, 3.13.5 and 3.14.11 |
| Reference calculation | 500 seeded sequences of 60 steps, checked against an independent list-based implementation |
| Branch-aware coverage of soc | 95% on Python 3.12 with coverage.py 7.18.0 |
| Synthetic demo | 18 accepted, 42 failed, 2 new overlaps, 2 released, 1 in both, 13 in neither |
| Case export | Two original cases and two reduced examples reproduce both decisions |
| Composite action entry point | Isolated local process returns 0, 1 and 2 as expected |
| Workflow checks | actionlint passes, read-only workflow permissions |
| Wheel install | Built and installed in a fresh virtual environment. Installed demo HTML is byte-identical to source execution |
| Offline interface | Chromium 158, 320, 390, 840, 1024, 1340 and 1440 pixel viewports, English and French across the set |
| Python and JS checks | Ruff lint and format, Node syntax check |

## Reproduce

From the repository root run the following commands. The first example writes a new directory.

```bash
python3 -m unittest discover -v
python3 -m soc demo --out review-validation
python3 -m soc guard --policy soc/examples/revised.json review-validation/cases/*.case.json
python3 tools/benchmark.py --lines 200000
```

The optional browser check uses Playwright for Python with Chromium. The script checks filters, language selection, desktop and narrow layouts, report and case downloads, and offline requests. Supply `--chromium` with a local executable if using a system browser.

```bash
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tools/check_report.py
```

## Synthetic batch measurement

Three consecutive runs of the benchmark on CPython 3.12.16, using SQLite 3.55.0 in a Linux container. Each input has 200,000 lines in reverse chronological order across 1,024 sources. The child process reads the logs, sorts them, runs both rules and writes the complete review. Fixture generation is excluded. Each run found the expected 20,000 newly affected accepted records and exported 16 examples.

| Run | Seconds | Lines per second | Peak child RSS |
|---|---:|---:|---:|
| 1 | 3.210 | 62,296 | 31.1 MiB |
| 2 | 3.014 | 66,359 | 31.1 MiB |
| 3 | 3.145 | 63,601 | 31.6 MiB |

Throughput varies with host resources, message format, source cardinality, storage, compression and policy. The temporary SQLite database uses disk space that grows with retained events. The original scan command uses a different, in-memory engine.

## What to check in a private pilot

Compare input volumes with the source system. Inspect clock assumptions, rejected lines, existing enforcement and shared addresses. Confirm each candidate regression with the account owner. Record which decisions changed after review. Evaluate a proposed rule with the target engine before deployment. Review new cases whenever authentication methods or deployment paths change.
