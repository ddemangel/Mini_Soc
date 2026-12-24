# Contributing to MiniSOC Replay

Start with a synthetic incident that makes an operator decision clearer. Describe what should happen to the accepted login and which evidence supports the expectation. Reports of missed log formats and incorrect correlations are particularly useful.

## Local checks

Use Python 3.10 or later. The standard library runs the full unit suite.

```bash
python3 -m unittest discover -v
python3 -m soc demo --out review-local
python3 -m soc guard --policy soc/examples/revised.json examples/regression/*.case.json
```

For the optional quality checks in an isolated development environment, install the versions used in [.github/workflows/ci.yml](.github/workflows/ci.yml).

```bash
ruff check .
ruff format --check .
python3 -m coverage run -m unittest discover
python3 -m coverage report --fail-under=90
node --check soc/assets/review.js
```

For report changes, open the generated report offline in English and French at narrow and wide viewport sizes. Check keyboard navigation, category filters, the protected-account filter, JSON export and case download. Keep visible strings translated. Regenerate the README preview with synthetic data if the layout changes.

## Review checklist

Use only reserved documentation addresses and invented account names. Add a failing test before the fix. Keep the replay and guard on one decision model. Document any change to trigger order, supported methods, clock interpretation, report fields and exit codes. Include the old and new decision for at least one boundary case. See [SECURITY.md](SECURITY.md) for private disclosure.
