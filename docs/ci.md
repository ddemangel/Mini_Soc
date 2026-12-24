# Review an SSH policy in a pull request

Start with the included synthetic examples. Replacing the demo proposal with the revised policy changes the check from two failures to two passes. The examples assert that two previously accepted logins should remain outside a simulated block.

## Reproduce the check locally

```bash
python3 -m soc guard --policy soc/examples/candidate.json examples/regression/*.case.json
```

This command returns 1. Repeat with the revised settings.

```bash
python3 -m soc guard --policy soc/examples/revised.json examples/regression/*.case.json
```

The revised example returns 0. Review its coverage of subsequent failures separately. A rule that never fires can satisfy every access-preservation test.

## Use the composite action

The [repository workflow](../.github/workflows/ci.yml) already runs [the action](../action.yml) locally against the synthetic cases. The following minimal job assumes MiniSOC Replay is checked out at the repository root and that Python 3.10+ and Bash are available.

```yaml
name: SSH access regression
on: [pull_request]
permissions:
  contents: read
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
        with:
          persist-credentials: false
      - uses: ./
        with:
          policy: soc/examples/revised.json
          cases: examples/regression
```

For a separate infrastructure repository, reference the published action by its owner, repository and a reviewed full commit SHA. Pass the paths to that repository's policy and reviewed cases. Alternatively vendor this project under `.github/actions/minisoc/` and set `uses: ./.github/actions/minisoc`. Both inputs resolve relative to the workspace root. Only immediate `*.case.json` files are tested. An empty set, invalid JSON, a case symlink or an out-of-workspace path fails the check. The step summary contains pass counts. Job logs include filenames.

## Move from synthetic to operational examples

1. Replay authorized exports privately with a baseline, proposed policy and protection list. Use `--gate protected` or `--gate new`.
2. Inspect new overlaps with the account owners. Decide which accepted events should be preserved. Omit unverified events from the approval suite.
3. Use `distill` on those cases in a fresh private directory and inspect the resulting method and timing patterns. Recreate a synthetic equivalent if the patterns could expose sensitive information.
4. Commit only reviewed cases and policies to the relevant repository. Keep reports, private account lists, raw logs and original histories local. Require review when removing a case.
5. For each policy change, check the regression cases in CI and repeat the full local comparison against fresh data. Validate the actual deployment with its own tools.

A passing action means that the submitted rule preserves the selected test scenarios. The action never changes a host, checks a live firewall or issues a deployment approval.
