# What the replay measures

The unit of comparison is **one accepted authentication record**. A block means the event time falls in a simulated interval for the same host and source IP. The tool cannot determine when a TCP connection began, whether a session would have survived, or who operated it.

## Inputs and ordering

Use copies of disjoint log rotations. Give each machine a unique, stable hostname within the batch. The replay lowercases the log hostname, canonicalizes IPv4 and IPv6 and maps IPv4-mapped IPv6 addresses to IPv4. Different hostnames never share state. Different SSH ports on one host do share state. Split unrelated tenants, services or port-specific policies into separate batches.

| Format | Required fields | Clock |
|---|---|---|
| OpenSSH text | Timestamp, host, sshd or sshd-session, optional numeric PID, Failed or Accepted, method, account, peer and port | ISO timestamp with T, or English short syslog date |
| Journal JSON lines | _COMM or SYSLOG_IDENTIFIER for the SSH daemon, _HOSTNAME, MESSAGE and __REALTIME_TIMESTAMP | Unix microseconds |
| Common or combined HTTP access | Peer, timestamp, request and status | Only the scan command raises path-marker findings |

Files use UTF-8. Use `-` for stdin and a `.gz` suffix for compressed files. Short syslog dates use `--year`. Naive timestamps use a fixed `--offset`, such as `--offset=+01:00` or `--offset=-05:00`. Without explicit options the comparison uses the current UTC year and UTC, records the assumptions and marks a gate inconclusive. Explicit timestamps override defaults. Prefer ISO timestamps with offsets or journal JSON over a year boundary or daylight-saving change.

The reader counts malformed candidate records separately from unrelated or unrecognized lines. New log formats can be classified as unrelated. Check observed volumes against the source before trusting a gate. The UTF-8 record limit is 65,536 bytes including the line ending. The CLI rejects the same input file twice. It cannot identify duplicated lines in overlapping exports.

Loopback addresses and supplied exclusion networks are removed from replay. Protected account matching happens after exclusions. An exclusion is global across hosts. A protected account must have an observed success somewhere in the retained input.

## Rule semantics

A [policy](../schemas/policy.schema.json) supplies all four fields. Any extra or duplicate JSON key is rejected. Integer fields require integer syntax. Here is the proposed demo policy.

```json
{
  "maxretry": 3,
  "findtime": 300,
  "bantime": 120,
  "methods": ["password", "publickey", "keyboard-interactive", "other"]
}
```

The two rules run independently. Each host and source pair starts with an empty state. A private SQLite file orders events by UTC microseconds and then by input file and line order. The numeric event reference follows ingestion order, which can differ from chronological order.

1. For a counted failure at time t, keep earlier counted failures with times greater than or equal to t minus findtime seconds. Include the current failure.
2. Reaching maxretry opens a block immediately after the triggering event. Clear the counter. Expiry is exclusive. A login at exactly the expiry time falls outside.
3. During a block, record subsequent failures as overlaps regardless of method. They neither extend the block nor contribute to the next threshold.
4. An accepted event records the active block for each rule. It never resets failure state. For a tie with a failure on the same pair, use input order and mark the comparison uncertain.

A method ending in a slash-qualified provider is grouped by its first component. Unrecognized methods enter the `other` category. Filtering methods only affects the trigger. All observed successes are evaluated. The recorded relationship compares the accepted username with the failures that opened that particular block. Names flagged as invalid users are treated as nonmatching. A different name can suggest a shared address but cannot prove it.

## Reading the result

| Category | Baseline | Candidate |
|---|---|---|
| new | Outside | Inside |
| released | Inside | Outside |
| both | Inside | Inside |
| clear | Outside | Outside |

The four counts sum to the number of retained successes. New plus both equals the candidate total. Released plus both equals the baseline total. The net change is new minus released. The gate uses individual new overlaps even when that difference is zero.

`compare` writes a new directory. Its JSON schema marker is `minisoc.review.v1`. The top-level input counters, policy totals, changes, protected counts and gate result cover the entire retained batch. Examples are bounded to 16 per group, with protected logins first, then pair insertion order and event time. The viewer shows up to 12 prior failures. A test file can contain up to 2,048. Use local `--locate` output to find each sample's original accepted record. The standalone HTML embeds the test files and report.

| Mode | Exit 0 | Exit 1 | Exit 2 | Exit 3 |
|---|---|---|---|---|
| compare, gate off | Review generated, inspect warnings | — | Invalid input or I/O error | — |
| compare, gate new | No new overlap | New overlap | Invalid input or I/O error | Incomplete evidence |
| compare, gate protected | No new protected overlap | New protected overlap | Missing list, input or I/O error | Incomplete evidence |
| guard | Every case outside | One or more inside | Malformed case, policy or file error | — |
| distill | Reduced cases written | — | Invalid data, output error or failed reduction | — |
| scan | No findings | At least one finding | No recognized events or input error | — |

A gate returns 3 before evaluating a potential regression if any source contains no recognized SSH records, a line is rejected or oversized, a success ties a failure, a required clock setting was assumed, a protected account is unobserved, or the batch lacks successes or failures. With no usable SSH events at all the exit code is 2. Unrelated records by themselves do not fail a gate.

## How a login becomes a test

A [case](../schemas/case.schema.json) represents one host and address pair. A single observed success is fixed at time zero. Earlier failures are ordered from oldest to newest, each represented by its age in microseconds and its method bucket. Ages must be non-increasing. Earlier successes can be omitted because they do not mutate this model.

Only newly affected displayed events without a tie and with a complete failure history of at most 2,048 records get test files. Each test must pass the baseline and fail the candidate during export. This expectation is a proposed access requirement. Check the original session before accepting it for CI.

The optional reducer attempts up to 256 deletion checks per reduction pass. It rounds failure ages up to a regular grid, preserving strict order. It tries 60, 30, 10, 5 and 1 second intervals. It checks both decisions again after simplification and refuses unchanged results. A reduced pattern can have a different trigger, and results under another rule can change. Keep the private full comparison as the final check. Neither the reducer nor the report guarantees anonymity.

## Boundaries

This model reads only observed traffic. Existing enforcement may already have removed events. There is no warm-up before the first record and no evidence after the last. A clean result cannot establish future availability or resistance to attacks. The tool does not parse a complete jail configuration or implement all SSH failure lines, dynamic block durations, distributed correlation, live enforcement or packet-level timing.

[Fail2ban's published configuration](https://github.com/fail2ban/fail2ban/blob/master/config/jail.conf) illustrates the wider set of options. [CrowdSec replay](https://docs.crowdsec.net/u/user_guides/replay_mode/) evaluates historical events using its own engine. Use the actual deployment's tooling to validate its exact rules.

The compatibility scan is for short local triage. It sorts recognized events in memory. It assigns high priority only after repeated failures for the same account, host and IP. Web markers are simple path heuristics. Technique IDs are review hints, and no alert proves an intrusion.
