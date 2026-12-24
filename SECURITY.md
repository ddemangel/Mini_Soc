# Security and data handling

For a security issue, use **Security → Advisories → Report a vulnerability** on GitHub if available. If this repository has no private channel enabled, open an issue asking for one and withhold the sensitive details. Include the affected version, impact and a synthetic reproducer in the private report.

## Operating boundary

MiniSOC Replay is a local review tool. It reads files or stdin and writes a requested report or cases. Its runtime needs ordinary file access. It never requests elevated privileges, modifies firewall rules, connects to a host or uploads logs.

- Work on authorized, read-only log copies. Use a private, trusted directory for inputs, temporary files and output. Keep logs and reports out of public runners and issue discussions.
- The comparison uses a private temporary SQLite database. It stores absolute times and per-run keyed digests of the pair and account. A normal exit cleans up the temporary directory. Crashes or backups can retain data. File deletion gives no guarantee of erasure.
- HTML and JSON include relative timings, selected methods, event order, protection flags and relationships. Anyone with the HTML can extract the included test cases. The report omits original account names, IPs, hostnames, raw lines and filenames. This reduces exposure. Timing and behavioral patterns may still identify people.
- Restrict terminal logs too. The scan command displays addresses and hostnames. Its optional review.json contains both. The compare option --locate prints input numbers and line positions. Errors may mention local file paths.
- Trust only reports you generated or independently verified. HTML contains inline JavaScript for offline interaction. Use the JSON or Markdown presentation when active content is unsuitable.
- A compressed file can expand far beyond its original size. Apply local disk, CPU and time limits when processing unfamiliar inputs. Each decoded physical record is limited to 65,536 bytes including the newline. Total input size is unbounded.
- Review test changes alongside policy changes. Run public pull requests with read-only permissions, no production logs and no credentials. Restrict changes to approved regression cases through normal code review.

Security fixes target the latest version on the default branch. The current version is a preview and has had no independent security audit.
