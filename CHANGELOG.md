# Changelog

## 0.1.0 · 2026-12-24

First public preview prepared from the mini-soc prototype.

- Compares SSH policies on the same ordered event stream, with a separate check for protected accounts.
- Converts newly affected successes into machine-checkable tests and can reduce their timing precision.
- Adds the offline English and French report, JSON export, Markdown summary, CI exit codes and composite action.
- Reads short syslog, ISO timestamps, journal JSON, gzip and standard input. Uses temporary SQLite for replay.
- Separates SSH hosts and distinguishes account relationships during local incident triage.
- Retains the original file-first scan syntax, --annee and --autoriser. The interactive --valider option now records a private JSON review. Generation of executable firewall scripts has been removed.
