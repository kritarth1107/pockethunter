# Security Policy

PocketHunter handles seized evidence and is used in legal proceedings, so the integrity of its collection and the safety of its parsers matter. Thank you for helping keep it trustworthy.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security problems.**

Email **[admin@kritarthagrawal.com](mailto:admin@kritarthagrawal.com)** with the subject line `PocketHunter security`. Include:

- a description of the issue and its impact,
- the affected version or commit,
- steps to reproduce, or a proof of concept (a crafted file is ideal for parser issues),
- whether the issue is already public or known to others.

You will receive an acknowledgement, and we will keep you informed while a fix is prepared. Please allow up to **90 days** for a fix before disclosing publicly; we are happy to coordinate an earlier date once a fix is released, and to credit you if you wish.

## Supported versions

PocketHunter is in active development. Security fixes are made on the `main` branch and in the latest release only.

| Version | Supported |
|---|---|
| latest release / `main` | ✅ |
| older versions | ❌ |

## Scope

Of particular interest:

- **Evidence integrity** — any way to alter a collection without the analyzer's hash/seal check noticing, or to make the collector record a wrong hash or source path.
- **Malicious evidence** — files on a suspect PC that crash, hang or take control of the analyzer (SQLite, LevelDB, PDF, Office, ZIP/RAR/7z, mbox, registry dumps and other parsers read untrusted data).
- **Suspect-PC footprint** — the collector writing to, or changing, the suspect PC beyond normal OS traces.
- **Report injection** — evidence content that executes script in the HTML report or formulas in the Excel report.
- **Pen-drive launcher** — privilege or path issues in `collect-linux.sh`.

Out of scope: findings that need an attacker who already controls the investigator's PC, and missing detections (please open a normal issue for those).

## Handling of evidence in reports

Never attach real case evidence to a report. Reproduce issues with synthetic data — `testdata/mkfixture` can generate simulated Windows and Linux disks.
