# Security Toolkit

I use synthetic support tickets and sign-in records to practice Windows and Linux troubleshooting. I also check configuration exports for credential patterns. Run the examples from the repository root.

## Decide when to close an access request

[Work three help desk tickets](examples/help-desk/README.md) in PowerShell or [read the ticket histories](examples/help-desk/CASES.md). Use fictional group and license records to check approvals, write a handoff and verify the result before closing. The exercise runs offline and makes no changes to a directory or a Microsoft 365 tenant.

## Tell a DNS timeout from a server error

[Follow five messages in Wireshark](examples/loopback/README.md) or [read the decoded records](examples/loopback/decoded.tsv). I used two local endpoints to reproduce silence, SERVFAIL and a valid answer. The exercise uses real messages and scripted outcomes with fictional data.

## Triage a recurring account lockout with PowerShell

[Read the Active Directory simulation](examples/ad-lockout/README.md) · [See the handoff](examples/ad-lockout/handoff.md) · [Inspect the script](scripts/Get-AccountTriage.ps1)

A fictional user signs in on a laptop after an unlock. Six minutes later a different computer appears in another lockout. A PowerShell script filters eight records down to six relevant events, checks the account snapshot and prepares the handoff for identity support.

```powershell
pwsh -NoProfile -File ./scripts/Get-AccountTriage.ps1
pwsh -NoProfile -File ./tests/Test-AccountTriage.ps1
```

PowerShell 7.2 or newer is sufficient. The simulation runs offline without an Active Directory connection or administrative permissions.

## Review six synthetic SSH records

Use Bash 5, GNU command-line tools and Python 3 on Linux.

[Open the exercise](https://www.michealbreedlove.com/auth-log-review.html) · [Read the six log lines](tests/fixtures/ssh-signins.log) · [Inspect the analyzer](scripts/log_analysis.sh)

```bash
bash scripts/log_analysis.sh --file tests/fixtures/ssh-signins.log --verbose
bash scripts/log_analysis.sh --file tests/fixtures/ssh-signins.log --format json
```

| Observation | Expected result |
| --- | --- |
| Failed passwords | 5 from 192.0.2.18 |
| IPv4 addresses reaching the five-failure threshold | 1 |
| Accepted sessions | 1 key-based login from 198.51.100.23 |
| Invalid users | 0 |

The successful login uses the same account from a different address. The failure count alone cannot establish who signed in. In this exercise I would keep the case open, confirm the key and session with the account owner and check activity after 09:05 UTC. An unrecognized session warrants escalation.

This is a synthetic five-minute sample. The script groups IPv4 failure records within the file supplied. It does not correlate identities, establish intent or deduplicate events across log sources.

## Run the Linux checks

```bash
python3 -m unittest discover -s tests -v
bash scripts/secret_scan.sh .
```

- [Log analysis tests](tests/test_log_analysis.py) cover the example, an empty log, a higher threshold, unreadable input and severity handling in text and JSON.
- [Scanner tests](tests/test_secret_scan.py) build temporary examples of all 11 credential patterns and check that reports omit the matching content.
- [Secret Scan](.github/workflows/secret-scan.yml) checks eligible files in the repository checkout on pushes and pull requests. A match fails the job. Branch protection determines whether a failed check blocks a merge.

## Other tools

[Bash sanitizer](scripts/sanitize.sh) · [PowerShell sanitizer](scripts/sanitize.ps1) · [PowerShell scanner](scripts/secret_scan.ps1) · [Usage guide](docs/usage.md)

[Portfolio](https://www.michealbreedlove.com/) · [Configuration backup case study](https://www.michealbreedlove.com/case-study-gitops-backups.html)
