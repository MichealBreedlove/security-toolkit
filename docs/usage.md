# Security Toolkit — Usage Guide

Reference documentation for all scripts in this repository.

---

## Table of Contents

1. [secret_scan.sh / secret_scan.ps1](#secret-scanning)
2. [sanitize.sh / sanitize.ps1](#credential-sanitization)
3. [network_audit.sh](#network-audit)
4. [log_analysis.sh](#log-analysis)
5. [GitHub Actions CI](#github-actions-ci)
6. [Homelab Integration](#homelab-integration)

---

## Secret Scanning

**Files:** `scripts/secret_scan.sh`, `scripts/secret_scan.ps1`

Scans files for 11 credential pattern types. Exits non-zero if any match is found, making it suitable as a CI gate.

### Patterns Detected

| # | Pattern | Indicator |
|---|---------|-----------|
| 1 | AWS Access Key ID | Recognized prefix and key ID length |
| 2 | AWS Secret Access Key | Secret assignment with a 40-character value |
| 3 | GitHub token | Recognized token prefix and length |
| 4 | OpenAI API key | Key prefix and a long alphanumeric value |
| 5 | Generic API key or token | Selected configuration names and long values |
| 6 | PEM private key | Opening header |
| 7 | Password assignment | Password or passwd field with an assigned value |
| 8 | Database connection URI | Supported database scheme with embedded credentials |
| 9 | Slack webhook | Slack service URL with three path components |
| 10 | Stripe secret key | Test or live key prefix |
| 11 | Bearer token | Bearer scheme and a long token |

The [scanner regression test](../tests/test_secret_scan.py) builds nonfunctional examples at runtime. It checks the Bash scanner's findings and redaction for every rule.

### Usage (Bash)

```bash
# Scan current directory
./scripts/secret_scan.sh .

# Scan a specific path with verbose output
./scripts/secret_scan.sh -v /path/to/repo

# Output JSON (for CI artifact upload or SIEM ingestion)
./scripts/secret_scan.sh --json . > scan-results.json

# Show help
./scripts/secret_scan.sh --help
```

### Usage (PowerShell)

```powershell
# Scan current directory
.\scripts\secret_scan.ps1 .

# Verbose scan
.\scripts\secret_scan.ps1 -Path C:\repos\myproject -Verbose

# JSON output
.\scripts\secret_scan.ps1 -Path . -Json | Out-File scan-results.json

# Show help
.\scripts\secret_scan.ps1 -Help
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No credentials found |
| `1` | Credential patterns matched |
| `2` | Invalid arguments |

---

## Credential Sanitization

**Files:** `scripts/sanitize.sh`, `scripts/sanitize.ps1`

Strips credential values from config files, replacing them with descriptive placeholder tokens. Use before committing exported infrastructure configs (Proxmox, OPNsense, Ansible, etc.).

### What Is Replaced

The sanitizers replace recognized sensitive fields in a configuration export. For example, an API key can become the placeholder `<API_KEY_REDACTED>`. Review the result before sharing. The scanner can still flag fields with placeholder values.

### Usage (Bash)

```bash
# Sanitize to a new output file
./scripts/sanitize.sh -i /etc/pve/storage.cfg -o storage.cfg.sanitized

# Sanitize in place (creates .bak backup automatically)
./scripts/sanitize.sh --in-place ansible/group_vars/all.yml

# Preview changes without writing (dry run)
./scripts/sanitize.sh --dry-run -i config.env -o /dev/null

# Sanitize all YAML/JSON/ENV/CONF files in a directory
./scripts/sanitize.sh --dir ./exported-configs/

# In-place sanitize entire directory (useful in backup pipelines)
./scripts/sanitize.sh --dir ./exported-configs/ --in-place

# Show help
./scripts/sanitize.sh --help
```

### Usage (PowerShell)

```powershell
# Sanitize to a new output file
.\scripts\sanitize.ps1 -Input .\configs\storage.cfg -Output .\configs\storage.cfg.sanitized

# Sanitize in place (with automatic .bak backup)
.\scripts\sanitize.ps1 -InPlace .\ansible\group_vars\all.yml

# Dry run — preview only
.\scripts\sanitize.ps1 -DryRun -Input .\config.env -Output NUL

# Sanitize all config files in a directory
.\scripts\sanitize.ps1 -Dir .\exported-configs -InPlace

# Show help
.\scripts\sanitize.ps1 -Help
```

### Pre-Commit Hook Integration

Add to `.git/hooks/pre-commit` to automatically sanitize before every commit:

```bash
#!/usr/bin/env bash
# Auto-sanitize any staged YAML/ENV/CONF files
STAGED=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(yaml|yml|env|conf|cfg)$')
if [[ -n "$STAGED" ]]; then
  for f in $STAGED; do
    ./scripts/sanitize.sh --in-place "$f"
    git add "$f"
  done
fi
```

---

## Network Audit

**File:** `scripts/network_audit.sh`

Verifies live port state against an expected service map, detects VLAN boundary violations, and optionally exports or diffs OPNsense firewall rules.

### Inventory File Format

Create a `docs/services.yaml` (or any path) defining your expected service state:

```yaml
hosts:
  - name: proxmox-01
    ip: 192.168.10.11
    vlan: 10
    expected_ports: [8006, 22, 3128]

  - name: proxmox-02
    ip: 192.168.10.12
    vlan: 10
    expected_ports: [8006, 22]

  - name: truenas-01
    ip: 192.168.10.20
    vlan: 10
    expected_ports: [80, 443, 22, 445, 6000]

  - name: nginx-proxy
    ip: 192.168.20.50
    vlan: 20
    expected_ports: [80, 443, 22]

  - name: prometheus
    ip: 192.168.20.60
    vlan: 20
    expected_ports: [9090, 22]

vlan_boundaries:
  - from_vlan: 30        # IoT
    to_vlan: 10          # Infrastructure
    policy: deny
  - from_vlan: 30
    to_vlan: 20          # Services
    policy: deny
```

### Usage

```bash
# Basic port audit against service map
./scripts/network_audit.sh --inventory docs/services.yaml

# Verbose output (shows all ports checked, not just violations)
./scripts/network_audit.sh -i docs/services.yaml -v

# JSON output for log ingestion
./scripts/network_audit.sh -i docs/services.yaml --format json | jq .

# Export OPNsense firewall rules
./scripts/network_audit.sh \
  --opnsense-host 192.168.10.1 \
  --opnsense-key YOUR_API_KEY \
  --opnsense-secret YOUR_API_SECRET \
  --export-rules rules-$(date +%Y%m%d).json

# Diff current rules against a saved baseline
./scripts/network_audit.sh \
  --opnsense-host 192.168.10.1 \
  --opnsense-key YOUR_API_KEY \
  --opnsense-secret YOUR_API_SECRET \
  --diff-rules rules-baseline.json

# Adjust per-host scan timeout (default 3 seconds)
./scripts/network_audit.sh -i docs/services.yaml --timeout 5

# Show help
./scripts/network_audit.sh --help
```

### OPNsense API Setup

1. In OPNsense, go to **System → Access → Users** and create a dedicated API user.
2. Generate an API key/secret pair.
3. Store credentials as GitHub secrets (`OPNSENSE_HOST`, `OPNSENSE_KEY`, `OPNSENSE_SECRET`) for CI use.
4. Restrict the API user to read-only firewall access.

### Dependencies

| Tool | Purpose | Required? |
|------|---------|-----------|
| `nmap` | Full port range scan | Optional (falls back to `nc`) |
| `nc` (netcat) | Single port checks | Required |
| `python3` + `pyyaml` | Inventory parsing | Required |
| `curl` | OPNsense API calls | Required for OPNsense features |

Install on Debian/Ubuntu: `sudo apt install nmap netcat-openbsd python3-yaml`

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Audit passed |
| `1` | Unexpected ports or VLAN violations found |
| `2` | Invalid arguments or missing inventory |

---

## Log Analysis

**File:** `scripts/log_analysis.sh`

Parses auth and system logs to surface security events: brute force attempts, privilege escalation, root login, invalid users, and account lockouts.

### Detection Categories

| Category | What It Finds |
|----------|---------------|
| `AUTH_FAILURE` | SSH and PAM auth failures |
| `BRUTE_FORCE` | IPs with failure count >= threshold |
| `INVALID_USER` | Login attempts with nonexistent usernames |
| `PRIVILEGE_ESCALATION` | `sudo` usage, `su` attempts |
| `ROOT_LOGIN` | Direct root login attempts |
| `ACCOUNT_LOCKOUT` | pam_faillock / pam_tally events |
| `SESSION_OPENED` | Accepted logins (audit trail) |
| `CRON_ANOMALY` | Cron activity and error records for review |

### Usage

```bash
# Auto-detect and analyze available auth logs
./scripts/log_analysis.sh

# Read recent journal entries on systems using systemd
bash scripts/log_analysis.sh --source journal --since "24 hours ago"

# Analyze a specific log file
./scripts/log_analysis.sh --file /var/log/auth.log.1

# Verbose output — include event detail, not just summary counts
./scripts/log_analysis.sh --source auth -v

# Strict mode — alert on 3+ failures from same IP (default: 5)
./scripts/log_analysis.sh --threshold 3

# JSON output for SIEM / alerting pipeline
./scripts/log_analysis.sh --source auth --format json | jq .

# Analyze Proxmox task log
./scripts/log_analysis.sh --file /var/log/pve/tasks/active

# Show help
./scripts/log_analysis.sh --help
```

### Reproduce the SSH exercise

```bash
bash scripts/log_analysis.sh --file tests/fixtures/ssh-signins.log --verbose
```

Expect five failures from one address and one successful key-based login from another. The default failure threshold is inclusive. [See the case study](https://www.michealbreedlove.com/auth-log-review.html) for the decision and follow-up steps.

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | No high-severity findings |
| `1` | High-severity events detected |
| `2` | Invalid arguments or inaccessible log |

---

## GitHub Actions CI

### Secret Scan Gate (`.github/workflows/secret-scan.yml`)

The Bash scanner runs on pushes and pull requests. It checks the current checkout, skips configured exclusions and fails the job on a match. Merging depends on the branch's required checks.

1. Open the GitHub Actions job and review the pattern, file and line number.
2. Download `secret-scan-results` for the JSON report.
3. Investigate potential credentials privately. Remove or rotate exposed credentials as appropriate. Keep documentation samples descriptive and generate synthetic test data at runtime. The script does not implement inline allowlists.

### Network Audit (``.github/workflows/network-audit.yml`)

Runs every Monday at 06:00 UTC, or on demand via **Actions → Network Audit → Run workflow**.

**Setup:**

1. Add a `docs/services.yaml` inventory file (see format above).
2. Optionally add GitHub secrets for OPNsense API access:
   - `OPNSENSE_HOST` — management IP/hostname
   - `OPNSENSE_KEY` — API key
   - `OPNSENSE_SECRET` — API secret
3. Audit results are uploaded as artifacts (retained 90 days).

---

## Homelab Integration

### Backup Pipeline Sanitization

The sanitize scripts are integrated into the nightly backup pipeline. Before Proxmox configs, Ansible vars, and OPNsense exports are committed to the Lab repository, they are piped through `sanitize.sh`:

```bash
#!/usr/bin/env bash
# /usr/local/bin/backup-and-sanitize.sh
# Runs nightly via cron to export and sanitize infra configs

EXPORT_DIR="/tmp/infra-export-$(date +%Y%m%d)"
REPO_DIR="/opt/lab-backup"

mkdir -p "$EXPORT_DIR"

# Export Proxmox storage config
cp /etc/pve/storage.cfg "$EXPORT_DIR/"

# Export OPNsense rules via API
./scripts/network_audit.sh \
  --opnsense-host "$OPNSENSE_HOST" \
  --opnsense-key "$OPNSENSE_KEY" \
  --opnsense-secret "$OPNSENSE_SECRET" \
  --export-rules "$EXPORT_DIR/opnsense-rules.json"

# Sanitize all exported files before committing
./scripts/sanitize.sh --dir "$EXPORT_DIR/" --in-place

# Commit to lab backup repo
cp -r "$EXPORT_DIR/"* "$REPO_DIR/configs/"
cd "$REPO_DIR" && git add configs/ && git commit -m "chore: nightly config backup $(date +%Y-%m-%d)"
```

### Weekly Audit Cron (without GitHub Actions)

For on-premises scheduled audits without GitHub Actions:

```bash
# /etc/cron.d/network-audit
# Run weekly network audit, log results
0 6 * * 1 root /opt/security-toolkit/scripts/network_audit.sh \
  --inventory /opt/security-toolkit/docs/services.yaml \
  --format json > /var/log/network-audit-$(date +\%Y\%m\%d).json 2>&1
```

### Log Analysis Cron

```bash
# /etc/cron.d/log-analysis
# Daily auth log review, alert if high-severity events found
0 7 * * * root /opt/security-toolkit/scripts/log_analysis.sh \
  --source auth --since "24 hours ago" --format json \
  > /var/log/log-analysis-$(date +\%Y\%m\%d).json 2>&1 \
  || echo "ALERT: High-severity auth events detected - check /var/log/log-analysis-$(date +%Y%m%d).json" \
  | mail -s "[SECURITY] Auth anomalies on $(hostname)" security@internal
```
