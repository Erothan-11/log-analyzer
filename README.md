# Log Analyzer

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnu-bash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)

A security log analyzer for Linux servers. Pure Bash, no external dependencies.

**Author:** Fran Rudes ([@Erothan-11](https://github.com/Erothan-11))

---

## Features

- Color-coded terminal output with **[ALERT]**, **[WARN]**, and **[INFO]** severity levels
- Automatic log file detection (Debian/Ubuntu and RHEL/CentOS paths)
- Summary dashboard with totals at the end of each run
- Optional report export to file

## Detection Capabilities

| Category | What it detects |
|---|---|
| **Auth — SSH** | Failed login attempts, successful logins (password & key), top source IPs |
| **Auth — Brute force** | IPs with more than 10 failed login attempts |
| **Auth — Sudo** | Sudo command usage, failed sudo authentication |
| **Auth — Users** | User creation, modification, password changes |
| **Syslog — Errors** | Error, critical, emergency, and fatal messages grouped by service |
| **Syslog — Services** | Service starts, stops, restarts, and reloads |
| **Syslog — Kernel** | Kernel errors, bugs, panics |
| **Syslog — OOM** | Out-of-memory killer invocations |
| **Web — Traffic** | Top requesting IP addresses |
| **Web — SQLi** | SQL injection patterns (`UNION SELECT`, `OR 1=1`, `information_schema`, etc.) |
| **Web — XSS** | Cross-site scripting patterns (`<script>`, `javascript:`, event handlers) |
| **Web — Path traversal** | Directory traversal attempts (`../`, encoded variants) |
| **Web — HTTP errors** | 4xx client errors and 5xx server errors with breakdown by status code |
| **Web — User agents** | Suspicious tools (sqlmap, nikto, nmap, dirbuster, hydra, wpscan, nuclei, etc.) |

## Requirements

- Bash 4.0+
- Root privileges (reads protected log files)
- Standard GNU coreutils (`grep`, `sort`, `uniq`, `wc`, `awk`, `head`, `tee`)

## Installation

```bash
git clone https://github.com/Erothan-11/log-analyzer.git
cd log-analyzer
chmod +x loganalyzer.sh
```

## Usage

```
sudo ./loganalyzer.sh [OPTIONS]

Options:
  --auth          Analyze authentication logs
  --syslog        Analyze syslog / messages
  --web           Analyze web-server access logs
  --all           Analyze all of the above
  --top N         Number of top entries to display (default: 10)
  --output FILE   Write report to FILE (in addition to stdout)
  -h, --help      Show help message
```

### Examples

Analyze everything with default settings:

```bash
sudo ./loganalyzer.sh --all
```

Check only auth logs and show the top 20 entries per category:

```bash
sudo ./loganalyzer.sh --auth --top 20
```

Analyze web logs and save the report:

```bash
sudo ./loganalyzer.sh --web --output /tmp/web-report.txt
```

Combine auth and syslog analysis:

```bash
sudo ./loganalyzer.sh --auth --syslog
```

Full scan with export:

```bash
sudo ./loganalyzer.sh --all --top 50 --output /var/log/security-audit.txt
```

## Log File Locations

The script automatically detects log files from these paths:

| Log type | Primary path | Fallback path |
|---|---|---|
| Auth | `/var/log/auth.log` | `/var/log/secure` |
| Syslog | `/var/log/syslog` | `/var/log/messages` |
| Web | `/var/log/nginx/access.log` | `/var/log/apache2/access.log` |

## License

This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.en.html).

```
Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later
```
