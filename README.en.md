[한국어](README.md) | [English](README.en.md)

# home-net-audit

A lightweight security audit tool for Windows, macOS, Linux, NAS, and Raspberry Pi environments that automatically checks a home network for unauthorized devices and open ports **using only the Python 3 standard library, with no separate package installation**.

> **Use only on networks you manage.** This tool is made to check only the private network of your home or an office you manage (e.g., `192.168.0.0/24`). It rejects public address ranges and ranges larger than `/22` before running. Checking someone else's network without permission can cause legal problems.

## Key Features

- **Active device discovery on the internal network and offline OUI manufacturer identification**: Scans the local subnet (`/24`) with parallel pings and parses the OS ARP table (`arp -a` / `ip neigh`) to collect IP/MAC addresses, hostnames, and manufacturers (Apple, Samsung, Intel, Raspberry Pi, Synology, QNAP, TP-Link, ASUS, Netgear, EFM/ipTIME, LG, Espressif, etc., and randomized MACs).
- **Detection of unauthorized/new devices and status changes**: Compares against the baseline list (`known_devices.json`) to immediately warn about unregistered new devices (MACs), and also records existing devices' IP changes (`ip_changes`) and offline devices (`offline_devices`).
- **Open port and high-risk port checks**: Checks 15 major TCP ports (FTP, SSH, Telnet, SMB, RDP, VNC, etc.) to detect newly opened ports relative to the baseline and high-risk ports.
- **Automatic report saving/retention management and webhook alerts**: Saves timestamped text/JSON reports in the `audit_reports/` folder, manages the number retained with `--keep-reports`, and sends a summary alert to an external public HTTPS Slack/Discord webhook when anomalies are found.

## Quick Start

### 1. Initialize the baseline list (first time only)

With only the normal devices in your home connected, create the baseline list (`known_devices.json`).

```bash
python3 home_net_audit.py --init
```

### 2. Run a regular security check

```bash
python3 home_net_audit.py
```

- Returns exit code `0` if there are no anomalies, `2` if an unauthorized device, new port, or unapproved high-risk port is found, and `1` for invalid options or a corrupted baseline file error.
- High-risk ports already allowed in the baseline list (e.g., a NAS's SMB 445) are shown in the report for reference only. Add `--strict` if you want to be warned every time.

### 3. Send a webhook alert when anomalies are found

```bash
python3 home_net_audit.py --webhook-url "https://hooks.slack.com/services/..."
```

### 4. Approve newly added normal devices

You can selectively approve only specific MAC addresses (`--approve`, can be specified multiple times) or approve all discovered changes (`--approve-all`).

```bash
python3 home_net_audit.py --approve A4:2B:B0:11:22:33
python3 home_net_audit.py --approve-all
```

## Main Options

| Option | Description | Default |
| :--- | :--- | :--- |
| `--subnet` | Private subnet CIDR to check (e.g., `192.168.0.0/24`, max `/22`) | Auto-detected from local IP |
| `--ports` | List of TCP ports to check (comma-separated, ranges like `8000-8010` allowed, max 1,024) | 15 major ports |
| `--baseline` | Path to the baseline device list JSON file | `known_devices.json` |
| `--report-dir` | Folder for saving check reports | `audit_reports` |
| `--keep-reports N` | Keep only the most recent `N` reports (`.txt`/`.json` pairs) and delete older reports | No limit |
| `--init` | Save the current network state as a new baseline list | `false` |
| `--approve MAC` | Selectively approve only the device/ports of a specific MAC address into the baseline list (can be specified repeatedly) | None |
| `--approve-all` | Approve new devices/ports into the baseline list in bulk | `false` |
| `--strict` | Warn every time (exit code 2) even for high-risk ports allowed in the baseline list | `false` |
| `--json` | Also save a `.json` report with the same name | `false` |
| `--no-public-ip` | Skip external public IP lookup (fully offline check) | `false` |
| `--webhook-url` | Slack/Discord alert webhook URL (only external public `https://` allowed, redirects blocked) | None |
| `--always-notify` | Send a webhook alert even when there are no anomalies | `false` |
| `--timeout` | Port check timeout (seconds, 0.1–10) | `0.5` |

## Registering Scheduled Automatic Runs

- **Linux / macOS / NAS (`crontab -e`, daily at 9 a.m.)**:
  ```cron
  0 9 * * * /usr/bin/python3 /path/home_net_audit.py --keep-reports 30 --webhook-url "WEBHOOK_URL"
  ```
- **Windows (administrator PowerShell, daily at 9 a.m.)**:
  ```powershell
  schtasks /create /tn "HomeNetAudit" /tr "python C:\path\home_net_audit.py --keep-reports 30" /sc daily /st 09:00
  ```

## Good to Know

- `known_devices.json` and `audit_reports/` contain the IP/MAC addresses of devices in your home. They are in `.gitignore`, so do not upload them to the repository.
- If the baseline list file is corrupted, the tool stops with exit code `1` without overwriting it, to prevent data loss. Back it up, then recreate it with `--init`.
- Devices whose MAC is not found in the ARP table are recorded as `UNKNOWN_MAC_<IP>`. Such devices may look like new devices if their IP changes.
- If you don't want the external public IP lookup (`api.ipify.org`), use `--no-public-ip`.

## Tests and Lint

Unit tests and lint that do not touch the real network.

```bash
python3 -m unittest discover -s tests -v
ruff check .
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute and for contributions that are not accepted (e.g., attack features).

## License

This project follows the [MIT License](LICENSE).
