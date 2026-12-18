# Sentinel IDS

A desktop intrusion detection tool that reads network logs, identifies suspicious activity, and generates security alerts.

Load a CSV log from a firewall, VPN or authentication system and Sentinel IDS will validate every row, run its detection rules, and show you what it found: a dashboard of totals and charts, a list of alerts with evidence and a recommended response for each, and exports you can share.

![Sentinel IDS dashboard](docs/screenshot-dashboard.png)

## Features

- **Log importer** – choose a CSV file with a file picker. Every row is validated (timestamps, IP addresses, ports, event types); invalid rows are skipped and listed with their line number and the exact problem, and files that can't be used at all (wrong type, missing columns, empty, binary) get a clear error message.
- **Detection rules**
  - **Repeated failed logins** – brute-force / password-guessing attempts, escalated to *Critical* when the same source then logs in successfully.
  - **Possible port scans** – one source probing many ports on a host in a short time.
  - **Unusual connection volume** – one source making far more connections than normal (flooding, malware, data exfiltration).
- **Structured alerts** – each alert has an ID, timestamp, source IP, severity (Low / Medium / High / Critical), evidence and a recommended response.
- **Dashboard** – event totals, alert counts, a severity chart, an event timeline with alert markers, and a table of findings.
- **Alerts view** – filter by severity or rule, search, and read the full evidence for each finding.
- **Events view** – browse every parsed log entry and every skipped row.
- **Adjustable thresholds** – tune each rule in Settings and re-run detection instantly.
- **Export** – alerts as CSV, a full JSON report, or a self-contained HTML report you can open in any browser.
- **No dependencies** – the app uses only the Python standard library (tkinter), so it runs anywhere Python does.

![Alerts view](docs/screenshot-alerts.png)

## Getting started

You need **Python 3.10 or newer**. On Linux you may also need the Tk package (`sudo apt install python3-tk` on Ubuntu/Debian).

```bash
git clone https://github.com/GraysonGomes32/IDSApp.git
cd IDSApp

# create and activate a virtual environment
python -m venv .venv
# Windows:       .venv\Scripts\activate
# macOS / Linux: source .venv/bin/activate

# check Python works
python --version

# optional: tools for tests and packaging
pip install -r requirements.txt

# run the app
python main.py
```

Click **Try the sample attack log** to see it in action, or **Open log…** (Ctrl+O) to choose your own file. You can also pass a file straight in: `python main.py sample_logs/sample_attack.csv`.

## Log format

Logs are CSV files with a header row.

| Column | Required | Example | Notes |
| --- | --- | --- | --- |
| `timestamp` | yes | `2026-10-15 09:23:04` | Also accepts ISO 8601 (`2026-10-15T09:23:04Z`), `2026/10/15 09:23:04`, `10/15/2026 09:23:04` and Unix epoch seconds |
| `src_ip` | yes | `203.0.113.45` | IPv4 or IPv6 |
| `dst_ip` | yes | `10.0.0.5` | IPv4 or IPv6 |
| `dst_port` | yes | `22` | 0–65535 |
| `protocol` | yes | `TCP` | TCP, UDP, ICMP; anything else is recorded as OTHER |
| `event_type` | yes | `login_failure` | `login_success`, `login_failure`, `connection`, `connection_denied` |
| `src_port` | no | `51234` | |
| `username` | no | `admin` | |
| `bytes` | no | `48211` | |

Common alternative column names (`source_ip`, `dest_port`, `action`, `user`, …) and event names (`failed_login`, `deny`, `drop`, `allow`, …) are recognised automatically.

```csv
timestamp,src_ip,dst_ip,dst_port,protocol,event_type,username
2026-10-15 09:23:04,203.0.113.45,10.0.0.5,22,TCP,login_failure,admin
2026-10-15 09:23:07,203.0.113.45,10.0.0.5,22,TCP,login_failure,root
```

### Sample logs

| File | What it contains |
| --- | --- |
| `sample_logs/sample_attack.csv` | Two hours of normal office traffic plus an SSH brute force that succeeds, slow RDP password guessing, a port scan of two servers, and a large traffic burst from one workstation |
| `sample_logs/sample_normal.csv` | Normal traffic only – should produce no alerts |
| `sample_logs/sample_invalid_rows.csv` | A few good rows and several broken ones, to see the validation messages |

Regenerate them with `python scripts/generate_sample_logs.py`.

## Detection rules

All thresholds can be changed in **Settings** (or with command-line flags).

| Rule | Triggers when | Severity |
| --- | --- | --- |
| Repeated failed logins | ≥ 5 failed logins from one source within 300 s | Medium; High at 2× the threshold; **Critical** if that source then logs in successfully |
| Possible port scan | ≥ 15 different ports probed on one host within 60 s | Medium; High at 3× the threshold or if several hosts were scanned; **Critical** if both |
| Unusual connection volume | ≥ 100 connections from one source within 60 s | Low; Medium at 2×; High at 5× |

Each rule reports the busiest window it found for each source, so one attacker produces one clear alert rather than hundreds of duplicates.

## Command line

The detection engine also works without the window, which is handy for scripts and scheduled jobs:

```bash
python ids.py sample_logs/sample_attack.csv
python ids.py firewall.csv --html report.html --json report.json --csv alerts.csv
python ids.py firewall.csv --failed-login-threshold 10 --port-scan-window 120
```

The exit code is `0` when nothing was found, `1` when there are alerts, and `2` when the file can't be read.

## Running the tests

```bash
pip install -r requirements.txt
python -m pytest
```

The tests cover the parser, every detection rule, alert structure, exports, the command line and the desktop window itself (the window tests are skipped automatically on machines with no display, or when `SENTINEL_SKIP_GUI_TESTS=1` is set; on a headless Linux server run them with `xvfb-run -a python -m pytest`).

## Packaging

Build a stand-alone app that runs without Python installed:

```bash
pip install -r requirements.txt
pyinstaller sentinel_ids.spec
```

The result is in `dist/` – `SentinelIDS.exe` on Windows, `SentinelIDS.app` on macOS, `SentinelIDS` on Linux. PyInstaller builds for the system it runs on, so build on each platform you want to support.

### Publishing a release

Publishing a GitHub Release (Releases → *Draft a new release*, with a new tag such as `v1.1.0`) builds the app on Windows, macOS and Linux with GitHub Actions and attaches the downloads to that release a few minutes later. To rebuild the downloads for an existing release, run the **Release** workflow from the Actions tab and enter its tag.

## Project structure

```
IDSApp/
├── main.py                 # desktop window (tkinter)
├── ids.py                  # parser, detection rules, alerts, exports, CLI
├── requirements.txt        # test + packaging tools (the app itself needs none)
├── sentinel_ids.spec       # PyInstaller build recipe
├── assets/                 # app icon
├── sample_logs/            # example CSV logs
├── scripts/                # sample log generator
├── tests/                  # pytest suite
├── docs/                   # screenshots
└── .github/workflows/      # CI tests and release builds
```
