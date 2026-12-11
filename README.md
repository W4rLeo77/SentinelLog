# SentinelLog

A lightweight command-line tool that reads OpenSSH authentication logs,
detects suspicious login patterns, and prints structured alerts you can
inspect and act on.

---

## What it does

SentinelLog analyses SSH authentication log files and flags three types of
suspicious activity:

| Rule | What it detects | Severity |
|---|---|---|
| **Brute-force** | Many failed login attempts from the same IP in a short window | HIGH |
| **Login after failures** | A successful login following repeated failures from the same IP and username | HIGH |
| **Credential spray** | One IP trying many different usernames in a short window | MEDIUM |

Every alert includes the source IP, the time window, and the number of events
that triggered it.

---

## Requirements

- Python 3.10 or later
- Linux or macOS
- Git

---

## Installation

```bash
git clone https://github.com/W4rLeo77/SentinelLog.git
cd SentinelLog
python -m venv .venv
```

Activate the virtual environment:

```bash
# Bash / Zsh
source .venv/bin/activate

# Fish
source .venv/bin/activate.fish
```

Install and register the `sentinellog` command:

```bash
pip install -e .
```

---

## Usage

```
sentinellog <logfile> [options]
```

```bash
sentinellog /var/log/auth.log
```

By default SentinelLog assumes the log was recorded in the current year.
If you are analysing an older file, pass `--year`:

```bash
sentinellog auth.log --year 2024
```

### Options

| Option | Default | Description |
|---|---|---|
| `--year YEAR` | current year | Year the log was recorded |
| `--failure-threshold N` | 5 | Failures from the same IP to trigger an alert |
| `--username-threshold N` | 5 | Distinct usernames from the same IP to trigger a spray alert |
| `--window MINUTES` | 5 | Rolling detection window in minutes |

### Example output

```
Analysed  16 auth events from 37 lines
Alerts    4

Alert 1
  Rule      SOC-001 — Brute-force authentication attempts
  Severity  HIGH
  Source IP 203.0.113.100
  Window    2024-12-10 17:00:10 → 17:02:50 UTC
  Evidence  5 events
  Detail    5 failed authentication attempt(s) from 203.0.113.100 detected
            within a 5-minute window. This pattern is consistent with a
            brute-force attempt but does not confirm one.

Alert 2
  Rule      SOC-003 — Multiple username targeting
  Severity  MEDIUM
  Source IP 203.0.113.101
  Targets   grace, heidi, ivan, judy, kevin
  Window    2024-12-10 17:10:00 → 17:12:40 UTC
  Evidence  5 events
  Detail    5 distinct username(s) targeted from 203.0.113.101 within a
            5-minute window. This pattern is consistent with a credential
            spray but does not confirm one.
```

---

## Sample log files

Six synthetic log files are included in `data/samples/` for testing and
demonstration. They contain no real usernames or IP addresses.

```bash
sentinellog data/samples/02_brute_force.log --year 2024
sentinellog data/samples/05_mixed_activity.log --year 2024
```

| File | Scenario |
|---|---|
| `01_normal.log` | Normal activity — no alerts expected |
| `02_brute_force.log` | Brute-force attempt from one IP |
| `03_success_after_failures.log` | Repeated failures followed by a successful login |
| `04_username_spray.log` | One IP targeting many different usernames |
| `05_mixed_activity.log` | Mix of normal and suspicious activity |
| `06_boundary_cases.log` | Edge cases at the exact boundary of the detection window |

---

## Running the tests

```bash
python -m pytest -v
```

174 tests cover the parser and detection engine. All should pass.

---

## Project structure

```
SentinelLog/
├── sentinellog.py            # CLI entry point
├── parser/
│   └── auth_parser.py        # Parses OpenSSH syslog lines into structured events
├── detection/
│   └── detection_engine.py   # Applies detection rules and produces alerts
├── tests/
│   ├── test_parser.py        # 67 parser tests
│   └── test_detection.py     # 107 detection tests
├── data/samples/             # Synthetic log files for testing
├── pyproject.toml            # Package and entry point definition
├── requirements.txt
└── README.md
```

---

## Important notes

- **SentinelLog processes log files you provide.** It does not monitor your
  system in real time and does not connect to any network.
- **Alerts are observations, not conclusions.** A HIGH severity alert means
  the pattern matches a known attack signature — it does not confirm that an
  account was compromised.
- **Do not commit real log files.** Authentication logs may contain sensitive
  data. The `.gitignore` already excludes common log filenames.
- **The year is not in syslog timestamps.** Syslog does not record the year.
  Pass `--year` when analysing logs from a previous year.

---

## License

This project does not currently have a license. All rights reserved until one
is added.
