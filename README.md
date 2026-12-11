# SentinelLog

A lightweight tool that reads OpenSSH authentication logs, detects suspicious
login patterns, and produces structured alerts you can inspect and act on.

---

## What it does

SentinelLog analyses SSH authentication log files and flags three types of
suspicious activity:

| Rule | What it detects | Severity |
|---|---|---|
| **Brute-force** | Many failed login attempts from the same IP in a short window | HIGH |
| **Login after failures** | A successful login following repeated failures from the same IP and username | HIGH |
| **Credential spray** | One IP trying many different usernames in a short window | MEDIUM |

Every alert includes the source IP, the time window, and the exact log lines
that triggered it — so you can verify the finding yourself.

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

**Activate the virtual environment:**

```bash
# Bash / Zsh
source .venv/bin/activate

# Fish
source .venv/bin/activate.fish
```

**Install dependencies:**

```bash
pip install -r requirements.txt
```

> The parser and detection engine have no external dependencies.
> `pytest` is the only package required to run the tests.

---

## Quick start

Create a file called `run.py` in the project root with the following content,
then run it with `python run.py`:

```python
from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

with open("data/samples/02_brute_force.log") as f:
    lines = f.readlines()

# Provide the year the log file was recorded (syslog does not include it)
result = parse_lines(lines, reference_year=2024)

engine = DetectionEngine()
detection = engine.run(result.events)

for alert in detection.alerts:
    print(f"[{alert.rule_id}] {alert.severity} — {alert.source_ip}")
    print(f"  {alert.description}")
    print(f"  Window : {alert.first_seen.strftime('%H:%M:%S')} → {alert.last_seen.strftime('%H:%M:%S')}")
    print(f"  Events : {alert.evidence_count}")
    print()
```

You can swap in any of the included sample files or point to your own log.

---

## Adjusting detection thresholds

The default thresholds are 5 failures or 5 distinct usernames within a 5-minute
rolling window. You can change these for your environment:

```python
from detection.detection_engine import DetectionEngine, DetectionConfig

cfg = DetectionConfig(
    failure_threshold=3,   # number of failures before alerting
    username_threshold=4,  # number of distinct usernames before alerting
    window_minutes=10,     # rolling time window in minutes
)
engine = DetectionEngine(cfg)
```

All values must be 1 or greater.

---

## Sample log files

Six synthetic log files are included in `data/samples/` for testing and
demonstration. They contain no real usernames or IP addresses — all addresses
are from the RFC 5737 documentation range (`203.0.113.x`).

| File | Scenario |
|---|---|
| `01_normal.log` | Normal activity — no alerts expected |
| `02_brute_force.log` | Brute-force attempt from one IP |
| `03_success_after_failures.log` | Repeated failures followed by a successful login |
| `04_username_spray.log` | One IP targeting many different usernames |
| `05_mixed_activity.log` | Mix of normal and suspicious activity |
| `06_boundary_cases.log` | Edge cases at the exact edge of the detection window |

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
├── parser/
│   └── auth_parser.py        # Parses OpenSSH syslog lines into structured events
├── detection/
│   └── detection_engine.py   # Applies detection rules and produces alerts
├── tests/
│   ├── test_parser.py        # 67 parser tests
│   └── test_detection.py     # 107 detection tests
├── data/samples/             # Synthetic log files for testing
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
- **The year is not in syslog timestamps.** You must supply `reference_year`
  when calling `parse_lines`. Use the year the log file was recorded.

---

## License

This project does not currently have a license. All rights reserved until one
is added.
