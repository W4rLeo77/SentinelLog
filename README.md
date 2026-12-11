# SentinelLog

A local, lightweight OpenSSH authentication log analyser with a deterministic
security detection engine.

SentinelLog parses traditional OpenSSH syslog entries, detects suspicious
authentication patterns using three explainable rules, and produces structured
alerts with traceable supporting evidence.

It is intended as a practical learning project and local security analysis
tool — not a production SIEM or a replacement for a full security operations
platform.

---

## Contents

- [Problem statement](#problem-statement)
- [Project objectives](#project-objectives)
- [Current features](#current-features)
- [Architecture overview](#architecture-overview)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Installation](#installation)
- [Running the detection engine](#running-the-detection-engine)
- [Detection rules](#detection-rules)
- [Detection thresholds and window semantics](#detection-thresholds-and-window-semantics)
- [Synthetic datasets](#synthetic-datasets)
- [Running the tests](#running-the-tests)
- [Current limitations](#current-limitations)
- [Security and privacy considerations](#security-and-privacy-considerations)
- [Future development](#future-development)
- [Project status](#project-status)

---

## Problem statement

SSH brute-force attacks, credential spray attempts, and account takeover
patterns appear regularly in Linux authentication logs. Reading raw syslog
files manually is time-consuming and error-prone.

SentinelLog automates the detection of these common patterns by applying
deterministic, configurable rules to parsed log data and returning structured
alerts with the specific log lines that triggered them.

---

## Project objectives

- Parse and normalise OpenSSH syslog authentication messages into structured
  Python objects.
- Detect brute-force attempts, successful logins after repeated failures, and
  credential spray patterns using three transparent, threshold-based rules.
- Produce structured alerts that identify the source IP, relevant usernames,
  time window, and the exact supporting log events.
- Make every detection decision traceable: an analyst can inspect which log
  lines triggered each alert.
- Include reproducible synthetic datasets for testing and demonstration.
- Provide clear documentation for installation, use, and testing.

---

## Current features

**Milestone 1 — OpenSSH authentication log parser**

- Parses five traditional OpenSSH syslog message formats.
- Produces `AuthEvent` objects with validated fields: timestamp (UTC-aware),
  source IP (canonicalised), source port, username, authentication method, and
  `is_invalid_user` flag.
- Assigns a deterministic `event_id` (SHA-256) to each parsed line.
- Preserves the original raw log line for evidence traceability.
- Classifies every input line as `parsed`, `malformed`, or `unsupported` with
  no silent discard.

**Milestone 2 — Deterministic detection engine**

- Three detection rules: SOC-001 (brute-force), SOC-002 (success after
  failures), SOC-003 (credential spray).
- Configurable thresholds and rolling time window via `DetectionConfig`.
- Each alert carries a deterministic `alert_id` (SHA-256), evidence event IDs,
  `first_seen` and `last_seen` timestamps, severity, and a plain-language
  description.
- Out-of-order events are sorted before processing.
- Evidence is deduplicated by `event_id` before threshold evaluation.
- Six synthetic datasets covering normal activity, brute-force, success after
  failures, credential spray, mixed scenarios, and window boundary edge cases.
- 174 automated tests (67 parser, 107 detection).

---

## Architecture overview

```
┌─────────────────────────────────────────────────────────────────┐
│  Caller                                                         │
│                                                                 │
│  raw_lines = open("auth.log").readlines()                       │
│                                                                 │
│  parse_result = parse_lines(raw_lines, reference_year=2024)     │
│                       │                                         │
│                       ▼                                         │
│            ┌──────────────────┐                                 │
│            │   auth_parser    │  parser/auth_parser.py          │
│            │                  │                                 │
│            │  ParseResult     │                                 │
│            │    .events       │  list[AuthEvent]                │
│            │    .parsed_count │                                 │
│            │    .malformed    │                                 │
│            │    .unsupported  │                                 │
│            └──────────────────┘                                 │
│                       │                                         │
│                       ▼                                         │
│            ┌──────────────────┐                                 │
│            │ DetectionEngine  │  detection/detection_engine.py  │
│            │    .run(events)  │                                 │
│            │                  │                                 │
│            │  DetectionResult │                                 │
│            │    .alerts       │  list[Alert]                    │
│            │    .soc001_...   │                                 │
│            └──────────────────┘                                 │
└─────────────────────────────────────────────────────────────────┘
```

Both modules are stateless and pure in-memory. Neither performs file I/O or
database operations. The caller is responsible for reading files and passing
the lines to the parser.

---

## Technology stack

| Component | Technology |
|---|---|
| Language | Python 3.14 |
| Parser | Standard library (`re`, `hashlib`, `ipaddress`, `datetime`) |
| Detection | Standard library (`hashlib`, `collections`, `datetime`) |
| Tests | `pytest` |
| Future persistence | `sqlite3` (stdlib, not yet implemented) |
| Future dashboard | `streamlit`, `plotly` (not yet implemented) |

No external dependencies are required to run the parser or detection engine.
`pytest` is required only for the test suite.

---

## Project structure

```
SentinelLog/
├── parser/
│   ├── __init__.py
│   └── auth_parser.py          # OpenSSH log parser
├── detection/
│   ├── __init__.py
│   └── detection_engine.py     # Deterministic detection engine
├── tests/
│   ├── __init__.py
│   ├── test_parser.py          # 67 parser tests
│   └── test_detection.py       # 107 detection tests
├── data/
│   └── samples/
│       ├── 01_normal.log       # Baseline: no alerts expected
│       ├── 02_brute_force.log  # SOC-001 trigger
│       ├── 03_success_after_failures.log  # SOC-001 + SOC-002
│       ├── 04_username_spray.log          # SOC-001 + SOC-003
│       ├── 05_mixed_activity.log          # All three rules
│       ├── 06_boundary_cases.log          # Window boundary edge cases
│       └── README.md           # Dataset documentation
├── sentinellog_evidence_check.py  # Standalone evidence integrity checker
├── manual_parser_test.py          # Standalone manual parser test script
├── pytest.ini                  # testpaths = tests
├── requirements.txt
├── DEVELOPMENT.md              # Developer documentation
├── TESTING.md                  # Testing guide
└── README.md                   # This file
```

---

## Installation

### Requirements

- **Linux** (developed and tested on Arch Linux)
- **Python 3.14** or later
- **Git**
- **Fish shell** (commands below use Fish syntax; Bash users can substitute
  `source .venv/bin/activate` instead of `source .venv/bin/activate.fish`)

Arch Linux uses PEP 668 pip restrictions. Always use the project virtual
environment; do not install packages globally.

### Step 1 — Clone the repository

```bash
git clone https://github.com/W4rLeo77/SentinelLog.git
cd SentinelLog
```

### Step 2 — Create the virtual environment

```bash
python -m venv .venv
```

### Step 3 — Activate the virtual environment

**Fish shell:**

```fish
source .venv/bin/activate.fish
```

**Bash/Zsh:**

```bash
source .venv/bin/activate
```

Confirm activation:

```bash
which python
# Expected: /path/to/SentinelLog/.venv/bin/python
```

### Step 4 — Install dependencies

```bash
pip install -r requirements.txt
```

The parser and detection engine use only the Python standard library. `pytest`
is the only dependency needed to run the tests. `streamlit` and `plotly` are
listed in `requirements.txt` for future dashboard work and are not required
for the current parser and detection functionality.

---

## Running the detection engine

The parser and detection engine operate on in-memory Python objects. The
caller reads a log file, passes the lines to the parser, and passes the
parsed events to the detection engine.

Save the following as a `.py` file and run it from the project root with the
virtual environment active:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

YEAR = 2024  # supply the year for the syslog timestamps

with open("data/samples/02_brute_force.log") as f:
    raw_lines = f.readlines()

parse_result = parse_lines(raw_lines, reference_year=YEAR)

print(f"Total lines   : {parse_result.total_lines}")
print(f"Parsed        : {parse_result.parsed_count}")
print(f"Malformed     : {parse_result.malformed_count}")
print(f"Unsupported   : {parse_result.unsupported_count}")
print()

engine = DetectionEngine()
detection_result = engine.run(parse_result.events)

print(f"SOC-001 alerts: {detection_result.soc001_alerts}")
print(f"SOC-002 alerts: {detection_result.soc002_alerts}")
print(f"SOC-003 alerts: {detection_result.soc003_alerts}")
print()

for alert in detection_result.alerts:
    print(f"[{alert.rule_id}] {alert.severity}")
    print(f"  Source IP : {alert.source_ip}")
    if alert.username:
        print(f"  Username  : {alert.username}")
    if alert.targeted_usernames:
        print(f"  Targets   : {', '.join(alert.targeted_usernames)}")
    print(f"  Window    : {alert.first_seen.strftime('%H:%M:%S')} → "
          f"{alert.last_seen.strftime('%H:%M:%S')}")
    print(f"  Evidence  : {alert.evidence_count} events")
    print(f"  {alert.description}")
    print()
```

Run it from the project root:

```bash
python run_detection.py
```

### Using a custom detection configuration

```python
from detection.detection_engine import DetectionEngine, DetectionConfig

cfg = DetectionConfig(
    failure_threshold=3,   # trigger after 3 failures (default: 5)
    username_threshold=3,  # trigger after 3 distinct usernames (default: 5)
    window_minutes=3,      # rolling window width in minutes (default: 5)
)
engine = DetectionEngine(cfg)
```

All three threshold values must be ≥ 1. Passing 0 or a negative value raises
`ValueError`.

---

## Detection rules

### SOC-001 — Brute-force authentication attempts

**Trigger:** ≥ `failure_threshold` failed authentication attempts from the
same source IP within a rolling `window_minutes`-minute window.

**Severity:** HIGH

**What it means:** A single IP address produced an unusually high number of
failed logins in a short time. This pattern is consistent with automated
brute-force or password-guessing activity.

**What it does not mean:** An account has been compromised, or the activity
was definitely malicious. Many legitimate tools and misconfigured clients can
produce authentication failures.

---

### SOC-002 — Successful authentication after repeated failures

**Trigger:** A successful login for the same `(source_ip, username)` pair
occurs within `window_minutes` minutes after ≥ `failure_threshold` failed
attempts for the same pair.

**Severity:** HIGH

**What it means:** An IP that failed repeatedly for a specific username
subsequently succeeded. This pattern warrants investigation, as it may indicate
a successful brute-force login.

**What it does not mean:** An account has been taken over. Many legitimate
users mistype passwords before succeeding.

---

### SOC-003 — Multiple-username targeting (credential spray)

**Trigger:** ≥ `username_threshold` distinct usernames are targeted by failed
authentication attempts from the same source IP within a rolling
`window_minutes`-minute window.

**Severity:** MEDIUM

**What it means:** A single IP address attempted to authenticate using many
different usernames in a short time. This pattern is consistent with a
credential spray — trying a common password against many accounts rather than
many passwords against one account.

**What it does not mean:** Any specific account has been compromised, or the
usernames tried are valid accounts on the system.

---

## Detection thresholds and window semantics

Default thresholds (all configurable):

| Parameter | Default | Applies to |
|---|---|---|
| `failure_threshold` | 5 | SOC-001, SOC-002 |
| `username_threshold` | 5 | SOC-003 |
| `window_minutes` | 5 | All three rules |

**Window boundary behaviour:**

- The rolling window is **inclusive on both ends**: an event at exactly
  `anchor_time + window_minutes` **is included**.
- SOC-002 `window_start` is inclusive: a failure at exactly
  `success_time − window_minutes` qualifies.
- SOC-002 requires failures to be **strictly earlier** than the success:
  a failure sharing the exact same timestamp as the success is excluded.

These are project-defined thresholds intended for demonstration and tuning. A
threshold of 5 failures in 5 minutes is not a universal security standard.

---

## Synthetic datasets

Six synthetic log files are included under `data/samples/`. All use fictional
usernames and addresses from the RFC 5737 documentation range (`203.0.113.x`)
or RFC 1918 private ranges (`10.0.0.x`). No real authentication data is
included.

| File | Scenario | Expected alerts |
|---|---|---|
| `01_normal.log` | Normal activity — no suspicious patterns | None |
| `02_brute_force.log` | 5 failures from one IP within 3 minutes | SOC-001 × 1 |
| `03_success_after_failures.log` | 5 failures then success within 5 minutes | SOC-001 × 1, SOC-002 × 1 |
| `04_username_spray.log` | 5 distinct usernames from one IP within 3 minutes | SOC-001 × 1, SOC-003 × 1 |
| `05_mixed_activity.log` | Normal traffic plus two independent suspicious patterns | SOC-001 × 2, SOC-002 × 1, SOC-003 × 1 |
| `06_boundary_cases.log` | Four sub-cases testing exact 5-minute window boundaries | SOC-001 × 3, SOC-002 × 1 |

See [`data/samples/README.md`](data/samples/README.md) for full scenario
descriptions and expected parser/detection counts.

---

## Running the tests

Activate the virtual environment, then from the project root:

```bash
# Run all tests
python -m pytest -v

# Parser tests only (67 tests)
python -m pytest tests/test_parser.py -v

# Detection tests only (107 tests)
python -m pytest tests/test_detection.py -v

# Compile-check all Python source
python -m compileall -q .
```

**Expected results:** 174 tests pass, 0 failures, 0 warnings. `compileall`
produces no output.

See [`TESTING.md`](TESTING.md) for the complete testing guide, including
dataset verification commands and evidence inspection examples.

---

## Current limitations

| Limitation | Notes |
|---|---|
| **Traditional syslog format only** | Lines with ISO 8601 timestamps, journald format, or RFC 5424 headers are classified `"unsupported"` |
| **No year in syslog timestamps** | The caller must supply `reference_year`; the parser never infers it from the system clock |
| **Year-boundary files** | A log file spanning 31 Dec → 1 Jan requires the caller to split input or manage `reference_year` per batch |
| **Event ID uniqueness** | `event_id` is unique within one parse call, not globally. Two uploads of the same file at the same line positions produce identical IDs. A future persistence layer must include an upload/run discriminator |
| **Alert ID uniqueness** | `alert_id` is deterministic from evidence; re-processing identical evidence produces the same ID |
| **Overlapping windows** | For a sustained brute-force, each qualifying anchor position produces one alert candidate; alert deduplication by `alert_id` collapses windows with identical evidence, but windows with different evidence each produce a separate alert |
| **Algorithm complexity** | O(n²) per source IP; acceptable for file-upload batch sizes but not for large streaming inputs |
| **No persistence** | Alerts are not stored to a database (Milestone 3, not yet implemented) |
| **No dashboard** | Streamlit dashboard not yet implemented |
| **No real-time monitoring** | The engine processes a complete batch at once |
| **No automated remediation** | SentinelLog does not block IPs, disable accounts, or take any protective action |

---

## Security and privacy considerations

- Authentication logs may contain usernames, hostnames, source IP addresses,
  and timing information. Treat them as potentially sensitive.
- Do not commit real authentication logs to version control. The `.gitignore`
  excludes common real-log filenames and locations.
- SentinelLog never executes log content (`eval` / `exec` are not used).
- IP addresses are validated via Python's `ipaddress` module; they are never
  interpolated into shell commands or SQL queries.
- The raw log line is preserved in `AuthEvent.raw_line` for evidence
  traceability, but it is not stored to any database in the current version.
- Detection alerts describe patterns in log data. They do not identify
  individuals, establish malicious intent, or confirm account compromise.
- Severity labels (`HIGH`, `MEDIUM`) are SentinelLog policy choices. They are
  not universal security classifications.

---

## Future development

The planned V1 completion steps are:

- **Milestone 3:** Incident generation and SQLite persistence — save analysis
  runs and their alerts to a local database, with run isolation to prevent
  cross-upload collisions.
- **Milestone 4:** Streamlit dashboard — upload log files, view parsed results,
  browse alerts, inspect evidence, and explore incident history.

Possible V2 features (not committed, not in scope):

- ISO 8601 and journald log format support.
- Year-boundary detection.
- LLM-assisted alert explanation (deliberately excluded from V1).
- Multi-file correlation.

---

## Project status

| Component | Status |
|---|---|
| OpenSSH log parser | ✅ Complete — Milestone 1 approved |
| Deterministic detection engine | ✅ Complete — Milestone 2 approved |
| Synthetic test datasets | ✅ Complete — 6 datasets, 138 evidence checks |
| Automated tests | ✅ 174 passing |
| SQLite persistence | 🔲 Planned — Milestone 3 |
| Streamlit dashboard | 🔲 Planned — Milestone 4 |

SentinelLog V1 is an active development project. The parser and detection
engine are stable and fully tested. The persistence and dashboard layers have
not been implemented yet.
