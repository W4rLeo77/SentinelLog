# SentinelLog V1 — Testing Guide

This document explains how to run every test and verification step for
SentinelLog V1 on Arch Linux using the Fish shell.

For installation and setup see [`README.md`](README.md).  
For module documentation see [`DEVELOPMENT.md`](DEVELOPMENT.md).

---

## Contents

- [Prerequisites](#prerequisites)
- [Automated test suite](#automated-test-suite)
- [Compilation check](#compilation-check)
- [Running the synthetic datasets](#running-the-synthetic-datasets)
- [Evidence integrity check](#evidence-integrity-check)
- [Inspecting alert evidence](#inspecting-alert-evidence)
- [Testing custom detection thresholds](#testing-custom-detection-thresholds)
- [Understanding parsed, malformed, and unsupported records](#understanding-parsed-malformed-and-unsupported-records)
- [Manual verification steps](#manual-verification-steps)
- [Common errors and troubleshooting](#common-errors-and-troubleshooting)

---

## Prerequisites

### System requirements (Arch Linux)

Python 3.14 must be available:

```fish
python --version
# Expected: Python 3.14.x
```

### Activate the virtual environment

All commands assume the project virtual environment is active. Activate it with
Fish shell from the project root:

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
```

Confirm activation:

```fish
which python
# Expected: /home/w4rleo/Projects/SentinelLog/.venv/bin/python
```

---

## Automated test suite

### Run all tests

```fish
python -m pytest -v
```

**Expected:** 174 tests pass, 0 failures, 0 errors.

### Run parser tests only

```fish
python -m pytest tests/test_parser.py -v
```

**Expected:** 67 tests pass.

### Run detection tests only

```fish
python -m pytest tests/test_detection.py -v
```

**Expected:** 107 tests pass.

### Run a single test class

```fish
python -m pytest tests/test_detection.py::TestSoc001BruteForce -v
```

### Run a single test by name

```fish
python -m pytest tests/test_detection.py::TestSoc001BruteForce::test_window_boundary_inclusive -v
```

---

## Compilation check

```fish
python -m compileall -q .
```

**Expected:** no output (zero errors, zero warnings).

---

## Running the synthetic datasets

The six synthetic log files in `data/samples/` can be run through the real
parser and detection engine using the script below.

**Note on script delivery:** Pasting long multiline Python directly into a
Fish terminal is unreliable. Save each script to a file under `/tmp` and run it
with `python /tmp/script_name.py`.

### Script: run all six datasets

Save the following as `/tmp/sentinellog_datasets.py`:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

YEAR = 2024
engine = DetectionEngine()

datasets = [
    "data/samples/01_normal.log",
    "data/samples/02_brute_force.log",
    "data/samples/03_success_after_failures.log",
    "data/samples/04_username_spray.log",
    "data/samples/05_mixed_activity.log",
    "data/samples/06_boundary_cases.log",
]

for path in datasets:
    with open(path) as f:
        raw = f.readlines()
    pr = parse_lines(raw, reference_year=YEAR)
    dr = engine.run(pr.events)
    print(f"{path}")
    print(f"  parsed={pr.parsed_count}  malformed={pr.malformed_count}  unsupported={pr.unsupported_count}")
    print(f"  SOC-001={dr.soc001_alerts}  SOC-002={dr.soc002_alerts}  SOC-003={dr.soc003_alerts}  total={len(dr.alerts)}")
    for a in dr.alerts:
        print(f"    [{a.rule_id}] {a.severity}  ip={a.source_ip}  evidence={a.evidence_count}", end="")
        if a.username:
            print(f"  user={a.username}", end="")
        if a.targeted_usernames:
            print(f"  targets={list(a.targeted_usernames)}", end="")
        print()
    print()
```

Then run it:

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
python /tmp/sentinellog_datasets.py
```

### Expected output

```
data/samples/01_normal.log
  parsed=5  malformed=0  unsupported=0
  SOC-001=0  SOC-002=0  SOC-003=0  total=0

data/samples/02_brute_force.log
  parsed=6  malformed=0  unsupported=3
  SOC-001=1  SOC-002=0  SOC-003=0  total=1
    [SOC-001] HIGH  ip=203.0.113.42  evidence=5

data/samples/03_success_after_failures.log
  parsed=7  malformed=0  unsupported=4
  SOC-001=1  SOC-002=1  SOC-003=0  total=2
    [SOC-001] HIGH  ip=203.0.113.55  evidence=5
    [SOC-002] HIGH  ip=203.0.113.55  evidence=6  user=alice

data/samples/04_username_spray.log
  parsed=6  malformed=0  unsupported=4
  SOC-001=1  SOC-002=0  SOC-003=1  total=2
    [SOC-001] HIGH  ip=203.0.113.77  evidence=5
    [SOC-003] MEDIUM  ip=203.0.113.77  evidence=5  targets=['alice', 'bob', 'charlie', 'diana', 'eve']

data/samples/05_mixed_activity.log
  parsed=16  malformed=0  unsupported=21
  SOC-001=2  SOC-002=1  SOC-003=1  total=4
    [SOC-001] HIGH  ip=203.0.113.100  evidence=5
    [SOC-001] HIGH  ip=203.0.113.101  evidence=5
    [SOC-002] HIGH  ip=203.0.113.100  evidence=6  user=frank
    [SOC-003] MEDIUM  ip=203.0.113.101  evidence=5  targets=['grace', 'heidi', 'ivan', 'judy', 'kevin']

data/samples/06_boundary_cases.log
  parsed=22  malformed=0  unsupported=35
  SOC-001=3  SOC-002=1  SOC-003=0  total=4
    [SOC-001] HIGH  ip=203.0.113.200  evidence=5
    [SOC-001] HIGH  ip=203.0.113.202  evidence=5
    [SOC-001] HIGH  ip=203.0.113.203  evidence=5
    [SOC-002] HIGH  ip=203.0.113.202  evidence=6  user=nora
```

---

## Evidence integrity check

`sentinellog_evidence_check.py` is a standalone script at the project root that
verifies the following for every alert across all six datasets:

- Evidence event IDs are unique within each alert.
- `evidence_count` matches the number of unique evidence IDs.
- All evidence event IDs exist in the parsed event list.
- SOC-001/003 evidence contains only failure events from the alert IP.
- SOC-001 evidence meets the failure threshold.
- SOC-002 evidence contains exactly one success event matching the alert IP
  and username, with all failures strictly earlier and within the window.
- SOC-003 `targeted_usernames` matches the usernames derived from the evidence.
- All four boundary cases (06_boundary_cases.log) match expected YES/NO outcomes.

Run it:

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
python sentinellog_evidence_check.py
```

**Expected output summary:**

```
Evidence integrity verification: PASSED
Checks performed : 138
Failures         : 0
```

---

## Inspecting alert evidence

Each alert carries an `evidence_event_ids` tuple of deterministic SHA-256 hex
digests identifying the supporting log lines.

Save the following as `/tmp/sentinellog_inspect.py`:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

YEAR = 2024
path = "data/samples/02_brute_force.log"

with open(path) as f:
    raw = f.readlines()

pr = parse_lines(raw, reference_year=YEAR)

# Map event_id → original log line for cross-reference
id_to_line = {e.event_id: e.raw_line.rstrip() for e in pr.events}

dr = DetectionEngine().run(pr.events)
for a in dr.alerts:
    print(f"Alert : {a.rule_id}  alert_id={a.alert_id[:16]}...")
    print(f"  evidence_count: {a.evidence_count}")
    for eid in a.evidence_event_ids:
        line = id_to_line.get(eid, "<not found in parsed events>")
        print(f"  {eid[:16]}...  {line}")
    print()
```

Run it:

```fish
python /tmp/sentinellog_inspect.py
```

---

## Testing custom detection thresholds

Save the following as `/tmp/sentinellog_custom_threshold.py`:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine, DetectionConfig

YEAR = 2024

# Lower thresholds: 3 failures or 3 distinct usernames within 3 minutes
cfg = DetectionConfig(failure_threshold=3, username_threshold=3, window_minutes=3)
engine = DetectionEngine(cfg)

path = "data/samples/02_brute_force.log"
with open(path) as f:
    raw = f.readlines()

pr = parse_lines(raw, reference_year=YEAR)
dr = engine.run(pr.events)

print(f"Config: failure_threshold={cfg.failure_threshold}, "
      f"username_threshold={cfg.username_threshold}, "
      f"window_minutes={cfg.window_minutes}")
print(f"SOC-001={dr.soc001_alerts}  SOC-002={dr.soc002_alerts}  SOC-003={dr.soc003_alerts}")
for a in dr.alerts:
    print(f"  [{a.rule_id}]  ip={a.source_ip}  evidence={a.evidence_count}")
```

Run it:

```fish
python /tmp/sentinellog_custom_threshold.py
```

Invalid threshold values raise `ValueError`:

```fish
python -c "import sys; sys.path.insert(0,'.'); from detection.detection_engine import DetectionConfig; DetectionConfig(failure_threshold=0)"
# Expected: ValueError: failure_threshold must be >= 1, got 0
```

---

## Understanding parsed, malformed, and unsupported records

| Status | Meaning |
|---|---|
| `parsed` | Line matched a supported OpenSSH syslog format and all fields (IP, port, timestamp) validated. An `AuthEvent` is returned. |
| `malformed` | Line matched the expected pattern but a field failed validation: bad IP address, out-of-range port (0 or > 65535), invalid calendar date (e.g. Feb 30), or `reference_year=None`. Counted but no event returned. |
| `unsupported` | Line did not match any supported format, was blank, contained only whitespace, or was not a `str`. Comment lines (`#`) and blank lines fall here. |

The three counts always sum to `total_lines`:

```
parsed_count + malformed_count + unsupported_count == total_lines
```

The comment lines in the synthetic datasets are intentionally counted as
`unsupported`. All synthetic log entries are well-formed and produce zero
malformed records.

---

## Manual verification steps

### Step 1 — Confirm counter invariant

For each dataset, check that
`parsed + malformed + unsupported == total_lines`.

### Step 2 — Confirm SOC-001 window constraint

For every SOC-001 alert: `evidence_count >= 5` and
`last_seen − first_seen <= 5 minutes`.

Save the following as `/tmp/sentinellog_soc001_check.py`:

```python
import sys
from datetime import timedelta
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

YEAR = 2024
for fname in ["02_brute_force.log", "03_success_after_failures.log",
              "04_username_spray.log", "05_mixed_activity.log"]:
    path = f"data/samples/{fname}"
    with open(path) as f:
        raw = f.readlines()
    pr = parse_lines(raw, reference_year=YEAR)
    dr = DetectionEngine().run(pr.events)
    for a in dr.alerts:
        if a.rule_id == "SOC-001":
            span = a.last_seen - a.first_seen
            ok = a.evidence_count >= 5 and span <= timedelta(minutes=5)
            print(f"{fname}: SOC-001  ip={a.source_ip}  evidence={a.evidence_count}  span={span}  OK={ok}")
```

### Step 3 — Confirm SOC-002 success event inclusion

Save the following as `/tmp/sentinellog_soc002_check.py`:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines, EVENT_TYPE_SUCCESS
from detection.detection_engine import DetectionEngine

YEAR = 2024
path = "data/samples/03_success_after_failures.log"
with open(path) as f:
    raw = f.readlines()
pr = parse_lines(raw, reference_year=YEAR)
success_ids = {e.event_id for e in pr.events if e.event_type == EVENT_TYPE_SUCCESS}
dr = DetectionEngine().run(pr.events)
for a in dr.alerts:
    if a.rule_id == "SOC-002":
        overlap = success_ids & set(a.evidence_event_ids)
        print(f"SOC-002  ip={a.source_ip}  user={a.username}  "
              f"success events in evidence: {len(overlap)} (expected >=1)")
```

### Step 4 — Confirm SOC-003 username–evidence consistency

Save the following as `/tmp/sentinellog_soc003_check.py`:

```python
import sys
sys.path.insert(0, '.')

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine

YEAR = 2024
path = "data/samples/04_username_spray.log"
with open(path) as f:
    raw = f.readlines()
pr = parse_lines(raw, reference_year=YEAR)
id_to_user = {e.event_id: e.username for e in pr.events}
dr = DetectionEngine().run(pr.events)
for a in dr.alerts:
    if a.rule_id == "SOC-003":
        users_from_evidence = {id_to_user[eid] for eid in a.evidence_event_ids
                               if eid in id_to_user}
        match = set(a.targeted_usernames) == users_from_evidence
        print(f"SOC-003  ip={a.source_ip}")
        print(f"  targeted_usernames  : {set(a.targeted_usernames)}")
        print(f"  from evidence       : {users_from_evidence}")
        print(f"  sets match          : {match}")
```

### Step 5 — Confirm boundary case outcomes

```fish
python sentinellog_evidence_check.py
```

Expected boundary section of the output:

```
BOUNDARY CASE CHECKS
  Case A: exact five-minute boundary: expected=YES, actual=YES
  Case B: one second outside window: expected=NO, actual=NO
  Case C: SOC-001 boundary: expected=YES, actual=YES
  Case C: SOC-002 boundary: expected=YES, actual=YES
  Case D: SOC-001 boundary: expected=YES, actual=YES
  Case D: simultaneous success/failure: expected=NO, actual=NO
```

---

## Common errors and troubleshooting

### `ModuleNotFoundError: No module named 'parser'`

You are running Python from outside the project root, or the virtual
environment is not active. Always run from the project root with the venv
active:

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
python /tmp/your_script.py
```

If running scripts from `/tmp`, add `sys.path.insert(0, '.')` at the top of
your script and run it from the project root (the current directory matters,
not the script location).

### `ModuleNotFoundError: No module named 'pytest'`

The virtual environment is not active:

```fish
source .venv/bin/activate.fish
```

### `TypeError: parse_line() missing … 'reference_year'`

`reference_year` is a required keyword-only argument. Always pass it:

```python
# Wrong
parse_line(line)
# Correct
parse_line(line, reference_year=2024)
```

### `ValueError: failure_threshold must be >= 1`

`DetectionConfig` rejects thresholds below 1. The minimum valid value
for all three threshold fields is 1:

```python
# Wrong
DetectionConfig(failure_threshold=0)
# Correct
DetectionConfig(failure_threshold=1)
```

### `ValueError: Naive timestamp encountered`

An `AuthEvent` was constructed with a timezone-unaware `datetime`. The parser
always produces UTC-aware timestamps. This error only appears when constructing
`AuthEvent` objects manually in test code without `tzinfo=timezone.utc`.

### Unsupported count is higher than expected

Comment lines (`#`) and blank lines are always classified `"unsupported"` — this
is correct. Confirm: `parsed + malformed + unsupported == total_lines`.

### INTERNALERROR from pytest (SystemExit at collection time)

`manual_parser_test.py` raises `SystemExit` at module level and must not be
collected by pytest. `pytest.ini` sets `testpaths = tests` to prevent this.
If you have removed or modified `pytest.ini`, restore it:

```ini
[pytest]
testpaths = tests
```

### Alert count differs from expected

Check the `reference_year` being passed. The wrong year assigns timestamps at
unexpected absolute times, shifting events outside detection windows.
