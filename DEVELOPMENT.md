# SentinelLog V1 — Developer Notes

This document is the technical reference for developers working on SentinelLog.
It covers the architecture, module responsibilities, public APIs, design
decisions, and development workflow.

For end-user installation and usage see [`README.md`](README.md).  
For testing instructions see [`TESTING.md`](TESTING.md).

---

## Contents

- [Architecture and data flow](#architecture-and-data-flow)
- [Module responsibilities](#module-responsibilities)
- [Parser — `parser/auth_parser.py`](#parser--parserauthparserpy)
- [Detection engine — `detection/detection_engine.py`](#detection-engine--detectiondetection_enginepy)
- [Design decisions](#design-decisions)
- [Development environment setup](#development-environment-setup)
- [Dependency management](#dependency-management)
- [Testing strategy](#testing-strategy)
- [Current implementation boundaries](#current-implementation-boundaries)

---

## Architecture and data flow

SentinelLog is a small modular monolith. The two implemented modules are
completely independent of each other's internals and communicate only through
their public Python types.

```
raw_lines (list[str])
        │
        ▼
parse_lines(raw_lines, reference_year=YEAR)
        │
        ▼
ParseResult
  .events           list[AuthEvent]   — successfully parsed events
  .total_lines      int
  .parsed_count     int
  .malformed_count  int
  .unsupported_count int
        │
        ▼
DetectionEngine(config).run(events)
        │
        ├── _run_soc001()  ──► list[Alert]
        ├── _run_soc002()  ──► list[Alert]
        └── _run_soc003()  ──► list[Alert]
                │
                ▼
        DetectionResult
          .alerts                   list[Alert]
          .total_events_evaluated   int
          .soc001_alerts            int
          .soc002_alerts            int
          .soc003_alerts            int
```

Neither module performs file I/O, database access, or network calls. The
caller is responsible for reading files and passing lines to the parser.

---

## Module responsibilities

| Module | Responsibility |
|---|---|
| `parser/auth_parser.py` | Parse raw syslog lines into `AuthEvent` objects; classify every line |
| `detection/detection_engine.py` | Evaluate detection rules against `AuthEvent` lists; produce `Alert` objects |
| `tests/test_parser.py` | 67 unit tests for the parser |
| `tests/test_detection.py` | 107 unit tests for the detection engine |
| `data/samples/` | Six synthetic log files and their documentation |
| `sentinellog_evidence_check.py` | Standalone integrity checker script (not a package module) |
| `manual_parser_test.py` | Standalone manual smoke-test script (pre-dates the pytest suite) |

---

## Parser — `parser/auth_parser.py`

### Supported log formats

Five traditional OpenSSH syslog message formats:

| # | Format | `event_type` |
|---|---|---|
| 1 | `Failed password for <user> from <ip> port <port> ssh2` | `authentication_failure` |
| 2 | `Failed password for invalid user <user> from <ip> port <port> ssh2` | `authentication_failure` + `is_invalid_user=True` |
| 3 | `Accepted password for <user> from <ip> port <port> ssh2` | `authentication_success` |
| 4 | `Accepted publickey for <user> from <ip> port <port> ssh2` | `authentication_success` |
| 5 | `Failed publickey for <user> from <ip> port <port> ssh2` | `authentication_failure` |

**ISO 8601 timestamps are not supported.** Lines with ISO 8601 headers are
classified `"unsupported"`. Do not claim support for them until implemented
and tested.

### Public API

```python
parse_line(
    raw_line: str,
    line_index: int = 0,
    *,
    reference_year: Optional[int],  # required keyword argument
) -> tuple[Optional[AuthEvent], str]
```

Returns `(event, status)` where `status` is one of:

| Status | Meaning |
|---|---|
| `"parsed"` | Line matched a supported format and all fields validated. An `AuthEvent` is returned. |
| `"malformed"` | Line matched the expected pattern but failed structured validation: bad IP, out-of-range port, invalid calendar date, or `reference_year=None`. No event is returned. |
| `"unsupported"` | Line did not match any supported format, was blank/whitespace-only, or was not a `str`. No event is returned. |

```python
parse_lines(
    lines: list[str] | tuple[str, ...],
    *,
    reference_year: Optional[int],  # required keyword argument
) -> ParseResult
```

Parses an iterable of lines and returns a `ParseResult` with an `events` list
and four counters (`total_lines`, `parsed_count`, `malformed_count`,
`unsupported_count`). The sum of the three counters always equals `total_lines`.

**`reference_year` is required and keyword-only.** Omitting it raises
`TypeError`. Passing `None` causes any matched auth line to return
`(None, "malformed")`, preventing silent bad timestamps.

### `AuthEvent` model

`AuthEvent` is a frozen dataclass. All fields are populated by the parser; the
caller never constructs one manually in production code.

| Field | Type | Notes |
|---|---|---|
| `event_id` | `str` | SHA-256 hex digest (see below) |
| `timestamp` | `datetime` | UTC-aware; year from `reference_year` |
| `hostname` | `str` | From the syslog header |
| `process_name` | `str` | Typically `"sshd"` |
| `process_id` | `Optional[int]` | `None` when absent from the header |
| `event_type` | `str` | `"authentication_failure"` or `"authentication_success"` |
| `username` | `str` | Extracted from the message body |
| `source_ip` | `str` | Canonicalised by `ipaddress.ip_address()` |
| `source_port` | `int` | Validated to 1–65535 |
| `authentication_method` | `str` | `"password"` or `"publickey"` |
| `is_invalid_user` | `bool` | `True` when message contains `"invalid user"` |
| `raw_line` | `str` | Original input string, unchanged (including any trailing newline) |

### Event ID generation

```
event_id = SHA-256(f"{line_index}:{stripped_line}")
```

Where `stripped_line` is `raw_line` with trailing `\n` / `\r` removed, and
`line_index` is the zero-based position within the input.

**Properties:**
- Same `line_index` + same content → same ID (stable across re-runs of the same input).
- Different `line_index` → different ID (even for identical content).
- `event_id` is computed from the stripped line; `raw_line` stores the
  original. These differ when a trailing newline is present.

**Cross-upload collision — known V1 limitation:**  
Two uploads of the same file produce identical `event_id` values for lines at
the same position. A future persistence layer must use a composite key
(upload/run identifier + `event_id`) to prevent silent data merging.

### Timestamp handling

Traditional syslog format omits the year (e.g. `Dec 10 12:30:10`).

1. `reference_year` is **required keyword-only** on both `parse_line()` and
   `parse_lines()`. Omitting it raises `TypeError`.
2. `reference_year=None` causes any matched auth line to return
   `(None, "malformed")`, preventing silent bad timestamps.
3. All parsed timestamps are assigned UTC explicitly.
4. The parser **never infers a year from the system clock**.
5. Invalid calendar dates (e.g. `Feb 30`) return `"malformed"`.
6. December → January year-boundary handling is the caller's responsibility.

### Malformed records

Malformed lines are counted in `ParseResult.malformed_count` and must not be
silently discarded. They include lines that matched the expected syslog/SSH
pattern but failed field validation (bad IP, bad port, bad date,
`reference_year=None`).

### Parser limitations

| Limitation | Notes |
|---|---|
| ISO 8601 timestamps | Not implemented; classified `"unsupported"` |
| Year-boundary handling | The caller must split input or manage `reference_year` per batch |
| Cross-file event ID uniqueness | Unique only within a single parse call; DB layer must add a run discriminator |
| Username length | No maximum enforced; long usernames stored as-is |
| Non-syslog formats | journald, RFC 5424 not supported |
| File I/O | Not the parser's responsibility; pass `list[str]` or `tuple[str, ...]` |

---

## Detection engine — `detection/detection_engine.py`

### `DetectionConfig`

```python
from detection.detection_engine import DetectionConfig

cfg = DetectionConfig(
    failure_threshold=5,   # min unique failures for SOC-001 / SOC-002 (default: 5)
    username_threshold=5,  # min distinct usernames for SOC-003 (default: 5)
    window_minutes=5,      # rolling window width, inclusive (default: 5)
)
engine = DetectionEngine(cfg)
```

All three fields must be ≥ 1. `__post_init__` raises `ValueError` for values
below 1. Defaults are used when no config is passed to `DetectionEngine()`.

| Field | Default | Minimum | Controls |
|---|---|---|---|
| `failure_threshold` | 5 | 1 | SOC-001, SOC-002 |
| `username_threshold` | 5 | 1 | SOC-003 |
| `window_minutes` | 5 | 1 | All three rules |

### `DetectionEngine.run()`

```python
result: DetectionResult = DetectionEngine(config).run(events: list[AuthEvent])
```

- Accepts a list of `AuthEvent` objects from the parser (only `"parsed"`
  events; malformed records must not be included).
- Validates that all timestamps are timezone-aware; raises `ValueError` for
  naive timestamps.
- Sorts events by `(timestamp, event_id)` before processing.
- Evaluates SOC-001, SOC-002, and SOC-003 and returns a `DetectionResult`.
- An empty list returns a result with no alerts and zero counters.
- The engine is **stateless**: each `run()` call is independent.

### `Alert` model

`Alert` is a frozen dataclass.

| Field | Type | Notes |
|---|---|---|
| `alert_id` | `str` | SHA-256 hex; deterministic (see below) |
| `rule_id` | `str` | `"SOC-001"`, `"SOC-002"`, or `"SOC-003"` |
| `rule_name` | `str` | Human-readable rule name |
| `severity` | `str` | `"HIGH"` or `"MEDIUM"` (project policy) |
| `source_ip` | `str` | Canonicalised IP from the parser |
| `username` | `Optional[str]` | Set for SOC-002; `None` for SOC-001/003 |
| `targeted_usernames` | `tuple[str, ...]` | Sorted; non-empty for SOC-003 only |
| `description` | `str` | Plain-language explanation; never claims compromise |
| `first_seen` | `datetime` | UTC-aware; earliest supporting event timestamp |
| `last_seen` | `datetime` | UTC-aware; latest supporting event timestamp |
| `evidence_event_ids` | `tuple[str, ...]` | Sorted, deduplicated `event_id` values |
| `evidence_count` | `int` | Always equals `len(evidence_event_ids)` |
| `detection_timestamp` | `datetime` | UTC wall-clock time of alert creation |

### Alert ID formula

```
alert_id = SHA-256(f"{rule_id}:{source_ip}:{','.join(sorted(evidence_event_ids))}")
```

The same evidence always produces the same `alert_id`. Alert IDs are unique
within one `run()` call; they may repeat across separate runs if identical
evidence is re-processed. A future persistence layer must handle this (e.g.
upsert by `(run_id, alert_id)`).

### `DetectionResult`

```python
result.alerts                   # list[Alert] — all deduplicated alerts
result.total_events_evaluated   # int
result.soc001_alerts            # int — count of SOC-001 alerts
result.soc002_alerts            # int
result.soc003_alerts            # int
```

`soc001_alerts + soc002_alerts + soc003_alerts == len(result.alerts)` always.

### Severity policy

Project-defined labels, not universal security standards:

| Rule | Severity | Rationale |
|---|---|---|
| SOC-001 | HIGH | Repeated failures strongly suggest automated or manual attack activity |
| SOC-002 | HIGH | Failure run followed by success is the highest-risk observable pattern |
| SOC-003 | MEDIUM | Credential spray is a significant indicator but less targeted than SOC-001 |

### Detection rules

#### SOC-001 — Brute-force authentication attempts

**Trigger:** ≥ `failure_threshold` unique failures from the same `source_ip`
within a rolling `window_minutes`-minute window.

**Algorithm:**
1. Partition all failure events by `source_ip`.
2. For each IP, iterate over sorted failure events. Each event is used as a
   window anchor; `window_end = anchor.timestamp + window_minutes`.
3. Collect all events ≥ anchor for the same IP where
   `event.timestamp <= window_end`.
4. Deduplicate by `event_id`. If `len(unique_ids) >= failure_threshold`,
   produce an alert candidate.
5. Alert-level deduplication by `alert_id` collapses windows with identical
   evidence.

#### SOC-002 — Successful authentication after repeated failures

**Trigger:** A success for `(source_ip, username)` occurs within
`window_minutes` after ≥ `failure_threshold` unique failures for the same pair.

**Algorithm:**
1. For each success event `s`, compute `window_start = s.timestamp − window_minutes`.
2. Collect all failures `f` where:
   - `f.source_ip == s.source_ip` and `f.username == s.username`
   - `f.timestamp >= window_start` (**inclusive**)
   - `f.timestamp < s.timestamp` (**strict** — simultaneous events excluded)
3. Deduplicate failures by `event_id`.
4. If `len(dedup_failures) >= failure_threshold`, produce an alert.
   Evidence includes deduplicated failures plus the success event.

**`first_seen`:** earliest deduplicated failure timestamp.  
**`last_seen`:** success event timestamp.

#### SOC-003 — Multiple-username targeting (credential spray)

**Trigger:** ≥ `username_threshold` distinct usernames targeted by failures
from the same `source_ip` within a rolling `window_minutes`-minute window.

**Algorithm:**
1. Partition all failure events by `source_ip`.
2. Use the same sliding-window approach as SOC-001.
3. **Deduplicate window events by `event_id` first** (preserving
   earliest-seen order).
4. Derive `distinct_usernames` exclusively from the deduplicated events.
5. If `len(distinct_usernames) >= username_threshold`, produce an alert.
6. All fields — `targeted_usernames`, `evidence_event_ids`, `evidence_count`,
   `first_seen`, `last_seen` — are derived from the deduplicated collection.

### Window semantics

- An event at exactly `anchor_timestamp + window_minutes` is **included**
  (`timestamp <= window_end`).
- An event at `anchor_timestamp + window_minutes + 1 second` is **excluded**.
- SOC-002 `window_start` is **inclusive** (`failure.timestamp >= window_start`).
- SOC-002 excludes failures at the exact same timestamp as the success
  (`failure.timestamp < success_ts`, strict less-than).

### Evidence deduplication

**Within a window (event-level):**  
All three rules deduplicate window events by `event_id` before evaluating
thresholds. This prevents `AuthEvent` objects with the same `event_id` from
artificially inflating counts. `evidence_count` always equals
`len(evidence_event_ids)`.

**Within a `run()` call (alert-level):**  
The engine tracks `seen_alert_ids` across all three rules. If two overlapping
windows produce identical `evidence_event_ids` for the same rule and IP, they
generate the same `alert_id` and only one alert is kept.

### Detection engine limitations

| Limitation | Notes |
|---|---|
| Overlapping windows produce multiple alerts | Each qualifying anchor produces one alert; deduplication collapses only windows with identical evidence |
| O(n²) per IP | Sliding-window over n events × n anchors; acceptable for file-upload batches |
| No persistence | Each `run()` call is fully independent |
| No streaming | Complete event list required |
| Cross-run alert collision | Same evidence re-processed → same `alert_id`; persistence layer must handle this |
| No cross-file event correlation | Events from separate `run()` calls are never correlated |

---

## Design decisions

### Why `event_id` includes `line_index`

Two identical log lines (e.g. duplicate syslog entries) at different positions
in a file must produce different IDs to avoid collapsing distinct events into
one. Including the zero-based `line_index` in the hash achieves this.

### Why `raw_line` is preserved

The original log line (including trailing newline) is stored in `AuthEvent` so
that an analyst can always recover the exact source text. The `event_id` is
computed from the stripped line; the two values may differ, and that is
intentional and documented.

### Why timestamps are UTC-aware

The traditional syslog format (`Dec 10 12:30:10`) carries no timezone. Silently
assigning the host machine's local timezone would produce different results on
systems in different zones. Assigning UTC explicitly makes output reproducible.

### Why `reference_year` is keyword-only and required

Silently using the current year would make test results non-deterministic across
year boundaries. Requiring the caller to supply an explicit year keeps every
parse call fully reproducible.

### Why evidence is deduplicated by `event_id` before threshold evaluation

If the caller supplies `AuthEvent` objects that share the same `event_id` (e.g.
re-processing the same events), the threshold and `evidence_count` would be
inconsistent if deduplication happened only after the threshold check. All three
rules deduplicate first to maintain a consistent invariant:
`evidence_count == len(evidence_event_ids)`.

### Why `DetectionConfig` raises `ValueError` for threshold < 1

A threshold of 0 would cause every failure event to trigger an alert
independently, producing meaningless output. The minimum valid value is 1.

---

## Development environment setup

**OS:** Arch Linux  
**Shell:** Fish  
**Python:** 3.14.10  
**Project path:** `/home/w4rleo/Projects/SentinelLog/`

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
which python   # should print .venv/bin/python
```

---

## Dependency management

Dependencies are pinned in `requirements.txt`. Install inside the virtual
environment only:

```fish
pip install -r requirements.txt
```

Do not install globally (Arch Linux PEP 668 restriction).

The parser and detection engine use only the Python standard library. The
test dependency is `pytest` only. `streamlit` and `plotly` are listed for
future dashboard work.

---

## Testing strategy

- All test data is synthetic. No real authentication logs are used.
- All `AuthEvent` timestamps in tests are UTC-aware.
- A fixed `BASE_TS` or `reference_year=2024` is used in every test so results
  are independent of the system clock.
- The `_make_event()` helper in `test_detection.py` generates unique `event_id`
  values from the event parameters unless an explicit ID is supplied.
- `pytest.ini` sets `testpaths = tests` to prevent pytest collecting
  `manual_parser_test.py` (which raises `SystemExit` at module level).

Test categories covered:

| Category | File |
|---|---|
| Valid record parsing, field extraction | `test_parser.py` |
| Timestamp handling (UTC, year, invalid dates) | `test_parser.py` |
| Invalid / malformed / unsupported input | `test_parser.py` |
| Parse result counters | `test_parser.py` |
| Deterministic event IDs | `test_parser.py` |
| `DetectionConfig` validation | `test_detection.py` |
| `Alert` model (frozen, deterministic IDs) | `test_detection.py` |
| Engine edge cases (empty input, naive timestamps, out-of-order events) | `test_detection.py` |
| SOC-001: positive, negative, boundary, duplicate IDs, custom thresholds | `test_detection.py` |
| SOC-002: positive, negative, window boundaries, evidence fields | `test_detection.py` |
| SOC-003: positive, negative, duplicate IDs, username–evidence consistency | `test_detection.py` |
| Cross-rule interactions and global alert ID uniqueness | `test_detection.py` |
| Deterministic output across repeated runs | `test_detection.py` |

---

## Current implementation boundaries

The following are **not implemented** in this version and must not be assumed:

- SQLite persistence (Milestone 3 — planned)
- Incident generation (Milestone 3 — planned)
- Streamlit dashboard (Milestone 4 — planned)
- ISO 8601 or journald log format support
- Real-time log monitoring
- Automated remediation or account blocking
- LLM integration (deliberately excluded from V1)
- Cross-file event correlation
- FastAPI or any HTTP layer
