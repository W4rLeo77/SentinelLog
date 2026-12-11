# SentinelLog V1 — Synthetic Dataset Catalogue

This directory contains six synthetic log files for testing and demonstrating
the SentinelLog parser and detection engine. All datasets are created from
scratch and do not contain real authentication data.

---

## Why synthetic datasets are included

- **Testing reproducibility:** The same input always produces the same parser
  output and detection alerts. Results can be verified without access to a
  live system.
- **Privacy:** No real usernames, hostnames, or IP addresses from any actual
  system appear in these files.
- **Controlled scenarios:** Each file is designed to exercise a specific aspect
  of the detection engine — a pure trigger, a negative case, boundary
  conditions — making it straightforward to understand what behaviour is being
  demonstrated.
- **Demonstration:** A new user can run the detection engine immediately after
  installation, without needing a real log file.

---

## Why fictional IPs and usernames are used

- IP addresses use the RFC 5737 documentation range (`203.0.113.x`) and RFC
  1918 private ranges (`10.0.0.x`). These are reserved for documentation and
  will never be routed on the public internet.
- Usernames (`alice`, `bob`, `charlie`, etc.) are common test names with no
  connection to real people or systems.
- **Never commit real authentication logs to version control.** The `.gitignore`
  excludes common real-log filenames.

---

## How to run the datasets

Activate the virtual environment and run the evidence check script from the
project root:

```fish
cd /home/w4rleo/Projects/SentinelLog
source .venv/bin/activate.fish
python sentinellog_evidence_check.py
```

For manual dataset runs and threshold experiments, see [`TESTING.md`](../../TESTING.md).

---

## Dataset summary

All results verified against `DetectionConfig` defaults:
`failure_threshold=5`, `username_threshold=5`, `window_minutes=5`.

| File | Parsed | Malformed | Unsupported | SOC-001 | SOC-002 | SOC-003 | Alerts |
|---|---|---|---|---|---|---|---|
| `01_normal.log` | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `02_brute_force.log` | 6 | 0 | 3 | 1 | 0 | 0 | 1 |
| `03_success_after_failures.log` | 7 | 0 | 4 | 1 | 1 | 0 | 2 |
| `04_username_spray.log` | 6 | 0 | 4 | 1 | 0 | 1 | 2 |
| `05_mixed_activity.log` | 16 | 0 | 21 | 2 | 1 | 1 | 4 |
| `06_boundary_cases.log` | 22 | 0 | 35 | 3 | 1 | 0 | 4 |

Comment lines (`#`) and blank lines are classified `"unsupported"` — this is
expected and correct. All synthetic log entries are well-formed; zero malformed
records are expected.

---

## 01_normal.log — Baseline

**Purpose:** Confirm that normal, low-volume authentication activity produces
no alerts.

**Scenario:**
- `alice` logs in successfully from `10.0.0.1` twice.
- `bob` logs in successfully via public key from `10.0.0.2`.
- `charlie` has one failed password attempt immediately followed by a
  successful login. One failure is far below the threshold of 5.

**Parser result:** 5 parsed, 0 malformed, 0 unsupported.

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | 0 | No IP produces ≥ 5 failures within 5 minutes |
| SOC-002 | 0 | `charlie`'s single failure is below threshold |
| SOC-003 | 0 | No IP targets ≥ 5 distinct usernames |

---

## 02_brute_force.log — SOC-001 trigger

**Purpose:** Demonstrate a pure brute-force scenario: one attacker IP making
repeated password attempts against a single account.

**Scenario:**
- IP `203.0.113.42` makes exactly **5 failed password attempts** for `alice`
  between `14:00:00` and `14:03:00` — 3 minutes, well within the 5-minute window.
- An unrelated successful login for `bob` from `10.0.0.2` occurs at `14:30:00`.

**Parser result:** 6 parsed, 0 malformed, 3 unsupported (comment lines).

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | **1** | `203.0.113.42` produces 5 unique failures in 3 minutes |
| SOC-002 | 0 | No success follows the failures within the window |
| SOC-003 | 0 | All 5 failures target `alice` only — 1 distinct username |

**Alert:** SOC-001, HIGH, `203.0.113.42`, evidence=5, `14:00:00`→`14:03:00`

---

## 03_success_after_failures.log — SOC-001 + SOC-002 trigger

**Purpose:** Demonstrate a brute-force attempt that ultimately succeeds — the
most investigation-worthy pattern.

**Scenario:**
- IP `203.0.113.55` makes **5 failed password attempts** for `alice` between
  `15:00:00` and `15:02:40`, then a **successful login at `15:03:20`**.
- `window_start = 15:03:20 − 5min = 14:58:20`; all 5 failures qualify.
- `bob` logs in normally at `15:30:00`.

**Parser result:** 7 parsed, 0 malformed, 4 unsupported.

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | **1** | `203.0.113.55` produces 5 failures in 2 min 40 sec |
| SOC-002 | **1** | Success for `(203.0.113.55, alice)` within 5-min window containing ≥ 5 failures |
| SOC-003 | 0 | All 5 failures target `alice` only |

**Alerts:**
- SOC-001, HIGH, `203.0.113.55`, evidence=5, `15:00:00`→`15:02:40`
- SOC-002, HIGH, `203.0.113.55`, user=alice, evidence=6 (5 failures + 1 success), `15:00:00`→`15:03:20`

---

## 04_username_spray.log — SOC-001 + SOC-003 trigger

**Purpose:** Demonstrate a credential spray: one attacker IP cycling through
multiple usernames.

**Scenario:**
- IP `203.0.113.77` makes **5 failed password attempts**, each targeting a
  different username (`alice`, `bob`, `charlie`, `diana`, `eve`) between
  `16:00:00` and `16:02:40`.
- An unrelated successful login for `carol` from `10.0.0.3` occurs at `16:30:00`.

**Parser result:** 6 parsed, 0 malformed, 4 unsupported.

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | **1** | `203.0.113.77` produces 5 unique failures in 2 min 40 sec |
| SOC-002 | 0 | No success follows the failures |
| SOC-003 | **1** | `203.0.113.77` targets 5 distinct usernames within 5 minutes |

**Alerts:**
- SOC-001, HIGH, `203.0.113.77`, evidence=5, `16:00:00`→`16:02:40`
- SOC-003, MEDIUM, `203.0.113.77`, targets=`[alice, bob, charlie, diana, eve]`, evidence=5

---

## 05_mixed_activity.log — All three rules

**Purpose:** Realistic mix of benign activity and two independent suspicious
patterns. Verifies that the engine raises alerts only for activity that
genuinely meets the thresholds.

**Scenario:**

Normal (no alert expected):
- `alice` from `10.0.0.10` — three successful logins over 20 minutes.
- `bob` from `10.0.0.11` — one failure then success; one failure is below threshold.

Suspicious — brute-force + success (SOC-001 + SOC-002):
- IP `203.0.113.100` makes **5 failed attempts** for `frank` between `17:00:10`
  and `17:02:50`, then a **success at `17:04:00`**.

Suspicious — credential spray (SOC-001 + SOC-003):
- IP `203.0.113.101` makes **5 failed attempts** each for a different username
  (`grace`, `heidi`, `ivan`, `judy`, `kevin`) between `17:10:00` and `17:12:40`.

**Parser result:** 16 parsed, 0 malformed, 21 unsupported (comment lines and
blank lines).

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | **2** | One alert for `203.0.113.100`; one for `203.0.113.101` |
| SOC-002 | **1** | Success for `(203.0.113.100, frank)` after 5 failures |
| SOC-003 | **1** | `203.0.113.101` targets 5 distinct usernames |

Normal activity from `alice` and `bob` produces no alerts.

---

## 06_boundary_cases.log — Window boundary edge cases

**Purpose:** Exercise the exact 5-minute window boundaries to verify
inclusive and exclusive behaviour.

**Window semantics recap:**
- An event at exactly `anchor + 5 minutes` **is included** (`<=`).
- An event at `anchor + 5 minutes + 1 second` **is excluded** (`>`).
- SOC-002 `window_start` is **inclusive** (`failure.timestamp >= window_start`).
- SOC-002 requires failures **strictly before** the success (`< success_ts`).

### Case A — `203.0.113.200` (`lena`) — SOC-001 fires

5 failures from `18:00:00` to `18:05:00` (exactly 5 minutes).  
Failure at `18:05:00` equals `window_end` → **included**.  
**SOC-001: YES**

### Case B — `203.0.113.201` (`mike`) — SOC-001 does NOT fire

4 failures at `18:10:00`–`18:13:00`, 5th failure at `18:15:01`.  
`18:15:01` is 1 second past `window_end = 18:15:00` → **excluded** → only 4 in window.  
**SOC-001: NO**

### Case C — `203.0.113.202` (`nora`) — SOC-001 + SOC-002 fire

5 failures `18:20:00`–`18:23:20`, success at `18:25:00`.  
`window_start = 18:25:00 − 5min = 18:20:00`.  
Failure at `18:20:00` equals `window_start` → **included** (`>=`).  
**SOC-001: YES, SOC-002: YES**

### Case D — `203.0.113.203` (`oscar`) — SOC-001 fires, SOC-002 does NOT

5 failures `18:30:00`–`18:33:20`, success also at `18:30:00`.  
SOC-002 requires `failure.timestamp < success_ts` (strict less-than).  
All failures are at `18:30:00` or later; none are strictly before `18:30:00`.  
**SOC-001: YES, SOC-002: NO**

**Parser result:** 22 parsed, 0 malformed, 35 unsupported (comment lines).

**Detection results:**

| Rule | Alerts | Reason |
|---|---|---|
| SOC-001 | **3** | Cases A, C, and D each trigger; Case B does not |
| SOC-002 | **1** | Case C only (`nora`, `203.0.113.202`) |
| SOC-003 | 0 | No IP targets ≥ 5 distinct usernames |
