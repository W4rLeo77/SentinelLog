
from parser.auth_parser import parse_line

PASS = 0
FAIL = 0


def check(name, condition):
    global PASS, FAIL

    if condition:
        print(f"[PASS] {name}")
        PASS += 1
    else:
        print(f"[FAIL] {name}")
        FAIL += 1


print("\n========================================")
print("       SENTINELLOG PARSER TEST")
print("========================================\n")

sample = (
    "Dec 10 12:30:10 sentinel-host sshd[1234]: "
    "Failed password for alice from 192.0.2.10 port 54321 ssh2\n"
)

# TEST 1: Valid authentication log
event, status = parse_line(sample, 0, reference_year=2026)

check("Valid authentication log parsing",
      status == "parsed" and event is not None)

# TEST 2: Username extraction
check("Username extraction",
      event is not None and event.username == "alice")

# TEST 3: Source IP extraction
check("Source IP extraction",
      event is not None and event.source_ip == "192.0.2.10")

# TEST 4: Authentication failure classification
check("Authentication failure classification",
      event is not None and event.event_type == "authentication_failure")

# TEST 5: Raw evidence preservation
check("Original raw line preservation",
      event is not None and event.raw_line == sample)

# TEST 6: Non-string input handling
non_string_results = []

for value in (None, 123, b"test", ["test"]):
    result, result_status = parse_line(
        value, 0, reference_year=2026
    )
    non_string_results.append(
        result is None and result_status == "unsupported"
    )

check("Non-string input rejection", all(non_string_results))

# TEST 7: Missing reference year
try:
    parse_line(sample, 0)
    missing_year_safe = False
except TypeError:
    missing_year_safe = True

check("Missing reference year rejected", missing_year_safe)

# TEST 8: Explicit None reference year
result, result_status = parse_line(
    sample, 0, reference_year=None
)

check("None reference year rejected",
      result is None and result_status == "malformed")

# TEST 9: ISO 8601 unsupported
iso_line = (
    "2026-12-10T12:30:10+00:00 sentinel-host "
    "sshd[1234]: Failed password for alice from "
    "192.0.2.10 port 54321 ssh2"
)

result, result_status = parse_line(
    iso_line, 0, reference_year=2026
)

check("ISO 8601 classified as unsupported",
      result is None and result_status == "unsupported")

# TEST 10: Event ID determinism
event2, status2 = parse_line(
    sample, 0, reference_year=2026
)

check("Deterministic event ID",
      event is not None
      and event2 is not None
      and event.event_id == event2.event_id)

# TEST 11: Invalid IP address
invalid_ip = (
    "Dec 10 12:30:10 sentinel-host sshd[1234]: "
    "Failed password for alice from 999.999.999.999 port 54321 ssh2"
)

result, result_status = parse_line(
    invalid_ip, 0, reference_year=2026
)

check("Invalid IP address rejected",
      result is None and result_status == "malformed")

# TEST 12: Unsupported log message
unsupported_line = (
    "Dec 10 12:30:10 sentinel-host systemd[1]: "
    "Started a system service"
)

result, result_status = parse_line(
    unsupported_line, 0, reference_year=2026
)

check("Unsupported log message classified correctly",
      result is None and result_status == "unsupported")

# SUMMARY
print("\n========================================")
print("             TEST SUMMARY")
print("========================================")
print(f"Passed : {PASS}")
print(f"Failed : {FAIL}")
print(f"Total  : {PASS + FAIL}")

if FAIL == 0:
    print("\nRESULT: ALL MANUAL TESTS PASSED")
else:
    print("\nRESULT: SOME TESTS FAILED")

print("========================================\n")

raise SystemExit(0 if FAIL == 0 else 1)

