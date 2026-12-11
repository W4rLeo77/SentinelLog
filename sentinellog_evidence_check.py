from datetime import timedelta
from pathlib import Path

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine


REFERENCE_YEAR = 2024
WINDOW = timedelta(minutes=5)
FAILURE_THRESHOLD = 5

DATASETS = [
    "01_normal.log",
    "02_brute_force.log",
    "03_success_after_failures.log",
    "04_username_spray.log",
    "05_mixed_activity.log",
    "06_boundary_cases.log",
]

failures = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        failures.append(message)


def verify_alert(alert, events_by_id, dataset_name):
    prefix = f"{dataset_name} [{alert.rule_id}] {alert.source_ip}"
    evidence_ids = alert.evidence_event_ids

    check(
        len(evidence_ids) == len(set(evidence_ids)),
        f"{prefix}: duplicate evidence IDs",
    )
    check(
        alert.evidence_count == len(set(evidence_ids)),
        f"{prefix}: evidence_count does not match unique evidence IDs",
    )

    missing = [event_id for event_id in evidence_ids if event_id not in events_by_id]
    check(not missing, f"{prefix}: evidence IDs not found in parsed events: {missing}")

    if missing:
        return

    evidence = [events_by_id[event_id] for event_id in evidence_ids]

    if alert.rule_id in {"SOC-001", "SOC-003"}:
        check(
            all(event.event_type == "authentication_failure" for event in evidence),
            f"{prefix}: evidence contains a non-failure event",
        )
        check(
            all(event.source_ip == alert.source_ip for event in evidence),
            f"{prefix}: evidence contains a different source IP",
        )

        timestamps = [event.timestamp for event in evidence]
        if timestamps:
            check(
                max(timestamps) - min(timestamps) <= WINDOW,
                f"{prefix}: evidence spans more than the 5-minute window",
            )

    if alert.rule_id == "SOC-001":
        check(
            len(evidence) >= FAILURE_THRESHOLD,
            f"{prefix}: fewer than {FAILURE_THRESHOLD} failure events",
        )

    elif alert.rule_id == "SOC-002":
        successes = [
            event for event in evidence
            if event.event_type == "authentication_success"
        ]
        failed = [
            event for event in evidence
            if event.event_type == "authentication_failure"
        ]

        check(
            len(successes) == 1,
            f"{prefix}: expected exactly one matching success event, found {len(successes)}",
        )
        check(
            len(failed) >= FAILURE_THRESHOLD,
            f"{prefix}: fewer than {FAILURE_THRESHOLD} failure events",
        )

        check(
            all(event.source_ip == alert.source_ip for event in evidence),
            f"{prefix}: evidence contains a different source IP",
        )
        check(
            all(event.username == alert.username for event in evidence),
            f"{prefix}: evidence contains a different username",
        )

        if len(successes) == 1:
            success = successes[0]
            check(
                success.source_ip == alert.source_ip
                and success.username == alert.username,
                f"{prefix}: success event does not match alert IP and username",
            )

            for event in failed:
                check(
                    event.timestamp < success.timestamp,
                    f"{prefix}: a failure is not strictly earlier than the success",
                )
                check(
                    success.timestamp - event.timestamp <= WINDOW,
                    f"{prefix}: a failure falls outside the preceding 5-minute window",
                )

            if failed:
                check(
                    alert.first_seen == min(event.timestamp for event in failed),
                    f"{prefix}: first_seen does not match earliest failure",
                )
                check(
                    alert.last_seen == success.timestamp,
                    f"{prefix}: last_seen does not match success timestamp",
                )

    elif alert.rule_id == "SOC-003":
        usernames = tuple(sorted({event.username for event in evidence}))
        check(
            usernames == tuple(alert.targeted_usernames),
            f"{prefix}: targeted_usernames do not match evidence usernames",
        )
        check(
            len(usernames) >= FAILURE_THRESHOLD,
            f"{prefix}: fewer than {FAILURE_THRESHOLD} distinct usernames",
        )


def main():
    engine = DetectionEngine()
    boundary_alerts = {}

    print("\n========== SENTINELLOG EVIDENCE INTEGRITY CHECK ==========\n")

    for filename in DATASETS:
        path = Path("data/samples") / filename

        with path.open(encoding="utf-8") as file:
            parsed = parse_lines(file.readlines(), reference_year=REFERENCE_YEAR)

        events_by_id = {event.event_id: event for event in parsed.events}
        detection = engine.run(parsed.events)

        print(f"DATASET: {filename}")
        print(f"  Parsed events : {len(parsed.events)}")
        print(f"  Alerts        : {len(detection.alerts)}")

        for alert in detection.alerts:
            verify_alert(alert, events_by_id, filename)
            print(
                f"  Checked       : {alert.rule_id} | "
                f"{alert.source_ip} | evidence={alert.evidence_count}"
            )

            if filename == "06_boundary_cases.log":
                boundary_alerts[(alert.rule_id, alert.source_ip)] = True

        print()

    # Boundary cases documented in data/samples/README.md / project context.
    boundary_expectations = [
        ("SOC-001", "203.0.113.200", True, "Case A: exact five-minute boundary"),
        ("SOC-001", "203.0.113.201", False, "Case B: one second outside window"),
        ("SOC-001", "203.0.113.202", True, "Case C: SOC-001 boundary"),
        ("SOC-002", "203.0.113.202", True, "Case C: SOC-002 boundary"),
        ("SOC-001", "203.0.113.203", True, "Case D: SOC-001 boundary"),
        ("SOC-002", "203.0.113.203", False, "Case D: simultaneous success/failure"),
    ]

    print("BOUNDARY CASE CHECKS")
    for rule_id, source_ip, expected, description in boundary_expectations:
        actual = boundary_alerts.get((rule_id, source_ip), False)
        check(
            actual == expected,
            f"{description}: expected alert={expected}, observed alert={actual}",
        )
        print(
            f"  {description}: expected={'YES' if expected else 'NO'}, "
            f"actual={'YES' if actual else 'NO'}"
        )

    print("\n========== RESULT ==========")
    print(f"Checks performed : {checks}")
    print(f"Failures         : {len(failures)}")

    if failures:
        print("\nISSUES FOUND:")
        for item in failures:
            print(f"  - {item}")
        print("\nEvidence integrity verification: FAILED")
    else:
        print("\nEvidence integrity verification: PASSED")


if __name__ == "__main__":
    main()
