#!/usr/bin/env python3
"""
SentinelLog — CLI entry point

Usage:
    sentinellog <logfile> [--year YEAR]

Arguments:
    logfile      Path to an OpenSSH authentication log file.
    --year YEAR  Year the log file was recorded (default: current year).
                 Syslog timestamps do not include a year; you must supply it
                 when the log is from a previous year.
"""

import argparse
import datetime
import sys

from parser.auth_parser import parse_lines
from detection.detection_engine import DetectionEngine, DetectionConfig


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sentinellog",
        description="Analyse an OpenSSH authentication log and report suspicious activity.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("logfile", help="Path to the log file to analyse.")
    p.add_argument(
        "--year",
        type=int,
        default=datetime.datetime.now().year,
        metavar="YEAR",
        help="Year the log was recorded (default: current year).",
    )
    p.add_argument(
        "--failure-threshold",
        type=int,
        default=5,
        metavar="N",
        help="Failures from the same IP within the window to trigger an alert (default: 5).",
    )
    p.add_argument(
        "--username-threshold",
        type=int,
        default=5,
        metavar="N",
        help="Distinct usernames targeted from the same IP to trigger a spray alert (default: 5).",
    )
    p.add_argument(
        "--window",
        type=int,
        default=5,
        metavar="MINUTES",
        help="Rolling detection window in minutes (default: 5).",
    )
    return p


def _print_summary(parsed_count: int, total_lines: int, alert_count: int) -> None:
    print(f"Analysed  {parsed_count} auth events from {total_lines} lines")
    print(f"Alerts    {alert_count}")
    print()


def _print_alert(index: int, alert) -> None:
    print(f"Alert {index}")
    print(f"  Rule      {alert.rule_id} — {alert.rule_name}")
    print(f"  Severity  {alert.severity}")
    print(f"  Source IP {alert.source_ip}")
    if alert.username:
        print(f"  Username  {alert.username}")
    if alert.targeted_usernames:
        print(f"  Targets   {', '.join(alert.targeted_usernames)}")
    print(f"  Window    {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')} → {alert.last_seen.strftime('%H:%M:%S')} UTC")
    print(f"  Evidence  {alert.evidence_count} events")
    print(f"  Detail    {alert.description}")
    print()


def main() -> None:
    args = _build_parser().parse_args()

    try:
        with open(args.logfile) as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: file not found — {args.logfile}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"Error: could not read file — {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        cfg = DetectionConfig(
            failure_threshold=args.failure_threshold,
            username_threshold=args.username_threshold,
            window_minutes=args.window,
        )
    except ValueError as exc:
        print(f"Error: invalid threshold — {exc}", file=sys.stderr)
        sys.exit(1)

    result = parse_lines(lines, reference_year=args.year)
    detection = DetectionEngine(cfg).run(result.events)

    _print_summary(result.parsed_count, result.total_lines, len(detection.alerts))

    if not detection.alerts:
        print("No suspicious activity detected.")
        return

    for i, alert in enumerate(detection.alerts, start=1):
        _print_alert(i, alert)


if __name__ == "__main__":
    main()
