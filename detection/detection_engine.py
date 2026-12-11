"""
SentinelLog V1 — Deterministic Detection Engine
=================================================

Consumes a list of ``AuthEvent`` objects produced by the parser and
evaluates three deterministic detection rules, returning structured
``Alert`` objects.

Detection Rules
---------------
SOC-001  Brute-force authentication attempts
         ≥ N failures from the same source IP within a rolling window.

SOC-002  Successful authentication after repeated failures
         A successful login for the same (source_ip, username) pair
         occurs within the window following ≥ N earlier failures.

SOC-003  Multiple username targeting (credential spray)
         ≥ N *distinct* usernames targeted by failures from the same
         source IP within a rolling window.

Default thresholds (all configurable via ``DetectionConfig``)
-------------------------------------------------------------
  FAILURE_THRESHOLD  = 5
  USERNAME_THRESHOLD = 5
  WINDOW_MINUTES     = 5

Severity policy (project-defined, not universal standards)
----------------------------------------------------------
  SOC-001  HIGH
  SOC-002  HIGH
  SOC-003  MEDIUM

Alert IDs
---------
Each ``Alert`` carries a deterministic SHA-256 ``alert_id`` derived from
the rule ID, source IP, and the sorted frozenset of supporting
``evidence_event_ids``.  The same evidence always produces the same alert
ID.  Alert IDs are unique within a single engine run; cross-run collisions
are possible if identical evidence is re-processed (see DEVELOPMENT.md).

Deduplication
-------------
Within a single ``run()`` call the engine deduplicates alerts by
``alert_id``: if two overlapping windows produce identical evidence sets
they yield only one alert.  Alerts with different evidence sets (even for
the same IP) are kept separately.

Timestamp handling
------------------
All timestamps must be timezone-aware.  The engine raises ``ValueError``
if a naive timestamp is encountered during correlation.  Out-of-order
events are sorted before processing.

Limitations
-----------
- No persistence: alerts are not stored to a database in this module.
- No file I/O: the engine operates purely on in-memory AuthEvent lists.
- No streaming: the engine processes a complete batch at once.
- Rolling-window overlap: for SOC-001 and SOC-003 each qualifying group of
  events anchored at a unique starting event produces one alert candidate;
  deduplication by alert_id collapses identical evidence.
- For SOC-002 each (source_ip, username, success_event) triple is evaluated
  independently; multiple successes for the same pair each produce their
  own alert if they qualify.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from parser.auth_parser import AuthEvent, EVENT_TYPE_FAILURE, EVENT_TYPE_SUCCESS

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class DetectionConfig:
    """
    Configurable thresholds for the detection engine.

    Attributes
    ----------
    failure_threshold : int
        Minimum number of failures required to trigger SOC-001 and SOC-002.
        Must be >= 1.
    username_threshold : int
        Minimum number of distinct usernames required to trigger SOC-003.
        Must be >= 1.
    window_minutes : int
        Width of the rolling correlation window in minutes (inclusive on
        both boundaries).  Must be >= 1.
    """
    failure_threshold: int = 5
    username_threshold: int = 5
    window_minutes: int = 5

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError(
                f"failure_threshold must be >= 1, got {self.failure_threshold}"
            )
        if self.username_threshold < 1:
            raise ValueError(
                f"username_threshold must be >= 1, got {self.username_threshold}"
            )
        if self.window_minutes < 1:
            raise ValueError(
                f"window_minutes must be >= 1, got {self.window_minutes}"
            )


# ---------------------------------------------------------------------------
# Alert model
# ---------------------------------------------------------------------------

SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"


@dataclass(frozen=True)
class Alert:
    """
    A single detection alert produced by the engine.

    Attributes
    ----------
    alert_id : str
        Deterministic SHA-256 hex digest of ``rule_id + source_ip +
        sorted(evidence_event_ids)``.  Identical evidence always produces
        the same ID.
    rule_id : str
        Identifier of the triggered rule (``"SOC-001"``, ``"SOC-002"``,
        ``"SOC-003"``).
    rule_name : str
        Human-readable rule name.
    severity : str
        ``"HIGH"`` or ``"MEDIUM"`` (project policy, not universal standards).
    source_ip : str
        Source IP address that triggered the rule.
    username : Optional[str]
        Relevant username for SOC-001 (``None``) and SOC-002 (the target
        user).  For SOC-003 this field is ``None``; use
        ``targeted_usernames`` instead.
    targeted_usernames : tuple[str, ...]
        For SOC-003: the distinct usernames targeted.  Empty tuple for
        SOC-001 and SOC-002.
    description : str
        Plain-language explanation of why the rule triggered.  Does not
        claim that an attack occurred or an account was compromised.
    first_seen : datetime
        Timestamp of the earliest supporting event.
    last_seen : datetime
        Timestamp of the latest supporting event.
    evidence_event_ids : tuple[str, ...]
        Deduplicated, sorted event IDs of the supporting AuthEvents.
    evidence_count : int
        Number of supporting events (length of ``evidence_event_ids``).
    detection_timestamp : datetime
        UTC timestamp of when the alert was produced by the engine.
    """
    alert_id: str
    rule_id: str
    rule_name: str
    severity: str
    source_ip: str
    username: Optional[str]
    targeted_usernames: tuple[str, ...]
    description: str
    first_seen: datetime
    last_seen: datetime
    evidence_event_ids: tuple[str, ...]
    evidence_count: int
    detection_timestamp: datetime


@dataclass
class DetectionResult:
    """
    Aggregated output of one ``DetectionEngine.run()`` call.

    Attributes
    ----------
    alerts : list[Alert]
        All deduplicated alerts produced across all three rules.
    total_events_evaluated : int
        Total number of ``AuthEvent`` objects passed to the engine.
    soc001_alerts : int
        Number of SOC-001 alerts in this result.
    soc002_alerts : int
        Number of SOC-002 alerts in this result.
    soc003_alerts : int
        Number of SOC-003 alerts in this result.
    """
    alerts: list[Alert] = field(default_factory=list)
    total_events_evaluated: int = 0
    soc001_alerts: int = 0
    soc002_alerts: int = 0
    soc003_alerts: int = 0


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _require_aware(ts: datetime, context: str = "") -> None:
    """Raise ValueError if *ts* is a naive (tz-unaware) datetime."""
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError(
            f"Naive timestamp encountered{' in ' + context if context else ''}. "
            "All AuthEvent timestamps must be timezone-aware."
        )


def _make_alert_id(rule_id: str, source_ip: str, event_ids: tuple[str, ...]) -> str:
    """Return a deterministic SHA-256 alert ID from rule, IP, and evidence."""
    payload = f"{rule_id}:{source_ip}:{','.join(sorted(event_ids))}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _window_end(start: datetime, window: timedelta) -> datetime:
    return start + window


# ---------------------------------------------------------------------------
# Detection Engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """
    Deterministic authentication event detection engine.

    Usage
    -----
    ::

        from detection.detection_engine import DetectionEngine, DetectionConfig
        from parser.auth_parser import parse_lines

        config = DetectionConfig(failure_threshold=5, window_minutes=5)
        engine = DetectionEngine(config)

        result = engine.run(parse_result.events)
        for alert in result.alerts:
            print(alert.rule_id, alert.source_ip, alert.description)
    """

    def __init__(self, config: Optional[DetectionConfig] = None) -> None:
        self._config = config or DetectionConfig()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self, events: list[AuthEvent]) -> DetectionResult:
        """
        Evaluate all three detection rules against *events*.

        Parameters
        ----------
        events : list[AuthEvent]
            Parsed authentication events.  Must contain only valid
            ``AuthEvent`` instances; malformed parser records must not be
            included.  An empty list returns a result with no alerts.

        Returns
        -------
        DetectionResult
            Deduplicated alerts and summary statistics.
        """
        result = DetectionResult(total_events_evaluated=len(events))
        if not events:
            return result

        # Validate and sort by timestamp (ascending), then by event_id for
        # a deterministic tie-break when timestamps are identical.
        for ev in events:
            _require_aware(ev.timestamp, context=f"event_id={ev.event_id}")

        sorted_events = sorted(events, key=lambda e: (e.timestamp, e.event_id))

        seen_alert_ids: set[str] = set()
        detection_ts = datetime.now(tz=timezone.utc)

        for alert in self._run_soc001(sorted_events, detection_ts):
            if alert.alert_id not in seen_alert_ids:
                seen_alert_ids.add(alert.alert_id)
                result.alerts.append(alert)
                result.soc001_alerts += 1

        for alert in self._run_soc002(sorted_events, detection_ts):
            if alert.alert_id not in seen_alert_ids:
                seen_alert_ids.add(alert.alert_id)
                result.alerts.append(alert)
                result.soc002_alerts += 1

        for alert in self._run_soc003(sorted_events, detection_ts):
            if alert.alert_id not in seen_alert_ids:
                seen_alert_ids.add(alert.alert_id)
                result.alerts.append(alert)
                result.soc003_alerts += 1

        return result

    # ------------------------------------------------------------------
    # SOC-001 — Brute-force
    # ------------------------------------------------------------------

    def _run_soc001(
        self, sorted_events: list[AuthEvent], detection_ts: datetime
    ) -> list[Alert]:
        """
        SOC-001: ≥ failure_threshold failures from the same source_ip
        within a rolling window_minutes window.

        Algorithm: for each failure event used as a window anchor (i),
        collect all subsequent failures from the same IP within the window.
        If the count meets the threshold, produce an alert candidate.
        Deduplication by alert_id collapses windows with identical evidence.
        """
        cfg = self._config
        window = timedelta(minutes=cfg.window_minutes)
        threshold = cfg.failure_threshold

        failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
        for ev in sorted_events:
            if ev.event_type == EVENT_TYPE_FAILURE:
                failures_by_ip[ev.source_ip].append(ev)

        alerts: list[Alert] = []
        for ip, ip_events in failures_by_ip.items():
            # ip_events is already sorted (inherited from sorted_events)
            n = len(ip_events)
            for i in range(n):
                anchor = ip_events[i]
                win_end = _window_end(anchor.timestamp, window)
                window_evs = [
                    e for e in ip_events[i:]
                    if e.timestamp <= win_end
                ]
                # Deduplicate by event_id: the threshold and evidence count
                # are both based on distinct event IDs, so that an alert only
                # fires when genuinely distinct events are present.
                ev_ids = tuple(sorted({e.event_id for e in window_evs}))
                if len(ev_ids) < threshold:
                    continue
                alert_id = _make_alert_id("SOC-001", ip, ev_ids)
                alerts.append(Alert(
                    alert_id=alert_id,
                    rule_id="SOC-001",
                    rule_name="Brute-force authentication attempts",
                    severity=SEVERITY_HIGH,
                    source_ip=ip,
                    username=None,
                    targeted_usernames=(),
                    description=(
                        f"{len(window_evs)} failed authentication attempt(s) "
                        f"from {ip} detected within a "
                        f"{cfg.window_minutes}-minute window "
                        f"(threshold: {threshold}). "
                        "This pattern is consistent with a brute-force attempt "
                        "but does not confirm one."
                    ),
                    first_seen=window_evs[0].timestamp,
                    last_seen=window_evs[-1].timestamp,
                    evidence_event_ids=ev_ids,
                    evidence_count=len(ev_ids),
                    detection_timestamp=detection_ts,
                ))
        return alerts

    # ------------------------------------------------------------------
    # SOC-002 — Success after failures
    # ------------------------------------------------------------------

    def _run_soc002(
        self, sorted_events: list[AuthEvent], detection_ts: datetime
    ) -> list[Alert]:
        """
        SOC-002: a successful login for (source_ip, username) occurs
        within window_minutes after ≥ failure_threshold failures for the
        same pair.

        Algorithm: for each success event, look back through all events
        strictly earlier than the success timestamp for failures on the
        same (ip, username) pair.  Failures within [success_ts −
        window_minutes, success_ts) qualify.  If the count meets the
        threshold, produce an alert.
        """
        cfg = self._config
        window = timedelta(minutes=cfg.window_minutes)
        threshold = cfg.failure_threshold

        alerts: list[Alert] = []
        for ev in sorted_events:
            if ev.event_type != EVENT_TYPE_SUCCESS:
                continue
            success_ts = ev.timestamp
            window_start = success_ts - window

            qualifying_failures = [
                f for f in sorted_events
                if (
                    f.event_type == EVENT_TYPE_FAILURE
                    and f.source_ip == ev.source_ip
                    and f.username == ev.username
                    and f.timestamp < success_ts
                    and f.timestamp >= window_start
                )
            ]
            # Deduplicate qualifying failures by event_id before threshold
            # check, keeping only the first occurrence of each ID to ensure
            # the threshold and evidence count reflect distinct events.
            seen_failure_ids: set[str] = set()
            dedup_failures: list[AuthEvent] = []
            for f in qualifying_failures:
                if f.event_id not in seen_failure_ids:
                    seen_failure_ids.add(f.event_id)
                    dedup_failures.append(f)
            if len(dedup_failures) < threshold:
                continue

            all_evidence = dedup_failures + [ev]
            ev_ids = tuple(sorted({e.event_id for e in all_evidence}))
            alert_id = _make_alert_id("SOC-002", ev.source_ip, ev_ids)
            alerts.append(Alert(
                alert_id=alert_id,
                rule_id="SOC-002",
                rule_name="Successful authentication after repeated failures",
                severity=SEVERITY_HIGH,
                source_ip=ev.source_ip,
                username=ev.username,
                targeted_usernames=(),
                description=(
                    f"User '{ev.username}' successfully authenticated from "
                    f"{ev.source_ip} following {len(dedup_failures)} "
                    f"failed attempt(s) within the preceding "
                    f"{cfg.window_minutes} minutes "
                    f"(threshold: {threshold}). "
                    "This pattern may indicate a successful brute-force login "
                    "but does not confirm account compromise."
                ),
                first_seen=dedup_failures[0].timestamp,
                last_seen=success_ts,
                evidence_event_ids=ev_ids,
                evidence_count=len(ev_ids),
                detection_timestamp=detection_ts,
            ))
        return alerts

    # ------------------------------------------------------------------
    # SOC-003 — Username spray
    # ------------------------------------------------------------------

    def _run_soc003(
        self, sorted_events: list[AuthEvent], detection_ts: datetime
    ) -> list[Alert]:
        """
        SOC-003: ≥ username_threshold *distinct* usernames targeted by
        failures from the same source_ip within a rolling window.

        Algorithm: same sliding-window approach as SOC-001 but counts
        distinct usernames within the window rather than raw failure count.
        """
        cfg = self._config
        window = timedelta(minutes=cfg.window_minutes)
        threshold = cfg.username_threshold

        failures_by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
        for ev in sorted_events:
            if ev.event_type == EVENT_TYPE_FAILURE:
                failures_by_ip[ev.source_ip].append(ev)

        alerts: list[Alert] = []
        for ip, ip_events in failures_by_ip.items():
            n = len(ip_events)
            for i in range(n):
                anchor = ip_events[i]
                win_end = _window_end(anchor.timestamp, window)
                window_evs = [
                    e for e in ip_events[i:]
                    if e.timestamp <= win_end
                ]
                # Deduplicate window events by event_id (preserving the
                # earliest-seen order so that first_seen is correct) before
                # deriving all downstream values.  Every alert field —
                # distinct_usernames, targeted_usernames, evidence_event_ids,
                # evidence_count, first_seen, and last_seen — must be derived
                # exclusively from this deduplicated collection so that the
                # threshold and the evidence are always self-consistent.
                seen_ids: set[str] = set()
                dedup_evs: list[AuthEvent] = []
                for e in window_evs:
                    if e.event_id not in seen_ids:
                        seen_ids.add(e.event_id)
                        dedup_evs.append(e)
                distinct_usernames = {e.username for e in dedup_evs}
                if len(distinct_usernames) < threshold:
                    continue
                ev_ids = tuple(sorted(seen_ids))
                sorted_usernames = tuple(sorted(distinct_usernames))
                alert_id = _make_alert_id("SOC-003", ip, ev_ids)
                alerts.append(Alert(
                    alert_id=alert_id,
                    rule_id="SOC-003",
                    rule_name="Multiple username targeting",
                    severity=SEVERITY_MEDIUM,
                    source_ip=ip,
                    username=None,
                    targeted_usernames=sorted_usernames,
                    description=(
                        f"{len(distinct_usernames)} distinct username(s) "
                        f"targeted by failed authentication attempts from "
                        f"{ip} within a {cfg.window_minutes}-minute window "
                        f"(threshold: {threshold}). "
                        "This pattern is consistent with a credential spray "
                        "but does not confirm one."
                    ),
                    first_seen=dedup_evs[0].timestamp,
                    last_seen=dedup_evs[-1].timestamp,
                    evidence_event_ids=ev_ids,
                    evidence_count=len(ev_ids),
                    detection_timestamp=detection_ts,
                ))
        return alerts
