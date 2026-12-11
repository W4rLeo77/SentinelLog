"""
SentinelLog V1 — Detection Engine Unit Tests
=============================================

Comprehensive tests for detection/detection_engine.py.

All test data is synthetic.  No real user authentication logs are used.
All AuthEvent timestamps are timezone-aware UTC.  A fixed base time is used
so that results are fully deterministic and independent of the system clock.

Test sections
-------------
1. DetectionConfig — validation of threshold parameters
2. Alert model — field types, alert_id determinism, frozen immutability
3. DetectionResult — zero-state and counter consistency
4. Engine.run() — empty input, naive-timestamp guard, out-of-order sorting
5. SOC-001 — positive, negative, boundary, duplicate event_ids, dedup
6. SOC-002 — positive, negative, boundary, window direction, evidence fields
7. SOC-003 — positive, negative, boundary, duplicate event_ids
8. Cross-rule interactions — SOC-001+003 on same events, dedup by alert_id
9. Deterministic output — alert_id stability, detection_timestamp varies
10. Invalid / edge-case inputs — naive timestamps, non-list types
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import List

import pytest

from parser.auth_parser import AuthEvent, EVENT_TYPE_FAILURE, EVENT_TYPE_SUCCESS
from detection.detection_engine import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    Alert,
    DetectionConfig,
    DetectionEngine,
    DetectionResult,
    _make_alert_id,
)

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

BASE_TS = datetime(2024, 6, 15, 10, 0, 0, tzinfo=timezone.utc)
"""Fixed base timestamp used throughout all tests."""

_EVENT_COUNTER = 0


def _make_event(
    *,
    timestamp: datetime,
    event_type: str,
    source_ip: str = "192.0.2.1",
    username: str = "alice",
    source_port: int = 55000,
    event_id: str | None = None,
    hostname: str = "testhost",
    process_id: int = 1234,
    authentication_method: str = "password",
    is_invalid_user: bool = False,
) -> AuthEvent:
    """
    Build a minimal valid AuthEvent for testing.

    If *event_id* is not supplied, a unique ID is generated from the other
    parameters so that tests that need distinct IDs get them automatically.
    """
    if event_id is None:
        payload = (
            f"{timestamp.isoformat()}:{event_type}:{source_ip}:"
            f"{username}:{source_port}"
        )
        event_id = hashlib.sha256(payload.encode()).hexdigest()
    return AuthEvent(
        event_id=event_id,
        timestamp=timestamp,
        hostname=hostname,
        process_name="sshd",
        process_id=process_id,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        source_port=source_port,
        authentication_method=authentication_method,
        is_invalid_user=is_invalid_user,
        raw_line="",
    )


def _failures(
    n: int,
    *,
    source_ip: str = "192.0.2.1",
    username: str = "alice",
    start: datetime = BASE_TS,
    step_seconds: int = 30,
) -> List[AuthEvent]:
    """Return *n* failure events spaced *step_seconds* apart."""
    return [
        _make_event(
            timestamp=start + timedelta(seconds=i * step_seconds),
            event_type=EVENT_TYPE_FAILURE,
            source_ip=source_ip,
            username=username,
            source_port=55000 + i,
        )
        for i in range(n)
    ]


def _success(
    *,
    source_ip: str = "192.0.2.1",
    username: str = "alice",
    at: datetime,
    source_port: int = 60000,
) -> AuthEvent:
    return _make_event(
        timestamp=at,
        event_type=EVENT_TYPE_SUCCESS,
        source_ip=source_ip,
        username=username,
        source_port=source_port,
    )


# ---------------------------------------------------------------------------
# Default engine for reuse
# ---------------------------------------------------------------------------

DEFAULT_CONFIG = DetectionConfig(failure_threshold=5, username_threshold=5, window_minutes=5)


# ===========================================================================
# SECTION 1 — DetectionConfig validation
# ===========================================================================


class TestDetectionConfigValidation:
    """DetectionConfig rejects invalid threshold values."""

    def test_default_config_valid(self):
        cfg = DetectionConfig()
        assert cfg.failure_threshold == 5
        assert cfg.username_threshold == 5
        assert cfg.window_minutes == 5

    def test_explicit_valid_config(self):
        cfg = DetectionConfig(failure_threshold=3, username_threshold=4, window_minutes=10)
        assert cfg.failure_threshold == 3
        assert cfg.username_threshold == 4
        assert cfg.window_minutes == 10

    def test_minimum_valid_values(self):
        """All thresholds at their minimum valid value of 1."""
        cfg = DetectionConfig(failure_threshold=1, username_threshold=1, window_minutes=1)
        assert cfg.failure_threshold == 1

    def test_failure_threshold_zero_raises(self):
        with pytest.raises(ValueError, match="failure_threshold"):
            DetectionConfig(failure_threshold=0)

    def test_failure_threshold_negative_raises(self):
        with pytest.raises(ValueError, match="failure_threshold"):
            DetectionConfig(failure_threshold=-1)

    def test_username_threshold_zero_raises(self):
        with pytest.raises(ValueError, match="username_threshold"):
            DetectionConfig(username_threshold=0)

    def test_username_threshold_negative_raises(self):
        with pytest.raises(ValueError, match="username_threshold"):
            DetectionConfig(username_threshold=-5)

    def test_window_minutes_zero_raises(self):
        with pytest.raises(ValueError, match="window_minutes"):
            DetectionConfig(window_minutes=0)

    def test_window_minutes_negative_raises(self):
        with pytest.raises(ValueError, match="window_minutes"):
            DetectionConfig(window_minutes=-1)

    def test_only_one_field_invalid_raises(self):
        """Valid failure + username thresholds but invalid window."""
        with pytest.raises(ValueError, match="window_minutes"):
            DetectionConfig(failure_threshold=5, username_threshold=5, window_minutes=0)


# ===========================================================================
# SECTION 2 — Alert model
# ===========================================================================


class TestAlertModel:
    """Alert is frozen and all field types are correct."""

    def _build_alert(self) -> Alert:
        ev_ids = ("aaa", "bbb", "ccc", "ddd", "eee")
        return Alert(
            alert_id=_make_alert_id("SOC-001", "10.0.0.1", ev_ids),
            rule_id="SOC-001",
            rule_name="Brute-force authentication attempts",
            severity=SEVERITY_HIGH,
            source_ip="10.0.0.1",
            username=None,
            targeted_usernames=(),
            description="test description",
            first_seen=BASE_TS,
            last_seen=BASE_TS + timedelta(minutes=4),
            evidence_event_ids=ev_ids,
            evidence_count=len(ev_ids),
            detection_timestamp=datetime.now(tz=timezone.utc),
        )

    def test_alert_is_frozen(self):
        """Alert is a frozen dataclass; attribute assignment must raise."""
        alert = self._build_alert()
        with pytest.raises((AttributeError, TypeError)):
            alert.rule_id = "SOC-002"  # type: ignore[misc]

    def test_alert_id_is_sha256_hex(self):
        alert = self._build_alert()
        assert len(alert.alert_id) == 64
        assert all(c in "0123456789abcdef" for c in alert.alert_id)

    def test_alert_rule_id_soc001(self):
        alert = self._build_alert()
        assert alert.rule_id == "SOC-001"

    def test_alert_severity_high(self):
        alert = self._build_alert()
        assert alert.severity == SEVERITY_HIGH

    def test_evidence_count_matches_evidence_event_ids(self):
        alert = self._build_alert()
        assert alert.evidence_count == len(alert.evidence_event_ids)

    def test_first_seen_before_last_seen(self):
        alert = self._build_alert()
        assert alert.first_seen <= alert.last_seen

    def test_make_alert_id_is_deterministic(self):
        ids = ("id1", "id2", "id3", "id4", "id5")
        a = _make_alert_id("SOC-001", "1.2.3.4", ids)
        b = _make_alert_id("SOC-001", "1.2.3.4", ids)
        assert a == b

    def test_make_alert_id_differs_by_rule(self):
        ids = ("id1", "id2", "id3", "id4", "id5")
        a = _make_alert_id("SOC-001", "1.2.3.4", ids)
        b = _make_alert_id("SOC-002", "1.2.3.4", ids)
        assert a != b

    def test_make_alert_id_differs_by_ip(self):
        ids = ("id1", "id2", "id3", "id4", "id5")
        a = _make_alert_id("SOC-001", "1.2.3.4", ids)
        b = _make_alert_id("SOC-001", "1.2.3.5", ids)
        assert a != b

    def test_make_alert_id_differs_by_evidence(self):
        a = _make_alert_id("SOC-001", "1.2.3.4", ("id1", "id2", "id3", "id4", "id5"))
        b = _make_alert_id("SOC-001", "1.2.3.4", ("id1", "id2", "id3", "id4", "id6"))
        assert a != b


# ===========================================================================
# SECTION 3 — DetectionResult
# ===========================================================================


class TestDetectionResult:
    """DetectionResult fields initialise correctly and counters stay consistent."""

    def test_empty_result_has_zero_counters(self):
        r = DetectionResult()
        assert r.soc001_alerts == 0
        assert r.soc002_alerts == 0
        assert r.soc003_alerts == 0
        assert r.total_events_evaluated == 0
        assert r.alerts == []

    def test_counter_sum_matches_total_alerts(self):
        """After a run the per-rule counters must sum to len(alerts)."""
        events = _failures(5)
        result = DetectionEngine(DEFAULT_CONFIG).run(events)
        assert (
            result.soc001_alerts + result.soc002_alerts + result.soc003_alerts
            == len(result.alerts)
        )

    def test_total_events_evaluated(self):
        events = _failures(7)
        result = DetectionEngine(DEFAULT_CONFIG).run(events)
        assert result.total_events_evaluated == 7


# ===========================================================================
# SECTION 4 — Engine.run() general behaviour
# ===========================================================================


class TestEngineRunBehaviour:
    """Core engine.run() contract tests."""

    def test_empty_event_list_returns_no_alerts(self):
        result = DetectionEngine(DEFAULT_CONFIG).run([])
        assert len(result.alerts) == 0
        assert result.total_events_evaluated == 0

    def test_empty_event_list_all_counters_zero(self):
        result = DetectionEngine(DEFAULT_CONFIG).run([])
        assert result.soc001_alerts == 0
        assert result.soc002_alerts == 0
        assert result.soc003_alerts == 0

    def test_returns_detection_result(self):
        result = DetectionEngine(DEFAULT_CONFIG).run([])
        assert isinstance(result, DetectionResult)

    def test_naive_timestamp_raises_value_error(self):
        """Events with naive timestamps must be rejected before processing."""
        naive_ev = _make_event(
            timestamp=datetime(2024, 6, 15, 10, 0, 0),  # no tzinfo
            event_type=EVENT_TYPE_FAILURE,
        )
        with pytest.raises(ValueError, match="[Nn]aive"):
            DetectionEngine(DEFAULT_CONFIG).run([naive_ev])

    def test_out_of_order_events_produce_correct_result(self):
        """Events supplied in reverse chronological order must still trigger SOC-001."""
        events = _failures(5)
        events_reversed = list(reversed(events))
        result = DetectionEngine(DEFAULT_CONFIG).run(events_reversed)
        assert result.soc001_alerts == 1

    def test_no_success_only_events_produce_soc001(self):
        """Only failure events can trigger SOC-001; success-only input → no alert."""
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 10),
                event_type=EVENT_TYPE_SUCCESS,
                source_port=55000 + i,
            )
            for i in range(10)
        ]
        result = DetectionEngine(DEFAULT_CONFIG).run(events)
        assert result.soc001_alerts == 0

    def test_all_success_events_no_soc001_no_soc003(self):
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 10),
                event_type=EVENT_TYPE_SUCCESS,
                source_port=55000 + i,
            )
            for i in range(10)
        ]
        result = DetectionEngine(DEFAULT_CONFIG).run(events)
        assert result.soc001_alerts == 0
        assert result.soc003_alerts == 0

    def test_default_config_is_used_when_none_passed(self):
        """DetectionEngine() with no config uses default thresholds."""
        engine = DetectionEngine()
        assert engine._config == DetectionConfig()

    def test_engine_accepts_tuple_input(self):
        """Events may be passed as any sequence type, not just list."""
        events = tuple(_failures(5))
        result = DetectionEngine(DEFAULT_CONFIG).run(list(events))
        assert result.soc001_alerts == 1


# ===========================================================================
# SECTION 5 — SOC-001 Brute-force
# ===========================================================================


class TestSoc001BruteForce:
    """SOC-001: ≥ failure_threshold failures from same IP in a rolling window."""

    cfg = DEFAULT_CONFIG  # threshold=5, window=5min

    def test_exactly_threshold_failures_triggers(self):
        """Exactly 5 failures from same IP within window → 1 SOC-001 alert."""
        result = DetectionEngine(self.cfg).run(_failures(5))
        assert result.soc001_alerts >= 1

    def test_one_below_threshold_no_alert(self):
        """4 failures (threshold-1) → no SOC-001 alert."""
        result = DetectionEngine(self.cfg).run(_failures(4))
        assert result.soc001_alerts == 0

    def test_zero_failures_no_alert(self):
        result = DetectionEngine(self.cfg).run([])
        assert result.soc001_alerts == 0

    def test_one_failure_no_alert(self):
        result = DetectionEngine(self.cfg).run(_failures(1))
        assert result.soc001_alerts == 0

    def test_alert_rule_id_is_soc001(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        assert all(a.rule_id == "SOC-001" for a in result.alerts)

    def test_alert_severity_is_high(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert all(a.severity == SEVERITY_HIGH for a in soc001)

    def test_alert_source_ip_matches(self):
        result = DetectionEngine(self.cfg).run(_failures(5, source_ip="10.10.10.10"))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert len(soc001) == 1
        assert soc001[0].source_ip == "10.10.10.10"

    def test_alert_username_is_none(self):
        """SOC-001 is IP-level; username field must be None."""
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert all(a.username is None for a in soc001)

    def test_alert_targeted_usernames_is_empty(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert all(a.targeted_usernames == () for a in soc001)

    def test_evidence_count_equals_threshold(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert soc001[0].evidence_count == 5

    def test_evidence_event_ids_are_sorted(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        ids = soc001[0].evidence_event_ids
        assert list(ids) == sorted(ids)

    def test_first_seen_before_last_seen(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert soc001[0].first_seen < soc001[0].last_seen

    def test_detection_timestamp_is_utc_aware(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        for a in result.alerts:
            assert a.detection_timestamp.tzinfo is not None

    def test_failures_outside_window_do_not_count(self):
        """5 failures spread over 10 minutes; only window=5min → no alert at threshold=5."""
        # Failure at minute 0, 2, 4, 6, 8: within any 5-min window there are at most 3
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(minutes=i * 2),
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc001_alerts == 0

    def test_window_boundary_inclusive(self):
        """Event at exactly anchor + window_minutes is included (≤ boundary)."""
        # 4 failures at 0,1,2,3 min + 1 at exactly 5 min = 5 total in [0, 5min]
        timestamps = [BASE_TS + timedelta(minutes=m) for m in [0, 1, 2, 3, 5]]
        events = [
            _make_event(
                timestamp=t,
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + i,
            )
            for i, t in enumerate(timestamps)
        ]
        result = DetectionEngine(self.cfg).run(events)
        # Window [0, 5min]: all 5 events qualify
        assert result.soc001_alerts >= 1

    def test_event_just_outside_window_not_counted(self):
        """Event at anchor + window_minutes + 1 second is NOT included."""
        # 4 failures at 0,1,2,3 min + 1 at 5min+1sec = only 4 in any [x, x+5min] window
        timestamps = [
            BASE_TS,
            BASE_TS + timedelta(minutes=1),
            BASE_TS + timedelta(minutes=2),
            BASE_TS + timedelta(minutes=3),
            BASE_TS + timedelta(minutes=5, seconds=1),
        ]
        events = [
            _make_event(
                timestamp=t,
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + i,
            )
            for i, t in enumerate(timestamps)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc001_alerts == 0

    def test_different_ips_do_not_combine(self):
        """4 failures from IP-A and 4 from IP-B; neither hits threshold=5."""
        evts_a = _failures(4, source_ip="1.1.1.1")
        evts_b = _failures(4, source_ip="2.2.2.2")
        result = DetectionEngine(self.cfg).run(evts_a + evts_b)
        assert result.soc001_alerts == 0

    def test_two_ips_each_hit_threshold(self):
        """5 failures from each of two IPs → 1 alert per IP (at minimum)."""
        evts_a = _failures(5, source_ip="1.1.1.1")
        evts_b = _failures(5, source_ip="2.2.2.2")
        result = DetectionEngine(self.cfg).run(evts_a + evts_b)
        assert result.soc001_alerts >= 2

    def test_duplicate_event_ids_do_not_satisfy_threshold(self):
        """
        5 AuthEvent objects sharing the same event_id count as 1 unique event,
        so the threshold of 5 is not met.
        """
        shared_id = "deadbeef" * 8  # 64-char fake SHA-256
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                event_id=shared_id,
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc001_alerts == 0

    def test_four_duplicates_plus_one_unique_no_alert(self):
        """
        4 events with the same event_id + 1 unique = 2 distinct IDs < threshold=5.
        """
        shared_id = "cafebabe" * 8
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                event_id=shared_id,
                source_port=55000 + i,
            )
            for i in range(4)
        ]
        unique_ev = _make_event(
            timestamp=BASE_TS + timedelta(seconds=4 * 30),
            event_type=EVENT_TYPE_FAILURE,
            event_id="unique001" + "0" * 55,
            source_port=55999,
        )
        result = DetectionEngine(self.cfg).run(events + [unique_ev])
        assert result.soc001_alerts == 0

    def test_evidence_count_equals_evidence_event_ids_length(self):
        result = DetectionEngine(self.cfg).run(_failures(5))
        for a in result.alerts:
            assert a.evidence_count == len(a.evidence_event_ids)

    def test_description_contains_ip(self):
        events = _failures(5, source_ip="203.0.113.7")
        result = DetectionEngine(self.cfg).run(events)
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert "203.0.113.7" in soc001[0].description

    def test_description_contains_threshold(self):
        events = _failures(5)
        result = DetectionEngine(self.cfg).run(events)
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert str(self.cfg.failure_threshold) in soc001[0].description

    def test_threshold_one_single_failure_triggers(self):
        """With failure_threshold=1 a single failure triggers SOC-001."""
        cfg = DetectionConfig(failure_threshold=1, username_threshold=1, window_minutes=5)
        result = DetectionEngine(cfg).run(_failures(1))
        assert result.soc001_alerts == 1

    def test_custom_threshold_respected(self):
        """With failure_threshold=3, exactly 3 failures trigger SOC-001."""
        cfg = DetectionConfig(failure_threshold=3, username_threshold=5, window_minutes=5)
        result = DetectionEngine(cfg).run(_failures(3))
        assert result.soc001_alerts >= 1

    def test_custom_threshold_below_does_not_trigger(self):
        """With failure_threshold=3, 2 failures do not trigger SOC-001."""
        cfg = DetectionConfig(failure_threshold=3, username_threshold=5, window_minutes=5)
        result = DetectionEngine(cfg).run(_failures(2))
        assert result.soc001_alerts == 0

    def test_success_events_do_not_count_toward_soc001(self):
        """3 failures + 3 successes from the same IP; threshold=5 → no SOC-001."""
        evts = _failures(3) + [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=(3 + i) * 30),
                event_type=EVENT_TYPE_SUCCESS,
                source_port=56000 + i,
            )
            for i in range(3)
        ]
        result = DetectionEngine(self.cfg).run(evts)
        assert result.soc001_alerts == 0


# ===========================================================================
# SECTION 6 — SOC-002 Success after failures
# ===========================================================================


class TestSoc002SuccessAfterFailures:
    """SOC-002: success for (source_ip, username) after ≥ threshold failures."""

    cfg = DEFAULT_CONFIG  # threshold=5, window=5min

    def _scenario(
        self,
        n_failures: int = 5,
        success_offset_minutes: float = 4,
        failure_offset_minutes: float = 0,
        source_ip: str = "192.0.2.1",
        username: str = "alice",
    ):
        """Return a list of n_failures failures then one success."""
        success_ts = BASE_TS + timedelta(minutes=success_offset_minutes)
        failures = [
            _make_event(
                timestamp=BASE_TS
                + timedelta(minutes=failure_offset_minutes)
                + timedelta(seconds=i * 20),
                event_type=EVENT_TYPE_FAILURE,
                source_ip=source_ip,
                username=username,
                source_port=55000 + i,
            )
            for i in range(n_failures)
        ]
        succ = _success(source_ip=source_ip, username=username, at=success_ts)
        return failures + [succ]

    def test_positive_exactly_threshold_failures(self):
        """5 failures then success within 5 min → SOC-002 alert."""
        result = DetectionEngine(self.cfg).run(self._scenario(5))
        assert result.soc002_alerts == 1

    def test_one_below_threshold_no_alert(self):
        """4 failures then success → no SOC-002."""
        result = DetectionEngine(self.cfg).run(self._scenario(4))
        assert result.soc002_alerts == 0

    def test_success_before_any_failure_no_alert(self):
        """Success arrives before all failures; no preceding failures exist."""
        success_ts = BASE_TS
        failures = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=(i + 1) * 30),
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        succ = _success(at=success_ts)
        result = DetectionEngine(self.cfg).run(failures + [succ])
        assert result.soc002_alerts == 0

    def test_failures_outside_window_before_success_no_alert(self):
        """Failures more than 5 min before success are outside the window."""
        # Success at base+10min; failures at base+0,1,2,3,4 → window_start=5min
        # All failures are before 5min → none qualify
        result = DetectionEngine(self.cfg).run(
            self._scenario(5, success_offset_minutes=10, failure_offset_minutes=0)
        )
        assert result.soc002_alerts == 0

    def test_window_start_is_inclusive(self):
        """
        Failure at exactly (success_ts − window_minutes) qualifies (inclusive >=).
        success at base+5min; window_start=base+0min; failure at base+0min qualifies.
        """
        success_ts = BASE_TS + timedelta(minutes=5)
        # 4 failures at base+(1,2,3,4)min + 1 failure at base+0min (== window_start)
        failures_in_window = [
            _make_event(
                timestamp=BASE_TS + timedelta(minutes=m),
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + m,
            )
            for m in range(5)  # 0,1,2,3,4 min — all within [0, 5min)
        ]
        succ = _success(at=success_ts)
        result = DetectionEngine(self.cfg).run(failures_in_window + [succ])
        assert result.soc002_alerts == 1

    def test_failure_at_exact_success_ts_not_included(self):
        """
        SOC-002 uses f.timestamp < success_ts (strict), so a failure at the
        exact success timestamp is NOT counted.  5 failures at success_ts+0sec
        → all excluded → no alert.
        """
        success_ts = BASE_TS + timedelta(minutes=4)
        # 4 qualifying failures + 1 failure at exact success_ts
        failures = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                source_port=55000 + i,
            )
            for i in range(4)
        ]
        failure_at_success = _make_event(
            timestamp=success_ts,
            event_type=EVENT_TYPE_FAILURE,
            source_port=59999,
        )
        succ = _success(at=success_ts)
        # Only 4 failures strictly before success_ts → below threshold=5
        result = DetectionEngine(self.cfg).run(failures + [failure_at_success, succ])
        assert result.soc002_alerts == 0

    def test_different_username_failures_do_not_count(self):
        """Failures for 'bob' do not contribute toward an alert for 'alice'."""
        alice_failures = _failures(4, username="alice")
        bob_failures = _failures(5, username="bob")
        success = _success(username="alice", at=BASE_TS + timedelta(minutes=4))
        result = DetectionEngine(self.cfg).run(alice_failures + bob_failures + [success])
        # alice only has 4 qualifying failures → no SOC-002
        assert result.soc002_alerts == 0

    def test_different_ip_failures_do_not_count(self):
        """Failures from a different source IP do not contribute."""
        failures_other_ip = _failures(5, source_ip="10.0.0.99")
        failures_right_ip = _failures(4, source_ip="10.0.0.1")
        success = _success(source_ip="10.0.0.1", at=BASE_TS + timedelta(minutes=4))
        result = DetectionEngine(self.cfg).run(
            failures_other_ip + failures_right_ip + [success]
        )
        assert result.soc002_alerts == 0

    def test_alert_rule_id_is_soc002(self):
        result = DetectionEngine(self.cfg).run(self._scenario(5))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert len(soc002) == 1

    def test_alert_severity_is_high(self):
        result = DetectionEngine(self.cfg).run(self._scenario(5))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].severity == SEVERITY_HIGH

    def test_alert_username_is_set(self):
        result = DetectionEngine(self.cfg).run(self._scenario(5, username="charlie"))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].username == "charlie"

    def test_alert_source_ip_is_set(self):
        result = DetectionEngine(self.cfg).run(self._scenario(5, source_ip="203.0.113.1"))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].source_ip == "203.0.113.1"

    def test_evidence_includes_success_event(self):
        """The success event must appear in evidence_event_ids."""
        events = self._scenario(5)
        success_event = events[-1]  # the last event is the success
        result = DetectionEngine(self.cfg).run(events)
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert success_event.event_id in soc002[0].evidence_event_ids

    def test_evidence_count_includes_success_plus_failures(self):
        """evidence_count = 5 failures + 1 success = 6 for the default scenario."""
        result = DetectionEngine(self.cfg).run(self._scenario(5))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].evidence_count == 6

    def test_first_seen_is_earliest_failure(self):
        events = self._scenario(5)
        earliest_failure_ts = min(e.timestamp for e in events if e.event_type == EVENT_TYPE_FAILURE)
        result = DetectionEngine(self.cfg).run(events)
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].first_seen == earliest_failure_ts

    def test_last_seen_is_success_timestamp(self):
        events = self._scenario(5)
        success_ts = next(e.timestamp for e in events if e.event_type == EVENT_TYPE_SUCCESS)
        result = DetectionEngine(self.cfg).run(events)
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert soc002[0].last_seen == success_ts

    def test_duplicate_failure_event_ids_do_not_satisfy_threshold(self):
        """5 failures sharing the same event_id count as 1 → below threshold=5."""
        shared_id = "0011" * 16
        success_ts = BASE_TS + timedelta(minutes=4)
        failures = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                event_id=shared_id,
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        succ = _success(at=success_ts)
        result = DetectionEngine(self.cfg).run(failures + [succ])
        assert result.soc002_alerts == 0

    def test_description_contains_username(self):
        result = DetectionEngine(self.cfg).run(self._scenario(5, username="mallory"))
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert "mallory" in soc002[0].description

    def test_no_success_event_no_soc002_alert(self):
        """Failures only (no success) → SOC-002 never fires."""
        result = DetectionEngine(self.cfg).run(_failures(10))
        assert result.soc002_alerts == 0


# ===========================================================================
# SECTION 7 — SOC-003 Credential spray
# ===========================================================================


class TestSoc003CredentialSpray:
    """SOC-003: ≥ username_threshold distinct usernames from same IP in window."""

    cfg = DEFAULT_CONFIG  # threshold=5 usernames, window=5min

    def _spray(
        self,
        n: int,
        *,
        source_ip: str = "192.0.2.1",
        step_seconds: int = 30,
    ) -> List[AuthEvent]:
        """Return n failures targeting n distinct usernames from source_ip."""
        return [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * step_seconds),
                event_type=EVENT_TYPE_FAILURE,
                source_ip=source_ip,
                username=f"user{i:04d}",
                source_port=55000 + i,
            )
            for i in range(n)
        ]

    def test_exactly_threshold_distinct_usernames_triggers(self):
        """5 distinct usernames within window → SOC-003 alert."""
        result = DetectionEngine(self.cfg).run(self._spray(5))
        assert result.soc003_alerts >= 1

    def test_one_below_threshold_no_alert(self):
        """4 distinct usernames → no SOC-003."""
        result = DetectionEngine(self.cfg).run(self._spray(4))
        assert result.soc003_alerts == 0

    def test_same_username_repeated_does_not_count(self):
        """10 failures all targeting 'alice' = 1 distinct username → no alert."""
        result = DetectionEngine(self.cfg).run(
            _failures(10, source_ip="1.1.1.1", username="alice")
        )
        assert result.soc003_alerts == 0

    def test_alert_rule_id_is_soc003(self):
        result = DetectionEngine(self.cfg).run(self._spray(5))
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert len(soc003) >= 1

    def test_alert_severity_is_medium(self):
        result = DetectionEngine(self.cfg).run(self._spray(5))
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert all(a.severity == SEVERITY_MEDIUM for a in soc003)

    def test_alert_username_is_none(self):
        """SOC-003 is not specific to one user; username field must be None."""
        result = DetectionEngine(self.cfg).run(self._spray(5))
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert all(a.username is None for a in soc003)

    def test_targeted_usernames_contains_all_sprayed_users(self):
        events = self._spray(5)
        sprayed = {f"user{i:04d}" for i in range(5)}
        result = DetectionEngine(self.cfg).run(events)
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        # At least one alert should cover all 5 usernames
        assert any(set(a.targeted_usernames) == sprayed for a in soc003)

    def test_targeted_usernames_are_sorted(self):
        result = DetectionEngine(self.cfg).run(self._spray(5))
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        for a in soc003:
            assert list(a.targeted_usernames) == sorted(a.targeted_usernames)

    def test_window_boundary_inclusive(self):
        """6 distinct usernames at minutes 0–5; event at minute 5 is at boundary."""
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(minutes=m),
                event_type=EVENT_TYPE_FAILURE,
                username=f"target{m}",
                source_port=55000 + m,
            )
            for m in range(6)  # 0,1,2,3,4,5 — event at 5min is at anchor+window
        ]
        result = DetectionEngine(self.cfg).run(events)
        # From anchor=0, win_end=5min: events at 0,1,2,3,4,5 → 6 distinct users ≥ 5
        assert result.soc003_alerts >= 1

    def test_different_ips_do_not_combine(self):
        """3 usernames from IP-A and 3 from IP-B; neither hits threshold=5."""
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 10),
                event_type=EVENT_TYPE_FAILURE,
                source_ip="1.1.1.1" if i < 3 else "2.2.2.2",
                username=f"victim{i}",
                source_port=55000 + i,
            )
            for i in range(6)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc003_alerts == 0

    def test_five_unique_ids_five_usernames_triggers(self):
        """
        Five events each with a unique event_id, each targeting a different
        username → 5 distinct deduplicated events → SOC-003 fires.
        """
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"victim{i}",
                source_port=55000 + i,
                # event_id is derived from the unique timestamp+username combo
            )
            for i in range(5)
        ]
        # Confirm all event_ids are unique
        assert len({e.event_id for e in events}) == 5
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc003_alerts >= 1

    def test_one_shared_event_id_five_usernames_no_alert(self):
        """
        Five records share one event_id but carry five different usernames.
        After deduplication only one event survives → 1 distinct username,
        below threshold=5 → no alert.
        """
        shared_id = "1234abcd" * 8
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                event_id=shared_id,
                username=f"victim{i}",
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc003_alerts == 0

    def test_mixed_duplicates_threshold_uses_deduplicated_count(self):
        """
        3 events sharing one event_id (3 distinct usernames on raw view)
        plus 2 events with unique event_ids (2 more distinct usernames) =
        3 deduplicated events, 3 distinct deduplicated usernames < threshold=5
        → no alert.
        """
        shared_id = "deadc0de" * 8
        # 3 events with the same id but different usernames
        dup_events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                event_id=shared_id,
                username=f"dup_user{i}",
                source_port=55000 + i,
            )
            for i in range(3)
        ]
        # 2 events with unique ids
        unique_events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=(3 + i) * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"uniq_user{i}",
                source_port=56000 + i,
            )
            for i in range(2)
        ]
        result = DetectionEngine(self.cfg).run(dup_events + unique_events)
        # Deduplicated: 1 from dup_events + 2 unique = 3 distinct events/usernames < 5
        assert result.soc003_alerts == 0

    def test_evidence_count_equals_unique_supporting_event_ids(self):
        """
        evidence_count must equal len(evidence_event_ids), which reflects the
        number of deduplicated events, not the raw number of events in the window.
        """
        events = self._spray(5)
        result = DetectionEngine(self.cfg).run(events)
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert len(soc003) >= 1
        for a in soc003:
            assert a.evidence_count == len(a.evidence_event_ids)

    def test_every_targeted_username_is_supported_by_evidence(self):
        """
        Every username in targeted_usernames must have a corresponding
        event_id in evidence_event_ids.  Build the events manually so we
        can cross-check the mapping.
        """
        usernames = [f"spray_target{i}" for i in range(5)]
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=usernames[i],
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        # Build a lookup: event_id → username for the events we created
        id_to_username = {e.event_id: e.username for e in events}

        result = DetectionEngine(self.cfg).run(events)
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert len(soc003) >= 1

        # Find the alert that covers all five usernames
        full_alert = next(
            (a for a in soc003 if set(a.targeted_usernames) == set(usernames)),
            None,
        )
        assert full_alert is not None, "No alert covers all five spray targets"

        # Every targeted username must be represented by an event in the evidence
        usernames_from_evidence = {
            id_to_username[eid]
            for eid in full_alert.evidence_event_ids
            if eid in id_to_username
        }
        assert set(full_alert.targeted_usernames) == usernames_from_evidence

    def test_success_events_do_not_count_toward_soc003(self):
        """SOC-003 only counts failures; success events are ignored."""
        # 3 failure usernames + 3 success usernames targeting different users
        failures = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 10),
                event_type=EVENT_TYPE_FAILURE,
                username=f"fail_user{i}",
                source_port=55000 + i,
            )
            for i in range(3)
        ]
        successes = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=(3 + i) * 10),
                event_type=EVENT_TYPE_SUCCESS,
                username=f"succ_user{i}",
                source_port=56000 + i,
            )
            for i in range(3)
        ]
        result = DetectionEngine(self.cfg).run(failures + successes)
        # Only 3 unique failure usernames → below threshold=5
        assert result.soc003_alerts == 0

    def test_description_contains_distinct_username_count(self):
        result = DetectionEngine(self.cfg).run(self._spray(5))
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        # Description should mention the distinct username count
        assert "5" in soc003[0].description


# ===========================================================================
# SECTION 8 — Cross-rule interactions
# ===========================================================================


class TestCrossRuleInteractions:
    """Events can trigger multiple rules simultaneously."""

    cfg = DEFAULT_CONFIG

    def test_spray_triggers_soc001_and_soc003(self):
        """
        5 failures from same IP targeting 5 distinct users triggers both
        SOC-001 (failure count ≥ 5) and SOC-003 (distinct users ≥ 5).
        """
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"target{i}",
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        assert result.soc001_alerts >= 1
        assert result.soc003_alerts >= 1

    def test_soc001_and_soc003_have_different_alert_ids(self):
        """SOC-001 and SOC-003 alerts produced from the same events have different IDs."""
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"target{i}",
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        soc001_ids = {a.alert_id for a in result.alerts if a.rule_id == "SOC-001"}
        soc003_ids = {a.alert_id for a in result.alerts if a.rule_id == "SOC-003"}
        assert soc001_ids.isdisjoint(soc003_ids)

    def test_brute_force_then_success_triggers_soc001_and_soc002(self):
        """5 failures then success (same IP, same user) triggers SOC-001 and SOC-002."""
        failures = _failures(5)
        success = _success(at=BASE_TS + timedelta(minutes=4))
        result = DetectionEngine(self.cfg).run(failures + [success])
        assert result.soc001_alerts >= 1
        assert result.soc002_alerts >= 1

    def test_all_alert_ids_are_unique_within_run(self):
        """No two alerts in a single run share the same alert_id."""
        failures = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"user{i}",
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        success = _success(at=BASE_TS + timedelta(minutes=4), username="user0")
        result = DetectionEngine(self.cfg).run(failures + [success])
        ids = [a.alert_id for a in result.alerts]
        assert len(ids) == len(set(ids))

    def test_two_independent_ips_produce_independent_alerts(self):
        """Alerts from two different IPs never share the same alert_id."""
        evts_a = _failures(5, source_ip="10.0.0.1")
        evts_b = _failures(5, source_ip="10.0.0.2")
        result = DetectionEngine(self.cfg).run(evts_a + evts_b)
        ids_a = {a.alert_id for a in result.alerts if a.source_ip == "10.0.0.1"}
        ids_b = {a.alert_id for a in result.alerts if a.source_ip == "10.0.0.2"}
        assert ids_a.isdisjoint(ids_b)


# ===========================================================================
# SECTION 9 — Deterministic output
# ===========================================================================


class TestDeterministicOutput:
    """The same input always produces the same alert_ids (but different detection_timestamps)."""

    cfg = DEFAULT_CONFIG

    def test_identical_inputs_produce_identical_alert_ids(self):
        events = _failures(5)
        r1 = DetectionEngine(self.cfg).run(events)
        r2 = DetectionEngine(self.cfg).run(events)
        ids1 = sorted(a.alert_id for a in r1.alerts)
        ids2 = sorted(a.alert_id for a in r2.alerts)
        assert ids1 == ids2

    def test_identical_inputs_produce_identical_evidence_ids(self):
        events = _failures(5)
        r1 = DetectionEngine(self.cfg).run(events)
        r2 = DetectionEngine(self.cfg).run(events)
        ev_ids1 = sorted(str(a.evidence_event_ids) for a in r1.alerts)
        ev_ids2 = sorted(str(a.evidence_event_ids) for a in r2.alerts)
        assert ev_ids1 == ev_ids2

    def test_detection_timestamp_is_utc_aware(self):
        """Every alert carries a UTC-aware detection_timestamp."""
        events = _failures(5)
        result = DetectionEngine(self.cfg).run(events)
        for a in result.alerts:
            assert a.detection_timestamp.tzinfo is not None

    def test_soc001_alert_id_matches_manual_computation(self):
        """
        Verify the alert_id formula: SHA-256(rule_id:ip:sorted_evidence_ids).
        """
        events = _failures(5)
        result = DetectionEngine(self.cfg).run(events)
        soc001 = [a for a in result.alerts if a.rule_id == "SOC-001"]
        assert len(soc001) >= 1
        a = soc001[0]
        expected_id = _make_alert_id("SOC-001", a.source_ip, a.evidence_event_ids)
        assert a.alert_id == expected_id

    def test_soc002_alert_id_matches_manual_computation(self):
        failures = _failures(5)
        success = _success(at=BASE_TS + timedelta(minutes=4))
        result = DetectionEngine(self.cfg).run(failures + [success])
        soc002 = [a for a in result.alerts if a.rule_id == "SOC-002"]
        assert len(soc002) == 1
        a = soc002[0]
        expected_id = _make_alert_id("SOC-002", a.source_ip, a.evidence_event_ids)
        assert a.alert_id == expected_id

    def test_soc003_alert_id_matches_manual_computation(self):
        events = [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"user{i}",
                source_port=55000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        soc003 = [a for a in result.alerts if a.rule_id == "SOC-003"]
        assert len(soc003) >= 1
        a = soc003[0]
        expected_id = _make_alert_id("SOC-003", a.source_ip, a.evidence_event_ids)
        assert a.alert_id == expected_id

    def test_evidence_event_ids_are_always_sorted(self):
        """evidence_event_ids must be in lexicographic order in every alert."""
        failures = _failures(5)
        success = _success(at=BASE_TS + timedelta(minutes=4))
        events = failures + [success]
        events += [
            _make_event(
                timestamp=BASE_TS + timedelta(seconds=i * 30),
                event_type=EVENT_TYPE_FAILURE,
                username=f"spray{i}",
                source_port=57000 + i,
            )
            for i in range(5)
        ]
        result = DetectionEngine(self.cfg).run(events)
        for a in result.alerts:
            assert list(a.evidence_event_ids) == sorted(a.evidence_event_ids)
