"""
SentinelLog V1 — Parser Unit Tests
====================================

Tests for parser/auth_parser.py.

All test data is synthetic.  No real user authentication logs are used.
A fixed reference_year=2024 is passed to every call that parses a timestamp
so that results are fully deterministic and independent of the system clock.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import pytest

from parser.auth_parser import (
    EVENT_TYPE_FAILURE,
    EVENT_TYPE_SUCCESS,
    AuthEvent,
    ParseResult,
    parse_line,
    parse_lines,
)

# ---------------------------------------------------------------------------
# Reference year used throughout all tests
# ---------------------------------------------------------------------------
REF_YEAR = 2024

# ---------------------------------------------------------------------------
# Canonical synthetic log lines
# ---------------------------------------------------------------------------

LINE_FAILED_PW = (
    "Dec 10 12:30:10 testserver sshd[1234]: "
    "Failed password for alice from 192.168.1.50 port 51234 ssh2"
)
LINE_FAILED_PW_INVALID = (
    "Dec 10 12:31:10 testserver sshd[1234]: "
    "Failed password for invalid user admin from 192.168.1.50 port 51235 ssh2"
)
LINE_ACCEPTED_PW = (
    "Dec 10 12:32:10 testserver sshd[1234]: "
    "Accepted password for alice from 192.168.1.50 port 51236 ssh2"
)
LINE_ACCEPTED_PUBKEY = (
    "Dec 10 12:33:10 testserver sshd[1234]: "
    "Accepted publickey for alice from 192.168.1.50 port 51237 ssh2"
)
LINE_FAILED_PUBKEY = (
    "Dec 10 12:34:10 testserver sshd[1234]: "
    "Failed publickey for alice from 192.168.1.50 port 51238 ssh2"
)


# ===========================================================================
# SECTION 1 — Valid record parsing
# ===========================================================================


class TestValidRecords:
    """Each supported log format parses without error."""

    def test_failed_password_returns_event(self):
        event, status = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert isinstance(event, AuthEvent)

    def test_failed_password_invalid_user_returns_event(self):
        event, status = parse_line(LINE_FAILED_PW_INVALID, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert isinstance(event, AuthEvent)

    def test_accepted_password_returns_event(self):
        event, status = parse_line(LINE_ACCEPTED_PW, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert isinstance(event, AuthEvent)

    def test_accepted_publickey_returns_event(self):
        event, status = parse_line(LINE_ACCEPTED_PUBKEY, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert isinstance(event, AuthEvent)

    def test_failed_publickey_returns_event(self):
        event, status = parse_line(LINE_FAILED_PUBKEY, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert isinstance(event, AuthEvent)


# ===========================================================================
# SECTION 2 — Field extraction
# ===========================================================================


class TestFieldExtraction:
    """Every AuthEvent field is correctly populated."""

    def setup_method(self):
        self.event, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        self.event_invalid, _ = parse_line(LINE_FAILED_PW_INVALID, line_index=0, reference_year=REF_YEAR)
        self.event_success, _ = parse_line(LINE_ACCEPTED_PW, line_index=0, reference_year=REF_YEAR)
        self.event_pubkey, _ = parse_line(LINE_ACCEPTED_PUBKEY, line_index=0, reference_year=REF_YEAR)

    # --- username ---
    def test_username_failed_password(self):
        assert self.event.username == "alice"

    def test_username_invalid_user(self):
        assert self.event_invalid.username == "admin"

    # --- IPv4 source address ---
    def test_source_ip_ipv4(self):
        assert self.event.source_ip == "192.168.1.50"

    # --- IPv6 source address ---
    def test_source_ip_ipv6(self):
        line = (
            "Dec 10 09:00:00 testserver sshd[9999]: "
            "Failed password for bob from 2001:db8::1 port 44444 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        # ipaddress canonicalises the compressed form
        assert event.source_ip == "2001:db8::1"

    # --- source port ---
    def test_source_port(self):
        assert self.event.source_port == 51234

    # --- hostname ---
    def test_hostname(self):
        assert self.event.hostname == "testserver"

    # --- process name ---
    def test_process_name(self):
        assert self.event.process_name == "sshd"

    # --- process ID ---
    def test_process_id(self):
        assert self.event.process_id == 1234

    # --- authentication method: password ---
    def test_auth_method_password(self):
        assert self.event.authentication_method == "password"

    # --- authentication method: publickey ---
    def test_auth_method_publickey(self):
        assert self.event_pubkey.authentication_method == "publickey"

    # --- invalid user flag: true ---
    def test_is_invalid_user_true(self):
        assert self.event_invalid.is_invalid_user is True

    # --- invalid user flag: false ---
    def test_is_invalid_user_false(self):
        assert self.event.is_invalid_user is False

    # --- event types ---
    def test_event_type_failure(self):
        assert self.event.event_type == EVENT_TYPE_FAILURE

    def test_event_type_success(self):
        assert self.event_success.event_type == EVENT_TYPE_SUCCESS

    # --- raw line preserved ---
    def test_raw_line_preserved(self):
        assert self.event.raw_line == LINE_FAILED_PW

    # --- event_id is a non-empty string ---
    def test_event_id_is_string(self):
        assert isinstance(self.event.event_id, str)
        assert len(self.event.event_id) > 0

    # --- PID absent when not in line ---
    def test_process_id_none_when_absent(self):
        line = (
            "Dec 10 12:30:10 testserver sshd: "
            "Failed password for alice from 192.168.1.50 port 51234 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "parsed"
        assert event.process_id is None


# ===========================================================================
# SECTION 3 — Timestamp tests
# ===========================================================================


class TestTimestampHandling:
    """Timestamps are parsed correctly and are always timezone-aware UTC."""

    def test_timestamp_is_datetime(self):
        event, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        assert isinstance(event.timestamp, datetime)

    def test_timestamp_is_utc_aware(self):
        event, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        assert event.timestamp.tzinfo == timezone.utc

    def test_timestamp_correct_values(self):
        event, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        assert event.timestamp == datetime(2024, 12, 10, 12, 30, 10, tzinfo=timezone.utc)

    def test_reference_year_applied(self):
        """Different reference years produce different timestamps."""
        event_2023, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=2023)
        event_2025, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=2025)
        assert event_2023.timestamp.year == 2023
        assert event_2025.timestamp.year == 2025

    def test_invalid_date_is_malformed(self):
        """Feb 30 does not exist — must be classified as malformed."""
        line = (
            "Feb 30 12:00:00 testserver sshd[1]: "
            "Failed password for alice from 10.0.0.1 port 22222 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "malformed"
        assert event is None

    def test_malformed_time_is_malformed(self):
        """Time field with letters must fail cleanly."""
        line = (
            "Dec 10 99:99:99 testserver sshd[1]: "
            "Failed password for alice from 10.0.0.1 port 22222 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        # Either the regex won't match (unsupported) or it matches and fails
        # timestamp validation (malformed). Both are acceptable; the key
        # requirement is that it does NOT return "parsed".
        assert status in ("malformed", "unsupported")
        assert event is None


# ===========================================================================
# SECTION 4 — Invalid / edge-case input tests
# ===========================================================================


class TestInvalidInput:
    """Malformed and unsupported lines never raise exceptions."""

    def test_empty_line_is_unsupported(self):
        event, status = parse_line("", line_index=0, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_whitespace_only_line_is_unsupported(self):
        event, status = parse_line("   \t  ", line_index=0, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_unrelated_syslog_line_is_unsupported(self):
        line = "Dec 10 12:30:10 testserver kernel: [12345.678] EXT4-fs: mounted filesystem"
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_truncated_ssh_message_is_unsupported(self):
        line = "Dec 10 12:30:10 testserver sshd[1234]: Failed password"
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_invalid_ip_address_is_malformed(self):
        line = (
            "Dec 10 12:30:10 testserver sshd[1234]: "
            "Failed password for alice from 999.999.999.999 port 51234 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "malformed"
        assert event is None

    def test_invalid_port_zero_is_malformed(self):
        line = (
            "Dec 10 12:30:10 testserver sshd[1234]: "
            "Failed password for alice from 10.0.0.1 port 0 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "malformed"
        assert event is None

    def test_invalid_port_too_high_is_malformed(self):
        line = (
            "Dec 10 12:30:10 testserver sshd[1234]: "
            "Failed password for alice from 10.0.0.1 port 99999 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "malformed"
        assert event is None

    def test_missing_username_field_is_unsupported(self):
        """A line with 'for  from' (empty username) must not be parsed."""
        # Regex won't match \S+ for username if no non-whitespace chars exist
        line = (
            "Dec 10 12:30:10 testserver sshd[1234]: "
            "Failed password for  from 10.0.0.1 port 51234 ssh2"
        )
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status in ("unsupported", "malformed")
        assert event is None

    def test_no_crash_on_random_binary_looking_input(self):
        """Parser must not raise on arbitrary garbage input."""
        line = "\x00\x01\x02 not a log line \xff\xfe"
        event, status = parse_line(line, line_index=0, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None


# ===========================================================================
# SECTION 5 — Parser behaviour (parse_lines / ParseResult)
# ===========================================================================


class TestParserBehaviour:
    """parse_lines() aggregates results correctly across multiple lines."""

    MIXED_LINES = [
        LINE_FAILED_PW,                                             # parsed
        LINE_FAILED_PW_INVALID,                                     # parsed
        LINE_ACCEPTED_PW,                                           # parsed
        LINE_ACCEPTED_PUBKEY,                                       # parsed
        LINE_FAILED_PUBKEY,                                         # parsed
        "",                                                         # unsupported (blank)
        "Dec 10 12:30:10 host kernel: some kernel message",         # unsupported
        "Dec 10 12:30:10 host sshd[1]: Failed password for x from 999.0.0.1 port 22 ssh2",  # malformed (bad IP)
    ]

    def test_returns_parse_result(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert isinstance(result, ParseResult)

    def test_total_lines_count(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert result.total_lines == len(self.MIXED_LINES)

    def test_parsed_count(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert result.parsed_count == 5

    def test_unsupported_count(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert result.unsupported_count == 2

    def test_malformed_count(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert result.malformed_count == 1

    def test_events_list_length(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert len(result.events) == result.parsed_count

    def test_all_events_are_auth_events(self):
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        for event in result.events:
            assert isinstance(event, AuthEvent)

    def test_empty_input(self):
        result = parse_lines([], reference_year=REF_YEAR)
        assert result.total_lines == 0
        assert result.parsed_count == 0
        assert result.malformed_count == 0
        assert result.unsupported_count == 0
        assert result.events == []

    def test_all_unsupported(self):
        lines = ["", "kernel: boot", "some random text"]
        result = parse_lines(lines, reference_year=REF_YEAR)
        assert result.parsed_count == 0
        assert result.unsupported_count == 3

    def test_counter_sum_equals_total_lines(self):
        """parsed + malformed + unsupported must always equal total_lines."""
        result = parse_lines(self.MIXED_LINES, reference_year=REF_YEAR)
        assert (
            result.parsed_count + result.malformed_count + result.unsupported_count
            == result.total_lines
        )


# ===========================================================================
# SECTION 6 — Deterministic event identifiers
# ===========================================================================


class TestDeterministicEventIds:
    """Event IDs are stable, deterministic, and position-sensitive."""

    def test_same_line_same_index_same_id(self):
        event_a, _ = parse_line(LINE_FAILED_PW, line_index=5, reference_year=REF_YEAR)
        event_b, _ = parse_line(LINE_FAILED_PW, line_index=5, reference_year=REF_YEAR)
        assert event_a.event_id == event_b.event_id

    def test_same_line_different_index_different_id(self):
        """Two identical lines at different positions must get different IDs."""
        event_a, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        event_b, _ = parse_line(LINE_FAILED_PW, line_index=1, reference_year=REF_YEAR)
        assert event_a.event_id != event_b.event_id

    def test_different_lines_same_index_different_id(self):
        event_a, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        event_b, _ = parse_line(LINE_ACCEPTED_PW, line_index=0, reference_year=REF_YEAR)
        assert event_a.event_id != event_b.event_id

    def test_event_id_is_sha256_hex(self):
        """The ID must be a 64-character lowercase hex string (SHA-256)."""
        event, _ = parse_line(LINE_FAILED_PW, line_index=0, reference_year=REF_YEAR)
        assert len(event.event_id) == 64
        assert all(c in "0123456789abcdef" for c in event.event_id)

    def test_event_id_matches_manual_hash(self):
        """Verify the hash formula matches an independently computed value."""
        raw = LINE_FAILED_PW
        idx = 7
        expected = hashlib.sha256(f"{idx}:{raw}".encode("utf-8")).hexdigest()
        event, _ = parse_line(raw, line_index=idx, reference_year=REF_YEAR)
        assert event.event_id == expected

    def test_parse_lines_ids_are_position_based(self):
        """IDs from parse_lines() use the line's position in the input list."""
        lines = [LINE_FAILED_PW, LINE_ACCEPTED_PW]
        result = parse_lines(lines, reference_year=REF_YEAR)
        expected_id_0 = hashlib.sha256(f"0:{LINE_FAILED_PW}".encode()).hexdigest()
        expected_id_1 = hashlib.sha256(f"1:{LINE_ACCEPTED_PW}".encode()).hexdigest()
        assert result.events[0].event_id == expected_id_0
        assert result.events[1].event_id == expected_id_1


# ===========================================================================
# SECTION 7 — Milestone 1.2 Regression Tests
# ===========================================================================


class TestNonStringInput:
    """FIX-001: parse_line() must never raise on non-string input."""

    def test_none_input_is_unsupported(self):
        event, status = parse_line(None, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_integer_input_is_unsupported(self):
        event, status = parse_line(42, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_bytes_input_is_unsupported(self):
        raw = b"Dec 10 12:30:10 host sshd[1]: Failed password for alice from 10.0.0.1 port 22 ssh2"
        event, status = parse_line(raw, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_list_input_is_unsupported(self):
        event, status = parse_line(["not", "a", "line"], reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None


class TestMissingReferenceYear:
    """FIX-002: reference_year is required; None or omitted must not produce
    silent 1970 timestamps."""

    _AUTH_LINE = (
        "Dec 10 12:30:10 testserver sshd[1234]: "
        "Failed password for alice from 192.168.1.50 port 51234 ssh2"
    )

    def test_reference_year_none_returns_malformed(self):
        """Passing reference_year=None for a valid auth line must return malformed."""
        event, status = parse_line(self._AUTH_LINE, reference_year=None)
        assert status == "malformed"
        assert event is None

    def test_reference_year_none_via_parse_lines_returns_malformed(self):
        """parse_lines() with reference_year=None must count matched lines as malformed."""
        result = parse_lines([self._AUTH_LINE], reference_year=None)
        assert result.parsed_count == 0
        assert result.malformed_count == 1

    def test_omitting_reference_year_raises_type_error(self):
        """Omitting reference_year entirely must raise TypeError (keyword-only)."""
        with pytest.raises(TypeError):
            parse_line(self._AUTH_LINE)

    def test_omitting_reference_year_in_parse_lines_raises_type_error(self):
        with pytest.raises(TypeError):
            parse_lines([self._AUTH_LINE])

    def test_valid_reference_year_still_works(self):
        """Confirm that a valid auth line still parses with an explicit year."""
        event, status = parse_line(self._AUTH_LINE, reference_year=2024)
        assert status == "parsed"
        assert event is not None
        assert event.timestamp.year == 2024


class TestIso8601IsUnsupported:
    """FIX-004: ISO 8601 timestamps are not implemented and must be unsupported."""

    def test_iso8601_with_utc_offset_is_unsupported(self):
        line = (
            "2024-12-10T12:30:10+00:00 testserver sshd[1234]: "
            "Failed password for alice from 192.168.1.50 port 51234 ssh2"
        )
        event, status = parse_line(line, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None

    def test_iso8601_with_z_suffix_is_unsupported(self):
        line = (
            "2024-12-10T12:30:10Z testserver sshd[1234]: "
            "Failed password for alice from 192.168.1.50 port 51234 ssh2"
        )
        event, status = parse_line(line, reference_year=REF_YEAR)
        assert status == "unsupported"
        assert event is None


class TestRawLineAndEventIdSemantics:
    """FIX-003: document and verify raw_line preservation and event_id formula."""

    _LINE_NO_NL = (
        "Dec 10 12:30:10 testserver sshd[1234]: "
        "Failed password for alice from 192.168.1.50 port 51234 ssh2"
    )
    _LINE_WITH_NL = _LINE_NO_NL + "\n"

    def test_raw_line_preserves_trailing_newline(self):
        """raw_line must equal the original input, including any trailing newline."""
        event, status = parse_line(self._LINE_WITH_NL, reference_year=REF_YEAR)
        assert status == "parsed"
        assert event.raw_line == self._LINE_WITH_NL
        assert event.raw_line.endswith("\n")

    def test_event_id_uses_stripped_line(self):
        """event_id is computed from the newline-stripped line, not raw_line."""
        event, _ = parse_line(self._LINE_WITH_NL, reference_year=REF_YEAR)
        # The ID must equal SHA-256 of the stripped form, not the raw form
        expected = hashlib.sha256(f"0:{self._LINE_NO_NL}".encode()).hexdigest()
        assert event.event_id == expected

    def test_event_id_cross_file_collision_is_known(self):
        """
        Identical lines at identical positions from different parse sessions
        produce identical event IDs.  This documents the known cross-file
        collision limitation: the future database layer must use a composite
        key (file/upload identifier + event_id).
        """
        event_a, _ = parse_line(self._LINE_NO_NL, line_index=0, reference_year=REF_YEAR)
        event_b, _ = parse_line(self._LINE_NO_NL, line_index=0, reference_year=REF_YEAR)
        # This MUST be equal — it is a documented behaviour, not a defect.
        assert event_a.event_id == event_b.event_id
