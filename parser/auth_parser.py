"""
SentinelLog V1 — OpenSSH Authentication Log Parser
====================================================

Parses raw OpenSSH syslog authentication log lines into structured
AuthEvent objects suitable for the detection engine.

Supported message formats
-------------------------
Five traditional OpenSSH syslog formats are supported:

- Failed password for <user>
- Failed password for invalid user <user>
- Accepted password for <user>
- Accepted publickey for <user>
- Failed publickey for <user>

ISO 8601 timestamps are NOT supported.  Lines containing them are
classified as ``"unsupported"``.

Timestamp assumptions
---------------------
Traditional syslog format (e.g. "Dec 10 12:30:10") omits the year and
timezone.  The caller MUST supply an explicit ``reference_year`` integer.

- ``reference_year`` has no default.  Calling ``parse_line()`` or
  ``parse_lines()`` without it raises a ``TypeError``.
- Passing ``reference_year=None`` is treated as a missing year: any
  line that would otherwise parse successfully is returned as
  ``(None, "malformed")`` instead.
- All timestamps without an embedded timezone are assigned UTC.  This
  avoids silent use of the host machine's local timezone.
- The parser never infers a year from the system clock.

Event ID semantics
------------------
``AuthEvent.event_id`` is a deterministic SHA-256 hex digest computed
from the *newline-normalised* log line (trailing ``\\n`` / ``\\r``
stripped) and its zero-based ``line_index`` within the parsed input:

    SHA-256(f"{line_index}:{stripped_line}")

``AuthEvent.raw_line`` stores the *original* input string unchanged,
including any trailing newline, for evidence traceability.  The event
ID and raw_line therefore differ when a trailing newline is present.

Event IDs are deterministic and stable across repeated parser
executions for the same input, but they are NOT globally unique across
separate file uploads.  Two uploads containing the same line at the
same position will produce the same event_id.  Future database storage
MUST use a composite key (upload/file identifier + event_id) or an
equivalent collision-safe design.

Security notes
--------------
- No log content is ever executed (no eval / exec).
- Extracted IP addresses are validated via the stdlib ``ipaddress`` module.
- Non-string input (None, int, bytes, …) is returned as ``"unsupported"``
  rather than raising an unhandled exception.
- A single malformed line never raises an unhandled exception; it is
  recorded in statistics and skipped.
- Raw log lines are stored unmodified for evidence traceability.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

EVENT_TYPE_FAILURE = "authentication_failure"
EVENT_TYPE_SUCCESS = "authentication_success"

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Traditional syslog header:  "Dec 10 12:30:10 hostname process[pid]: "
_SYSLOG_HEADER = (
    r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+(?P<day>\d{1,2})"
    r"\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<process>\w[\w.-]*)(?:\[(?P<pid>\d+)\])?:"
    r"\s+"
)

# SSH message body patterns.
# Group names after the header:
#   result      — "Failed" or "Accepted"
#   method      — "password" or "publickey"
#   invalid     — present (non-empty) when "invalid user" prefix appears
#   username    — the target username
#   ip          — source IP (v4 or v6)
#   port        — source port
_SSH_AUTH_BODY = (
    r"(?P<result>Failed|Accepted)"
    r"\s+(?P<method>password|publickey)"
    r"\s+for"
    r"(?:\s+(?P<invalid>invalid\s+user))?"
    r"\s+(?P<username>\S+)"
    r"\s+from"
    r"\s+(?P<ip>\S+)"
    r"\s+port\s+(?P<port>\d{1,5})"
    r"(?:\s+ssh\d?)?"
    r"\s*$"
)

_RE_SYSLOG_AUTH = re.compile(_SYSLOG_HEADER + _SSH_AUTH_BODY)

# Month abbreviation → month number
_MONTH_MAP: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthEvent:
    """
    A single normalized authentication event extracted from a log line.

    Attributes
    ----------
    event_id : str
        Deterministic SHA-256 hex digest derived from the raw line and its
        zero-based position within the input.  Identical inputs always
        produce the same identifier; no random component is used.
    timestamp : datetime
        Timezone-aware datetime in UTC (or the timezone embedded in the
        source line when one is present).
    hostname : str
        Hostname field from the syslog header.
    process_name : str
        Process name from the syslog header (typically ``sshd``).
    process_id : Optional[int]
        PID from the syslog header, or ``None`` when absent.
    event_type : str
        ``"authentication_failure"`` or ``"authentication_success"``.
    username : str
        Target username extracted from the log message.
    source_ip : str
        Canonicalised source IP address string (validated).
    source_port : int
        Source TCP port number (1–65535).
    authentication_method : str
        ``"password"`` or ``"publickey"``.
    is_invalid_user : bool
        ``True`` when the original message contained "invalid user".
    raw_line : str
        Original unmodified log line preserved for evidence traceability.
    """

    event_id: str
    timestamp: datetime
    hostname: str
    process_name: str
    process_id: Optional[int]
    event_type: str
    username: str
    source_ip: str
    source_port: int
    authentication_method: str
    is_invalid_user: bool
    raw_line: str


@dataclass
class ParseResult:
    """
    Aggregated output of parsing one or more log lines.

    Attributes
    ----------
    events : list[AuthEvent]
        Successfully parsed authentication events.
    total_lines : int
        Total number of input lines processed (blank lines included).
    parsed_count : int
        Number of lines that produced an AuthEvent.
    malformed_count : int
        Lines that looked like SSH auth messages but failed structured
        extraction (e.g. invalid IP, out-of-range port, bad timestamp).
    unsupported_count : int
        Lines that matched no known pattern (blank lines, unrelated syslog
        messages, kernel messages, etc.).
    """

    events: list[AuthEvent] = field(default_factory=list)
    total_lines: int = 0
    parsed_count: int = 0
    malformed_count: int = 0
    unsupported_count: int = 0


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _make_event_id(raw_line: str, line_index: int) -> str:
    """Return a deterministic hex digest for a log line at a given position."""
    digest_input = f"{line_index}:{raw_line}".encode("utf-8", errors="replace")
    return hashlib.sha256(digest_input).hexdigest()


def _parse_syslog_timestamp(
    month_str: str,
    day_str: str,
    time_str: str,
    reference_year: int,
) -> Optional[datetime]:
    """
    Parse a traditional syslog timestamp into a UTC-aware datetime.

    Returns ``None`` if the values do not form a valid calendar date/time.
    """
    month = _MONTH_MAP.get(month_str)
    if month is None:
        return None
    try:
        day = int(day_str)
        hour, minute, second = (int(x) for x in time_str.split(":"))
        return datetime(
            year=reference_year,
            month=month,
            day=day,
            hour=hour,
            minute=minute,
            second=second,
            tzinfo=timezone.utc,
        )
    except (ValueError, TypeError):
        return None


def _validate_ip(raw_ip: str) -> Optional[str]:
    """
    Validate and canonicalise an IP address string.

    Returns the canonical string representation, or ``None`` if invalid.
    """
    try:
        addr = ipaddress.ip_address(raw_ip)
        return str(addr)
    except ValueError:
        return None


def _validate_port(raw_port: str) -> Optional[int]:
    """
    Validate a port number string.

    Returns the integer value if it is in the range 1–65535, else ``None``.
    """
    try:
        port = int(raw_port)
        if 1 <= port <= 65535:
            return port
        return None
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Public interface
# ---------------------------------------------------------------------------


def parse_line(
    raw_line: str,
    line_index: int = 0,
    *,
    reference_year: Optional[int],
) -> tuple[Optional[AuthEvent], str]:
    """
    Parse a single log line into an AuthEvent.

    Parameters
    ----------
    raw_line : str
        One raw log line (newline characters are stripped for matching and
        event ID computation; the original value is stored in
        ``AuthEvent.raw_line`` unchanged).
    line_index : int
        Zero-based position of this line in the source file.  Used when
        generating the deterministic event_id.
    reference_year : int or None  (keyword-only, required)
        Calendar year assigned to syslog timestamps that omit the year.
        **This parameter is required and keyword-only.**
        Passing ``None`` causes any successfully matched auth line to be
        returned as ``(None, "malformed")``, preventing silent 1970
        timestamps in downstream processing.

    Returns
    -------
    tuple[Optional[AuthEvent], str]
        ``(event, status)`` where *status* is one of:

        * ``"parsed"``      — AuthEvent was successfully produced.
        * ``"malformed"``   — Line resembles a known SSH auth message but
                              failed structured validation (bad IP, bad port,
                              bad timestamp, missing required field, or
                              ``reference_year`` is ``None``).
        * ``"unsupported"`` — Line does not match any supported pattern,
                              is blank/irrelevant, or ``raw_line`` is not
                              a ``str``.
    """
    # FIX-001: reject non-string input safely instead of crashing
    if not isinstance(raw_line, str):
        return None, "unsupported"

    line = raw_line.rstrip("\n\r")

    if not line.strip():
        return None, "unsupported"

    m = _RE_SYSLOG_AUTH.match(line)
    if m is None:
        return None, "unsupported"

    # --- timestamp ---
    # FIX-002: treat None reference_year as a missing year → malformed
    if reference_year is None:
        return None, "malformed"

    ts = _parse_syslog_timestamp(
        m.group("month"),
        m.group("day"),
        m.group("time"),
        reference_year,
    )
    if ts is None:
        return None, "malformed"

    # --- IP validation ---
    validated_ip = _validate_ip(m.group("ip"))
    if validated_ip is None:
        return None, "malformed"

    # --- port validation ---
    validated_port = _validate_port(m.group("port"))
    if validated_port is None:
        return None, "malformed"

    # --- username presence ---
    username = m.group("username")
    if not username:
        return None, "malformed"

    # --- event type ---
    result_str = m.group("result")
    event_type = (
        EVENT_TYPE_SUCCESS if result_str == "Accepted" else EVENT_TYPE_FAILURE
    )

    # --- PID ---
    pid_str = m.group("pid")
    pid = int(pid_str) if pid_str is not None else None

    # --- invalid user flag ---
    is_invalid_user = m.group("invalid") is not None

    event = AuthEvent(
        event_id=_make_event_id(line, line_index),
        timestamp=ts,
        hostname=m.group("hostname"),
        process_name=m.group("process"),
        process_id=pid,
        event_type=event_type,
        username=username,
        source_ip=validated_ip,
        source_port=validated_port,
        authentication_method=m.group("method"),
        is_invalid_user=is_invalid_user,
        raw_line=raw_line,
    )
    return event, "parsed"


def parse_lines(
    lines: list[str] | tuple[str, ...],
    *,
    reference_year: Optional[int],
) -> ParseResult:
    """
    Parse an iterable of raw log lines and return a ParseResult.

    Parameters
    ----------
    lines : iterable of str
        Raw log lines exactly as read from the uploaded file.
    reference_year : int or None  (keyword-only, required)
        Calendar year assigned to syslog timestamps without a year field.
        **This parameter is required and keyword-only.**
        Pass ``None`` to have all matched auth lines counted as malformed
        (useful for testing invalid-year behaviour without crashing).

    Returns
    -------
    ParseResult
        Contains the list of AuthEvents and four counters:
        total_lines, parsed_count, malformed_count, unsupported_count.
    """
    result = ParseResult()
    for idx, raw_line in enumerate(lines):
        result.total_lines += 1
        event, status = parse_line(raw_line, line_index=idx, reference_year=reference_year)
        if status == "parsed" and event is not None:
            result.events.append(event)
            result.parsed_count += 1
        elif status == "malformed":
            result.malformed_count += 1
        else:
            result.unsupported_count += 1
    return result
