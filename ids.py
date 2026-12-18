"""Sentinel IDS detection engine.

This module has no GUI code so it can be tested, scripted and reused on its own.
It covers four jobs:

1. Parsing CSV network logs and validating every row (timestamps, IP addresses,
   ports and event types).
2. Running detection rules over the parsed events (repeated failed logins,
   possible port scans and unusual connection volume).
3. Producing structured alerts with a timestamp, source IP, severity, evidence
   and a recommended response.
4. Summarising and exporting the results (CSV / JSON).

Run it from the command line for a quick text report::

    python ids.py sample_logs/sample_attack.csv
"""

from __future__ import annotations

import argparse
import csv
import html
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from typing import Iterable, Sequence

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Log format
# --------------------------------------------------------------------------- #

REQUIRED_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "event_type",
)
OPTIONAL_COLUMNS: tuple[str, ...] = ("src_port", "username", "bytes")

# Accept a few common spellings so real-world exports import without editing.
COLUMN_ALIASES: dict[str, str] = {
    "time": "timestamp",
    "datetime": "timestamp",
    "date": "timestamp",
    "source_ip": "src_ip",
    "src": "src_ip",
    "source": "src_ip",
    "destination_ip": "dst_ip",
    "dest_ip": "dst_ip",
    "dst": "dst_ip",
    "destination": "dst_ip",
    "destination_port": "dst_port",
    "dest_port": "dst_port",
    "port": "dst_port",
    "source_port": "src_port",
    "proto": "protocol",
    "event": "event_type",
    "type": "event_type",
    "action": "event_type",
    "user": "username",
}

EVENT_TYPES: tuple[str, ...] = (
    "login_success",
    "login_failure",
    "connection",
    "connection_denied",
)
EVENT_TYPE_ALIASES: dict[str, str] = {
    "login_failed": "login_failure",
    "failed_login": "login_failure",
    "auth_failure": "login_failure",
    "auth_failed": "login_failure",
    "login_ok": "login_success",
    "successful_login": "login_success",
    "auth_success": "login_success",
    "connect": "connection",
    "conn": "connection",
    "allow": "connection",
    "allowed": "connection",
    "deny": "connection_denied",
    "denied": "connection_denied",
    "drop": "connection_denied",
    "blocked": "connection_denied",
    "reject": "connection_denied",
}

PROTOCOLS: tuple[str, ...] = ("TCP", "UDP", "ICMP", "OTHER")

TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S",
)

MAX_ERRORS_KEPT = 500


# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    event_type: str
    line_number: int
    src_port: int | None = None
    username: str | None = None
    bytes: int | None = None


@dataclass(frozen=True)
class ParseIssue:
    line_number: int
    message: str

    def __str__(self) -> str:
        return f"Line {self.line_number}: {self.message}"


@dataclass
class ParseResult:
    path: str
    events: list[LogEvent] = field(default_factory=list)
    errors: list[ParseIssue] = field(default_factory=list)
    total_rows: int = 0
    error_count: int = 0

    @property
    def valid_rows(self) -> int:
        return len(self.events)


class LogFileError(Exception):
    """Raised when a whole file cannot be used (wrong type, missing columns...)."""


@dataclass(frozen=True)
class DetectionConfig:
    """Thresholds for the detection rules. All windows are in seconds."""

    failed_login_threshold: int = 5
    failed_login_window: int = 300
    port_scan_threshold: int = 15
    port_scan_window: int = 60
    volume_threshold: int = 100
    volume_window: int = 60

    def validate(self) -> None:
        for name, value in asdict(self).items():
            if not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a whole number of at least 1")


@dataclass
class Alert:
    alert_id: str
    timestamp: datetime
    source_ip: str
    rule: str
    title: str
    severity: Severity
    evidence: list[str]
    recommended_response: str
    event_count: int
    first_seen: datetime
    last_seen: datetime
    targets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.isoformat(sep=" "),
            "source_ip": self.source_ip,
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.label,
            "evidence": list(self.evidence),
            "recommended_response": self.recommended_response,
            "event_count": self.event_count,
            "first_seen": self.first_seen.isoformat(sep=" "),
            "last_seen": self.last_seen.isoformat(sep=" "),
            "targets": list(self.targets),
        }


@dataclass
class AnalysisSummary:
    total_events: int
    valid_rows: int
    invalid_rows: int
    unique_sources: int
    unique_destinations: int
    first_event: datetime | None
    last_event: datetime | None
    events_by_type: dict[str, int]
    alert_count: int
    alerts_by_severity: dict[str, int]
    alerts_by_rule: dict[str, int]
    top_sources: list[tuple[str, int]]


@dataclass
class AnalysisResult:
    parse: ParseResult
    alerts: list[Alert]
    summary: AnalysisSummary
    config: DetectionConfig


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def _normalise_header(name: str) -> str:
    key = name.strip().lower().replace(" ", "_").replace("-", "_").lstrip("\ufeff")
    return COLUMN_ALIASES.get(key, key)


def parse_timestamp(value: str) -> datetime:
    """Parse a timestamp string. Raises ValueError with a readable message."""
    text = (value or "").strip()
    if not text:
        raise ValueError("timestamp is empty")
    # Epoch seconds
    if text.replace(".", "", 1).isdigit():
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            raise ValueError(f"timestamp '{text}' is out of range") from None
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        pass
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(
        f"timestamp '{text}' is not a recognised date/time (use e.g. 2026-01-31 14:05:09)"
    )


def validate_ip(value: str, column: str) -> str:
    text = (value or "").strip()
    if not text:
        raise ValueError(f"{column} is empty")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError(f"{column} '{text}' is not a valid IPv4 or IPv6 address") from None


def validate_port(value: str, column: str, required: bool = True) -> int | None:
    text = (value or "").strip()
    if not text:
        if required:
            raise ValueError(f"{column} is empty")
        return None
    try:
        port = int(text)
    except ValueError:
        raise ValueError(f"{column} '{text}' is not a whole number") from None
    if not 0 <= port <= 65535:
        raise ValueError(f"{column} {port} is outside the valid range 0-65535")
    return port


def validate_event_type(value: str) -> str:
    text = (value or "").strip().lower().replace(" ", "_").replace("-", "_")
    if not text:
        raise ValueError("event_type is empty")
    text = EVENT_TYPE_ALIASES.get(text, text)
    if text not in EVENT_TYPES:
        raise ValueError(
            f"event_type '{value.strip()}' is not supported (expected one of: {', '.join(EVENT_TYPES)})"
        )
    return text


def validate_protocol(value: str) -> str:
    text = (value or "").strip().upper()
    if not text:
        return "OTHER"
    return text if text in PROTOCOLS else "OTHER"


def _parse_row(row: dict[str, str], line_number: int) -> LogEvent:
    bytes_text = (row.get("bytes") or "").strip()
    byte_count: int | None = None
    if bytes_text:
        try:
            byte_count = int(float(bytes_text))
        except ValueError:
            raise ValueError(f"bytes '{bytes_text}' is not a number") from None
        if byte_count < 0:
            raise ValueError("bytes cannot be negative")
    username = (row.get("username") or "").strip() or None
    return LogEvent(
        timestamp=parse_timestamp(row.get("timestamp", "")),
        src_ip=validate_ip(row.get("src_ip", ""), "src_ip"),
        dst_ip=validate_ip(row.get("dst_ip", ""), "dst_ip"),
        dst_port=validate_port(row.get("dst_port", ""), "dst_port"),  # type: ignore[arg-type]
        protocol=validate_protocol(row.get("protocol", "")),
        event_type=validate_event_type(row.get("event_type", "")),
        line_number=line_number,
        src_port=validate_port(row.get("src_port", ""), "src_port", required=False),
        username=username,
        bytes=byte_count,
    )


def parse_log_lines(lines: Iterable[str], path: str = "<memory>") -> ParseResult:
    """Parse CSV text lines. Raises LogFileError for problems with the whole file."""
    reader = csv.reader(lines)
    result = ParseResult(path=path)
    try:
        header = next(reader)
    except StopIteration:
        raise LogFileError("The file is empty. Expected a CSV header row followed by log rows.") from None
    except csv.Error as exc:
        raise LogFileError(f"The file could not be read as CSV: {exc}") from None

    columns = [_normalise_header(h) for h in header]
    missing = [c for c in REQUIRED_COLUMNS if c not in columns]
    if missing:
        found = ", ".join(h.strip() for h in header if h.strip()) or "(nothing)"
        raise LogFileError(
            "The file is missing required column(s): "
            + ", ".join(missing)
            + f".\nColumns found: {found}.\nRequired columns: {', '.join(REQUIRED_COLUMNS)}."
        )

    def add_error(line: int, message: str) -> None:
        result.error_count += 1
        if len(result.errors) < MAX_ERRORS_KEPT:
            result.errors.append(ParseIssue(line, message))

    line_number = 1
    while True:
        try:
            values = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            line_number = reader.line_num
            result.total_rows += 1
            add_error(line_number, f"malformed CSV ({exc})")
            continue
        line_number = reader.line_num
        if not values or all(not v.strip() for v in values):
            continue  # blank line
        if values[0].lstrip().startswith("#"):
            continue  # comment line
        result.total_rows += 1
        if len(values) != len(columns):
            add_error(
                line_number,
                f"expected {len(columns)} fields but found {len(values)}",
            )
            continue
        row = dict(zip(columns, values))
        try:
            result.events.append(_parse_row(row, line_number))
        except ValueError as exc:
            add_error(line_number, str(exc))

    if result.total_rows == 0:
        raise LogFileError("The file has a header row but no log entries.")
    if not result.events:
        first = f"\nFirst problem - {result.errors[0]}" if result.errors else ""
        raise LogFileError(
            f"None of the {result.total_rows} row(s) in the file are valid log entries.{first}"
        )
    result.events.sort(key=lambda e: (e.timestamp, e.line_number))
    return result


def parse_log_file(path: str | os.PathLike) -> ParseResult:
    """Read and validate a CSV log file from disk."""
    path = os.fspath(path)
    if not os.path.exists(path):
        raise LogFileError(f"File not found: {path}")
    if os.path.isdir(path):
        raise LogFileError(f"{path} is a folder, not a CSV file.")
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".csv", ".txt", ".log"):
        raise LogFileError(
            f"'{os.path.basename(path)}' does not look like a CSV log (extension '{ext or 'none'}'). "
            "Please choose a .csv file."
        )
    if os.path.getsize(path) == 0:
        raise LogFileError("The file is empty. Expected a CSV header row followed by log rows.")
    with open(path, "rb") as fh:
        sample = fh.read(4096)
    if b"\x00" in sample:
        raise LogFileError(
            f"'{os.path.basename(path)}' appears to be a binary file, not a text CSV log."
        )
    for encoding in ("utf-8-sig", "latin-1"):
        try:
            with open(path, newline="", encoding=encoding) as fh:
                return parse_log_lines(fh, path=path)
        except UnicodeDecodeError:
            continue
    raise LogFileError("The file's text encoding could not be read.")  # pragma: no cover


# --------------------------------------------------------------------------- #
# Detection rules
# --------------------------------------------------------------------------- #

RULE_FAILED_LOGINS = "Repeated failed logins"
RULE_PORT_SCAN = "Possible port scan"
RULE_VOLUME = "Unusual connection volume"


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _span(start: datetime, end: datetime) -> str:
    seconds = int((end - start).total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    minutes, secs = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {secs}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"


def _peak_window(events: Sequence[LogEvent], window: timedelta) -> tuple[int, int]:
    """Return (start, end) indices (end exclusive) of the busiest window."""
    best = (0, 0)
    left = 0
    for right in range(len(events)):
        while events[right].timestamp - events[left].timestamp > window:
            left += 1
        if right + 1 - left > best[1] - best[0]:
            best = (left, right + 1)
    return best


def detect_failed_logins(events: Sequence[LogEvent], config: DetectionConfig) -> list[Alert]:
    by_source: dict[str, list[LogEvent]] = defaultdict(list)
    successes: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "login_failure":
            by_source[event.src_ip].append(event)
        elif event.event_type == "login_success":
            successes[event.src_ip].append(event)

    window = timedelta(seconds=config.failed_login_window)
    alerts: list[Alert] = []
    for src, failures in by_source.items():
        start, end = _peak_window(failures, window)
        burst = failures[start:end]
        count = len(burst)
        if count < config.failed_login_threshold:
            continue
        first, last = burst[0].timestamp, burst[-1].timestamp
        users = Counter(e.username for e in burst if e.username)
        targets = sorted({f"{e.dst_ip}:{e.dst_port}" for e in burst})
        # A success shortly after the burst suggests the guessing worked.
        follow_up = next(
            (
                s
                for s in successes.get(src, [])
                if first <= s.timestamp <= last + window
            ),
            None,
        )
        if follow_up is not None:
            severity = Severity.CRITICAL
        elif count >= config.failed_login_threshold * 2:
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM

        evidence = [
            f"{count} failed logins from {src} in {_span(first, last)} "
            f"(threshold: {config.failed_login_threshold} in {config.failed_login_window}s)",
            f"Window: {_fmt(first)} to {_fmt(last)}",
            f"Target service(s): {', '.join(targets[:5])}" + (" ..." if len(targets) > 5 else ""),
        ]
        if users:
            names = ", ".join(f"{u} ({n})" for u, n in users.most_common(5))
            evidence.append(f"Usernames tried: {names}" + (" ..." if len(users) > 5 else ""))
        total = len(failures)
        if total > count:
            evidence.append(f"{total} failed logins from this source across the whole log")
        if follow_up is not None:
            who = f" as '{follow_up.username}'" if follow_up.username else ""
            evidence.append(
                f"SUCCESSFUL login{who} at {_fmt(follow_up.timestamp)} (line {follow_up.line_number}) "
                "after the failures - account may be compromised"
            )
            response = (
                "Treat as a likely account compromise: disable or reset the affected account, "
                f"terminate its active sessions, block {src} at the firewall, and review what the "
                "account accessed after the successful login."
            )
            title = f"Brute-force login followed by success from {src}"
        else:
            response = (
                f"Block or rate-limit {src} at the firewall, confirm the targeted accounts are "
                "locked out or protected by MFA, and check whether the source is a known user or "
                "a misconfigured service."
            )
            title = f"{count} failed logins from {src}"

        alerts.append(
            Alert(
                alert_id="",
                timestamp=first,
                source_ip=src,
                rule=RULE_FAILED_LOGINS,
                title=title,
                severity=severity,
                evidence=evidence,
                recommended_response=response,
                event_count=count,
                first_seen=first,
                last_seen=last,
                targets=targets,
            )
        )
    return alerts


def detect_port_scans(events: Sequence[LogEvent], config: DetectionConfig) -> list[Alert]:
    by_pair: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type in ("connection", "connection_denied"):
            by_pair[(event.src_ip, event.dst_ip)].append(event)

    window = timedelta(seconds=config.port_scan_window)
    best_per_source: dict[str, tuple[int, str, list[LogEvent]]] = {}
    for (src, dst), conns in by_pair.items():
        port_counts: Counter[int] = Counter()
        left = 0
        best_distinct = 0
        best_range = (0, 0)
        for right, event in enumerate(conns):
            port_counts[event.dst_port] += 1
            while event.timestamp - conns[left].timestamp > window:
                old = conns[left].dst_port
                port_counts[old] -= 1
                if port_counts[old] == 0:
                    del port_counts[old]
                left += 1
            if len(port_counts) > best_distinct:
                best_distinct = len(port_counts)
                best_range = (left, right + 1)
        if best_distinct >= config.port_scan_threshold:
            burst = conns[best_range[0] : best_range[1]]
            current = best_per_source.get(src)
            if current is None or best_distinct > current[0]:
                best_per_source[src] = (best_distinct, dst, burst)

    # Count every host each source scanned so the evidence is complete.
    hosts_scanned: dict[str, int] = defaultdict(int)
    for (src, dst), conns in by_pair.items():
        if len({c.dst_port for c in conns}) >= config.port_scan_threshold:
            hosts_scanned[src] += 1

    alerts: list[Alert] = []
    for src, (distinct, dst, burst) in best_per_source.items():
        first, last = burst[0].timestamp, burst[-1].timestamp
        ports = sorted({e.dst_port for e in burst})
        denied = sum(1 for e in burst if e.event_type == "connection_denied")
        if distinct >= config.port_scan_threshold * 3 or hosts_scanned[src] > 1:
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM
        if distinct >= config.port_scan_threshold * 3 and hosts_scanned[src] > 1:
            severity = Severity.CRITICAL
        shown = ", ".join(str(p) for p in ports[:20]) + (" ..." if len(ports) > 20 else "")
        evidence = [
            f"{distinct} distinct ports probed on {dst} in {_span(first, last)} "
            f"(threshold: {config.port_scan_threshold} in {config.port_scan_window}s)",
            f"Window: {_fmt(first)} to {_fmt(last)}",
            f"Ports: {shown}",
            f"{denied} of {len(burst)} connection attempts were denied",
        ]
        if hosts_scanned[src] > 1:
            evidence.append(f"Source scanned {hosts_scanned[src]} different hosts in this log")
        alerts.append(
            Alert(
                alert_id="",
                timestamp=first,
                source_ip=src,
                rule=RULE_PORT_SCAN,
                title=f"Port scan of {dst} from {src}",
                severity=severity,
                evidence=evidence,
                recommended_response=(
                    f"Block {src} at the perimeter firewall, verify that only required ports are "
                    f"open on {dst}, and watch for follow-up exploitation attempts against any "
                    "ports that accepted connections."
                ),
                event_count=len(burst),
                first_seen=first,
                last_seen=last,
                targets=[dst],
            )
        )
    return alerts


def detect_unusual_volume(events: Sequence[LogEvent], config: DetectionConfig) -> list[Alert]:
    by_source: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type in ("connection", "connection_denied"):
            by_source[event.src_ip].append(event)

    window = timedelta(seconds=config.volume_window)
    peaks: dict[str, int] = {}
    alerts: list[Alert] = []
    for src, conns in by_source.items():
        start, end = _peak_window(conns, window)
        peaks[src] = end - start

    typical = sorted(peaks.values())
    median = typical[len(typical) // 2] if typical else 0

    for src, conns in by_source.items():
        start, end = _peak_window(conns, window)
        burst = conns[start:end]
        count = len(burst)
        if count < config.volume_threshold:
            continue
        first, last = burst[0].timestamp, burst[-1].timestamp
        destinations = Counter(e.dst_ip for e in burst)
        total_bytes = sum(e.bytes or 0 for e in burst)
        if count >= config.volume_threshold * 5:
            severity = Severity.HIGH
        elif count >= config.volume_threshold * 2:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW
        rate = count / max(config.volume_window / 60, 1 / 60)
        evidence = [
            f"{count} connections from {src} within {config.volume_window}s "
            f"(threshold: {config.volume_threshold}) - about {rate:.0f} per minute",
            f"Window: {_fmt(first)} to {_fmt(last)}",
            "Top destinations: "
            + ", ".join(f"{d} ({n})" for d, n in destinations.most_common(3)),
        ]
        if median:
            evidence.append(f"Typical source peak in this log: {median} connections per window")
        if total_bytes:
            evidence.append(f"Data transferred in window: {total_bytes:,} bytes")
        alerts.append(
            Alert(
                alert_id="",
                timestamp=first,
                source_ip=src,
                rule=RULE_VOLUME,
                title=f"Unusual connection volume from {src}",
                severity=severity,
                evidence=evidence,
                recommended_response=(
                    f"Confirm whether {src} is a known high-traffic system (backup, scanner, "
                    "proxy). If not, rate-limit or isolate it and check the host for malware, "
                    "flooding (DoS) or data exfiltration."
                ),
                event_count=count,
                first_seen=first,
                last_seen=last,
                targets=[d for d, _ in destinations.most_common(5)],
            )
        )
    return alerts


DETECTION_RULES = (detect_failed_logins, detect_port_scans, detect_unusual_volume)


def run_detection(events: Sequence[LogEvent], config: DetectionConfig | None = None) -> list[Alert]:
    """Run every rule and return alerts sorted by time, with stable IDs."""
    config = config or DetectionConfig()
    config.validate()
    ordered = sorted(events, key=lambda e: (e.timestamp, e.line_number))
    alerts: list[Alert] = []
    for rule in DETECTION_RULES:
        alerts.extend(rule(ordered, config))
    alerts.sort(key=lambda a: (a.timestamp, -a.severity, a.source_ip, a.rule))
    for index, alert in enumerate(alerts, start=1):
        alert.alert_id = f"ALERT-{index:04d}"
    return alerts


# --------------------------------------------------------------------------- #
# Summaries and export
# --------------------------------------------------------------------------- #


def summarize(parse: ParseResult, alerts: Sequence[Alert]) -> AnalysisSummary:
    events = parse.events
    by_type = Counter(e.event_type for e in events)
    sev_counts = Counter(a.severity for a in alerts)
    return AnalysisSummary(
        total_events=len(events),
        valid_rows=parse.valid_rows,
        invalid_rows=parse.error_count,
        unique_sources=len({e.src_ip for e in events}),
        unique_destinations=len({e.dst_ip for e in events}),
        first_event=events[0].timestamp if events else None,
        last_event=events[-1].timestamp if events else None,
        events_by_type={t: by_type.get(t, 0) for t in EVENT_TYPES},
        alert_count=len(alerts),
        alerts_by_severity={s.label: sev_counts.get(s, 0) for s in sorted(Severity, reverse=True)},
        alerts_by_rule=dict(Counter(a.rule for a in alerts)),
        top_sources=Counter(e.src_ip for e in events).most_common(10),
    )


def analyze(parse: ParseResult, config: DetectionConfig | None = None) -> AnalysisResult:
    config = config or DetectionConfig()
    alerts = run_detection(parse.events, config)
    return AnalysisResult(parse=parse, alerts=alerts, summary=summarize(parse, alerts), config=config)


def analyze_file(path: str | os.PathLike, config: DetectionConfig | None = None) -> AnalysisResult:
    return analyze(parse_log_file(path), config)


def events_per_bucket(events: Sequence[LogEvent], buckets: int = 30) -> list[tuple[datetime, int, int]]:
    """Split the log's time range into buckets for a timeline chart.

    Returns (bucket_start, total_events, suspicious_events) per bucket, where
    suspicious means a failed login or denied connection.
    """
    if not events:
        return []
    start = min(e.timestamp for e in events)
    end = max(e.timestamp for e in events)
    span = max((end - start).total_seconds(), 1.0)
    buckets = max(1, buckets)
    width = span / buckets
    totals = [0] * buckets
    bad = [0] * buckets
    for e in events:
        idx = min(int((e.timestamp - start).total_seconds() / width), buckets - 1)
        totals[idx] += 1
        if e.event_type in ("login_failure", "connection_denied"):
            bad[idx] += 1
    return [(start + timedelta(seconds=width * i), totals[i], bad[i]) for i in range(buckets)]


ALERT_CSV_FIELDS = (
    "alert_id",
    "timestamp",
    "severity",
    "rule",
    "source_ip",
    "title",
    "event_count",
    "first_seen",
    "last_seen",
    "targets",
    "evidence",
    "recommended_response",
)


def _csv_safe(value: str) -> str:
    """Stop spreadsheet apps from treating a cell as a formula."""
    if value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


def export_alerts_csv(alerts: Sequence[Alert], path: str | os.PathLike) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=ALERT_CSV_FIELDS)
        writer.writeheader()
        for alert in alerts:
            row = alert.to_dict()
            row["targets"] = "; ".join(row["targets"])
            row["evidence"] = " | ".join(row["evidence"])
            writer.writerow({k: _csv_safe(str(row[k])) for k in ALERT_CSV_FIELDS})


def build_report(result: AnalysisResult) -> dict:
    s = result.summary
    return {
        "generator": f"Sentinel IDS {__version__}",
        "generated_at": datetime.now().replace(microsecond=0).isoformat(sep=" "),
        "source_file": os.path.basename(result.parse.path),
        "detection_config": asdict(result.config),
        "summary": {
            "total_events": s.total_events,
            "invalid_rows": s.invalid_rows,
            "unique_sources": s.unique_sources,
            "unique_destinations": s.unique_destinations,
            "first_event": s.first_event.isoformat(sep=" ") if s.first_event else None,
            "last_event": s.last_event.isoformat(sep=" ") if s.last_event else None,
            "events_by_type": s.events_by_type,
            "alert_count": s.alert_count,
            "alerts_by_severity": s.alerts_by_severity,
            "alerts_by_rule": s.alerts_by_rule,
            "top_sources": [{"ip": ip, "events": n} for ip, n in s.top_sources],
        },
        "alerts": [a.to_dict() for a in result.alerts],
        "parse_errors": [
            {"line": e.line_number, "message": e.message} for e in result.parse.errors
        ],
    }


def export_report_json(result: AnalysisResult, path: str | os.PathLike) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build_report(result), fh, indent=2)


SEVERITY_COLORS = {
    "Critical": "#e5484d",
    "High": "#f76b15",
    "Medium": "#e2a336",
    "Low": "#3e8ee8",
}


def export_report_html(result: AnalysisResult, path: str | os.PathLike) -> None:
    """Write a self-contained HTML report that can be opened in any browser."""
    s = result.summary
    esc = html.escape
    max_sev = max(s.alerts_by_severity.values() or [0]) or 1
    sev_rows = "".join(
        f'<div class="bar-row"><span class="bar-label">{esc(label)}</span>'
        f'<span class="bar"><span style="width:{count / max_sev * 100:.1f}%;'
        f'background:{SEVERITY_COLORS[label]}"></span></span><span class="bar-num">{count}</span></div>'
        for label, count in s.alerts_by_severity.items()
    )
    timeline = events_per_bucket(result.parse.events, 40)
    peak = max((t for _, t, _ in timeline), default=1) or 1
    tl_cols = "".join(
        f'<div class="col" title="{esc(_fmt(ts))}: {total} events, {bad} suspicious">'
        f'<span class="tot" style="height:{total / peak * 100:.1f}%"></span>'
        f'<span class="bad" style="height:{bad / peak * 100:.1f}%"></span></div>'
        for ts, total, bad in timeline
    )
    alert_rows = "".join(
        f'<tr><td><span class="pill" style="background:{SEVERITY_COLORS[a.severity.label]}">'
        f"{esc(a.severity.label)}</span></td><td>{esc(a.alert_id)}</td>"
        f"<td>{esc(_fmt(a.timestamp))}</td><td><code>{esc(a.source_ip)}</code></td>"
        f"<td>{esc(a.rule)}</td><td><strong>{esc(a.title)}</strong><ul>"
        + "".join(f"<li>{esc(e)}</li>" for e in a.evidence)
        + f'</ul><p class="resp"><b>Recommended response:</b> {esc(a.recommended_response)}</p></td></tr>'
        for a in result.alerts
    ) or '<tr><td colspan="6">No suspicious activity detected with the current thresholds.</td></tr>'
    errors = ""
    if result.parse.errors:
        items = "".join(f"<li>{esc(str(e))}</li>" for e in result.parse.errors[:50])
        more = (
            f"<li>... and {result.parse.error_count - 50} more</li>"
            if result.parse.error_count > 50
            else ""
        )
        errors = f"<h2>Skipped rows ({result.parse.error_count})</h2><ul class='errs'>{items}{more}</ul>"
    span = (
        f"{_fmt(s.first_event)} &rarr; {_fmt(s.last_event)}" if s.first_event and s.last_event else "-"
    )
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel IDS report - {esc(os.path.basename(result.parse.path))}</title>
<style>
body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f5f7fa;color:#1b2430}}
main{{max-width:1100px;margin:0 auto;padding:24px 16px 48px}}
h1{{margin:0 0 4px;font-size:24px}} h2{{font-size:17px;margin:28px 0 10px}}
.muted{{color:#5f6b7a}} code{{font-family:ui-monospace,Consolas,monospace}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-top:20px}}
.card{{background:#fff;border:1px solid #dfe4ea;border-radius:10px;padding:14px}}
.card b{{display:block;font-size:26px}} .card span{{color:#5f6b7a;font-size:13px}}
.grid{{display:grid;grid-template-columns:1fr 2fr;gap:12px}} @media(max-width:760px){{.grid{{grid-template-columns:1fr}}}}
.bar-row{{display:flex;align-items:center;gap:8px;margin:8px 0}} .bar-label{{width:64px;font-size:13px}}
.bar{{flex:1;height:14px;background:#eef1f5;border-radius:7px;overflow:hidden}} .bar span{{display:block;height:100%}}
.bar-num{{width:28px;text-align:right;font-variant-numeric:tabular-nums}}
.timeline{{display:flex;align-items:flex-end;gap:2px;height:140px}}
.col{{flex:1;height:100%;position:relative}} .col span{{position:absolute;bottom:0;left:0;right:0;border-radius:2px 2px 0 0}}
.tot{{background:#9fb7d3}} .bad{{background:#e5484d}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dfe4ea;border-radius:10px;overflow:hidden}}
th,td{{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid #eef1f5;font-size:14px}}
th{{background:#f0f3f7;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#5f6b7a}}
td ul{{margin:6px 0;padding-left:18px;color:#3b4654}} .resp{{margin:6px 0 0}}
.pill{{color:#fff;border-radius:999px;padding:2px 9px;font-size:12px;font-weight:600}}
.errs{{font-family:ui-monospace,Consolas,monospace;font-size:13px}}
.table-wrap{{overflow-x:auto}}
td:nth-child(2),td:nth-child(3){{white-space:nowrap}}
</style></head><body><main>
<h1>Sentinel IDS report</h1>
<div class="muted">File: <code>{esc(os.path.basename(result.parse.path))}</code> &middot; {span}
 &middot; generated {esc(datetime.now().strftime('%Y-%m-%d %H:%M'))} by Sentinel IDS {__version__}</div>
<div class="cards">
<div class="card"><b>{s.total_events:,}</b><span>Events analysed</span></div>
<div class="card"><b>{s.alert_count}</b><span>Alerts</span></div>
<div class="card"><b>{s.alerts_by_severity.get('Critical', 0) + s.alerts_by_severity.get('High', 0)}</b><span>Critical + high</span></div>
<div class="card"><b>{s.unique_sources}</b><span>Unique source IPs</span></div>
<div class="card"><b>{s.invalid_rows}</b><span>Rows skipped</span></div>
</div>
<div class="grid">
<div><h2>Alerts by severity</h2><div class="card">{sev_rows}</div></div>
<div><h2>Event timeline <span class="muted" style="font-weight:400;font-size:13px">(red = failed logins / denied connections)</span></h2>
<div class="card"><div class="timeline">{tl_cols}</div></div></div>
</div>
<h2>Findings</h2>
<div class="table-wrap"><table><thead><tr><th>Severity</th><th>ID</th><th>Time</th><th>Source</th><th>Rule</th><th>Details</th></tr></thead>
<tbody>{alert_rows}</tbody></table></div>
{errors}
</main></body></html>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def format_text_report(result: AnalysisResult) -> str:
    s = result.summary
    lines = [
        f"Sentinel IDS {__version__} - analysis of {os.path.basename(result.parse.path)}",
        "=" * 64,
        f"Events analysed : {s.total_events}  (invalid rows skipped: {s.invalid_rows})",
        f"Time range      : {_fmt(s.first_event) if s.first_event else '-'} -> "
        f"{_fmt(s.last_event) if s.last_event else '-'}",
        f"Unique sources  : {s.unique_sources}   Unique destinations: {s.unique_destinations}",
        "Event types     : " + ", ".join(f"{k}={v}" for k, v in s.events_by_type.items()),
        f"Alerts          : {s.alert_count}  ("
        + ", ".join(f"{k}: {v}" for k, v in s.alerts_by_severity.items())
        + ")",
        "",
    ]
    if not result.alerts:
        lines.append("No suspicious activity detected with the current thresholds.")
    for alert in result.alerts:
        lines.append(f"[{alert.severity.label.upper():8}] {alert.alert_id}  {_fmt(alert.timestamp)}  {alert.title}")
        for item in alert.evidence:
            lines.append(f"    - {item}")
        lines.append(f"    > Response: {alert.recommended_response}")
        lines.append("")
    if result.parse.errors:
        lines.append(f"Skipped rows ({result.parse.error_count}):")
        for issue in result.parse.errors[:10]:
            lines.append(f"    {issue}")
        if result.parse.error_count > 10:
            lines.append(f"    ... and {result.parse.error_count - 10} more")
    return "\n".join(lines).rstrip() + "\n"


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ids.py", description="Analyse a CSV network log and print security alerts."
    )
    parser.add_argument("logfile", help="path to a CSV log file")
    parser.add_argument("--json", metavar="PATH", help="also write a full JSON report")
    parser.add_argument("--csv", metavar="PATH", help="also write the alerts as CSV")
    parser.add_argument("--html", metavar="PATH", help="also write an HTML report")
    defaults = DetectionConfig()
    for name, value in asdict(defaults).items():
        parser.add_argument("--" + name.replace("_", "-"), type=int, default=value, metavar="N")
    args = parser.parse_args(argv)
    config = DetectionConfig(**{k: getattr(args, k) for k in asdict(defaults)})
    try:
        config.validate()
        result = analyze_file(args.logfile, config)
    except (LogFileError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(format_text_report(result), end="")
    if args.json:
        export_report_json(result, args.json)
        print(f"JSON report written to {args.json}")
    if args.csv:
        export_alerts_csv(result.alerts, args.csv)
        print(f"Alerts CSV written to {args.csv}")
    if args.html:
        export_report_html(result, args.html)
        print(f"HTML report written to {args.html}")
    return 1 if result.alerts else 0


if __name__ == "__main__":
    sys.exit(main())
