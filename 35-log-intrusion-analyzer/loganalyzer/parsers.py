"""
parsers.py
----------
Parsers that turn raw log lines into structured LogEvent records, for:

  - Apache/Nginx "combined" access logs
  - Linux SSH authentication logs (/var/log/auth.log, sshd entries)
  - A generic firewall/CSV log format (timestamp,src_ip,dst_ip,dst_port,action)

All parsers are tolerant: a line that doesn't match the expected format
is skipped (optionally reported via `on_unparsed`) rather than raising,
since real-world logs are messy.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable, Optional


@dataclass
class LogEvent:
    timestamp: Optional[datetime]
    source_ip: str
    event_type: str          # e.g. "http_request", "ssh_auth_failure", "ssh_auth_success", "firewall"
    detail: str               # raw or human-readable detail (e.g. the request line, or action)
    status: Optional[str] = None   # HTTP status code, "failed"/"accepted" for SSH, firewall action
    raw_line: str = ""
    extra: dict = field(default_factory=dict)


# --- Apache/Nginx combined log format -------------------------------------
# Example:
# 203.0.113.5 - - [10/Oct/2023:13:55:36 +0000] "GET /index.php?id=1' OR '1'='1 HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
COMBINED_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<size>\S+) "(?P<referer>[^"]*)" "(?P<agent>[^"]*)"'
)
COMBINED_LOG_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_combined_log(lines: Iterable[str], on_unparsed: Optional[Callable[[str], None]] = None) -> list[LogEvent]:
    events = []
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        m = COMBINED_LOG_RE.search(line)
        if not m:
            if on_unparsed:
                on_unparsed(line)
            continue
        try:
            ts = datetime.strptime(m.group("time"), COMBINED_LOG_TIME_FMT)
        except ValueError:
            ts = None
        events.append(LogEvent(
            timestamp=ts,
            source_ip=m.group("ip"),
            event_type="http_request",
            detail=f'{m.group("method")} {m.group("path")}',
            status=m.group("status"),
            raw_line=line,
            extra={"method": m.group("method"), "path": m.group("path"),
                   "agent": m.group("agent")},
        ))
    return events


# --- Linux SSH auth log ----------------------------------------------------
# Examples:
# Oct 10 13:55:36 host sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 51514 ssh2
# Oct 10 13:56:01 host sshd[1234]: Accepted password for deploy from 198.51.100.9 port 51600 ssh2
SSH_FAILED_RE = re.compile(
    r'(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}).*sshd\[\d+\]: '
    r'Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)'
)
SSH_ACCEPTED_RE = re.compile(
    r'(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}).*sshd\[\d+\]: '
    r'Accepted \S+ for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)'
)
SSH_INVALID_USER_RE = re.compile(
    r'(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}).*sshd\[\d+\]: '
    r'Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})'
)


def _parse_syslog_time(text: str, year: int) -> Optional[datetime]:
    try:
        return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_ssh_auth_log(lines: Iterable[str], year: Optional[int] = None,
                        on_unparsed: Optional[Callable[[str], None]] = None) -> list[LogEvent]:
    year = year or datetime.now().year
    events = []
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue

        m = SSH_FAILED_RE.search(line)
        if m:
            events.append(LogEvent(
                timestamp=_parse_syslog_time(m.group("time"), year),
                source_ip=m.group("ip"),
                event_type="ssh_auth_failure",
                detail=f'Failed password for {m.group("user")}',
                status="failed",
                raw_line=line,
                extra={"user": m.group("user")},
            ))
            continue

        m = SSH_ACCEPTED_RE.search(line)
        if m:
            events.append(LogEvent(
                timestamp=_parse_syslog_time(m.group("time"), year),
                source_ip=m.group("ip"),
                event_type="ssh_auth_success",
                detail=f'Accepted login for {m.group("user")}',
                status="accepted",
                raw_line=line,
                extra={"user": m.group("user")},
            ))
            continue

        m = SSH_INVALID_USER_RE.search(line)
        if m:
            events.append(LogEvent(
                timestamp=_parse_syslog_time(m.group("time"), year),
                source_ip=m.group("ip"),
                event_type="ssh_invalid_user",
                detail=f'Invalid user {m.group("user")}',
                status="failed",
                raw_line=line,
                extra={"user": m.group("user")},
            ))
            continue

        if on_unparsed:
            on_unparsed(line)
    return events


# --- Generic firewall CSV log ----------------------------------------------
# Expected header: timestamp,src_ip,dst_ip,dst_port,action
# timestamp in ISO 8601, action one of ALLOW/DENY/DROP/REJECT
def parse_firewall_csv(lines: Iterable[str], on_unparsed: Optional[Callable[[str], None]] = None) -> list[LogEvent]:
    events = []
    reader = csv.DictReader(lines)
    required = {"timestamp", "src_ip", "dst_ip", "dst_port", "action"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        if on_unparsed:
            on_unparsed("Header missing required columns: " + ",".join(sorted(required)))
        return events

    for row in reader:
        try:
            ts = datetime.fromisoformat(row["timestamp"])
        except (ValueError, KeyError):
            ts = None
        events.append(LogEvent(
            timestamp=ts,
            source_ip=row.get("src_ip", ""),
            event_type="firewall",
            detail=f'{row.get("action","")} {row.get("dst_ip","")}:{row.get("dst_port","")}',
            status=row.get("action"),
            raw_line=",".join(row.values()),
            extra={"dst_ip": row.get("dst_ip"), "dst_port": row.get("dst_port")},
        ))
    return events
