"""
detectors.py
------------
Heuristic, read-only pattern detectors that flag suspicious activity in
already-parsed LogEvent lists. This is a defensive/blue-team analysis
tool: it never sends traffic to anyone, it only looks for patterns in
logs you already have. False positives are expected - these are
investigative leads, not automatic verdicts.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Optional
from urllib.parse import unquote

from .parsers import LogEvent


@dataclass
class Finding:
    rule: str
    severity: str  # "low", "medium", "high"
    source_ip: str
    summary: str
    count: int = 1
    sample_lines: list[str] = field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


# A small set of regexes for common web-attack payload patterns, purely
# for *detecting* their presence in logs you already collected - not for
# generating or sending such payloads anywhere.
SQLI_PATTERNS = [
    re.compile(r"(\bUNION\b.{0,40}\bSELECT\b)", re.I),
    re.compile(r"(\bOR\b\s+['\"]?1['\"]?\s*=\s*['\"]?1)", re.I),
    re.compile(r"(--|\#|/\*).{0,10}$"),
    re.compile(r"\bSLEEP\(\d+\)", re.I),
]
XSS_PATTERNS = [
    re.compile(r"<script\b", re.I),
    re.compile(r"on(error|load|click)\s*=", re.I),
    re.compile(r"javascript:", re.I),
]
PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"\.\./\.\./"),
    re.compile(r"%2e%2e%2f", re.I),
    re.compile(r"/etc/passwd"),
]


def _decoded_path(event: LogEvent) -> str:
    """URL-decode the logged path once so patterns match encoded payloads
    too (e.g. %3Cscript%3E, %20UNION%20SELECT%20) the same as raw ones."""
    raw = event.extra.get("path", "")
    try:
        return unquote(raw)
    except Exception:
        return raw


def detect_sqli_patterns(events: list[LogEvent]) -> list[Finding]:
    findings = []
    for e in events:
        if e.event_type != "http_request":
            continue
        path = _decoded_path(e)
        if any(p.search(path) for p in SQLI_PATTERNS):
            findings.append(Finding(
                rule="possible_sqli_payload", severity="high",
                source_ip=e.source_ip,
                summary=f"Request path resembles a SQL injection payload: {path[:120]}",
                sample_lines=[e.raw_line],
            ))
    return findings


def detect_xss_patterns(events: list[LogEvent]) -> list[Finding]:
    findings = []
    for e in events:
        if e.event_type != "http_request":
            continue
        path = _decoded_path(e)
        if any(p.search(path) for p in XSS_PATTERNS):
            findings.append(Finding(
                rule="possible_xss_payload", severity="high",
                source_ip=e.source_ip,
                summary=f"Request path resembles an XSS payload: {path[:120]}",
                sample_lines=[e.raw_line],
            ))
    return findings


def detect_path_traversal(events: list[LogEvent]) -> list[Finding]:
    findings = []
    for e in events:
        if e.event_type != "http_request":
            continue
        path = _decoded_path(e)
        if any(p.search(path) for p in PATH_TRAVERSAL_PATTERNS):
            findings.append(Finding(
                rule="possible_path_traversal", severity="high",
                source_ip=e.source_ip,
                summary=f"Request path resembles a path traversal attempt: {path[:120]}",
                sample_lines=[e.raw_line],
            ))
    return findings


def detect_ssh_brute_force(events: list[LogEvent], threshold: int = 5,
                            window: timedelta = timedelta(minutes=5)) -> list[Finding]:
    """
    Flags source IPs with >= `threshold` failed SSH logins within any
    `window`-sized sliding period. A simple, explainable heuristic
    rather than a full statistical anomaly model.
    """
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for e in events:
        if e.event_type == "ssh_auth_failure" and e.timestamp:
            by_ip[e.source_ip].append(e)

    findings = []
    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        for i in range(len(ip_events)):
            window_start = ip_events[i].timestamp
            window_end = window_start + window
            burst = [e for e in ip_events[i:] if e.timestamp <= window_end]
            if len(burst) >= threshold:
                findings.append(Finding(
                    rule="ssh_brute_force", severity="high",
                    source_ip=ip,
                    summary=f"{len(burst)} failed SSH logins from {ip} within {window}",
                    count=len(burst),
                    sample_lines=[e.raw_line for e in burst[:5]],
                    first_seen=burst[0].timestamp.isoformat(),
                    last_seen=burst[-1].timestamp.isoformat(),
                ))
                break  # one finding per IP is enough
    return findings


def detect_http_error_spike(events: list[LogEvent], threshold: int = 20) -> list[Finding]:
    """Flags source IPs generating an unusually high number of 4xx
    responses, which often indicates scanning/enumeration (e.g. nikto,
    dirb, ffuf-style fuzzing of a web app)."""
    by_ip: dict[str, int] = defaultdict(int)
    samples: dict[str, list[str]] = defaultdict(list)
    for e in events:
        if e.event_type == "http_request" and e.status and e.status.startswith("4"):
            by_ip[e.source_ip] += 1
            if len(samples[e.source_ip]) < 5:
                samples[e.source_ip].append(e.raw_line)

    findings = []
    for ip, count in by_ip.items():
        if count >= threshold:
            findings.append(Finding(
                rule="http_error_spike_possible_scanning", severity="medium",
                source_ip=ip,
                summary=f"{count} 4xx responses from {ip} (possible enumeration/scanning)",
                count=count,
                sample_lines=samples[ip],
            ))
    return findings


def detect_firewall_deny_spike(events: list[LogEvent], threshold: int = 15) -> list[Finding]:
    """Flags source IPs generating many firewall DENY/DROP/REJECT
    events, often indicating port scanning."""
    by_ip: dict[str, int] = defaultdict(int)
    ports: dict[str, set] = defaultdict(set)
    samples: dict[str, list[str]] = defaultdict(list)
    for e in events:
        if e.event_type == "firewall" and (e.status or "").upper() in ("DENY", "DROP", "REJECT"):
            by_ip[e.source_ip] += 1
            ports[e.source_ip].add(e.extra.get("dst_port"))
            if len(samples[e.source_ip]) < 5:
                samples[e.source_ip].append(e.raw_line)

    findings = []
    for ip, count in by_ip.items():
        if count >= threshold:
            findings.append(Finding(
                rule="firewall_deny_spike_possible_portscan", severity="medium",
                source_ip=ip,
                summary=f"{count} blocked connection attempts from {ip} across {len(ports[ip])} distinct ports",
                count=count,
                sample_lines=samples[ip],
            ))
    return findings


ALL_DETECTORS = [
    detect_sqli_patterns,
    detect_xss_patterns,
    detect_path_traversal,
    detect_ssh_brute_force,
    detect_http_error_spike,
    detect_firewall_deny_spike,
]


def run_all_detectors(events: list[LogEvent]) -> list[Finding]:
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        findings.extend(detector(events))
    severity_order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: severity_order.get(f.severity, 3))
    return findings
