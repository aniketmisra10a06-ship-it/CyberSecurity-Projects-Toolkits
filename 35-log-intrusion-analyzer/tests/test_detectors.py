from datetime import datetime, timedelta

from loganalyzer.detectors import (
    detect_firewall_deny_spike,
    detect_http_error_spike,
    detect_path_traversal,
    detect_sqli_patterns,
    detect_ssh_brute_force,
    detect_xss_patterns,
)
from loganalyzer.parsers import LogEvent


def make_http_event(ip, path, status="200"):
    return LogEvent(timestamp=datetime.now(), source_ip=ip, event_type="http_request",
                     detail=path, status=status, raw_line=f"{ip} {path} {status}",
                     extra={"path": path, "method": "GET"})


def test_detect_sqli_patterns_flags_union_select():
    events = [make_http_event("1.2.3.4", "/x?id=1 UNION SELECT user,pass FROM users")]
    findings = detect_sqli_patterns(events)
    assert len(findings) == 1
    assert findings[0].rule == "possible_sqli_payload"


def test_detect_sqli_patterns_ignores_clean_request():
    events = [make_http_event("1.2.3.4", "/index.html")]
    assert detect_sqli_patterns(events) == []


def test_detect_xss_patterns_flags_script_tag():
    events = [make_http_event("1.2.3.4", "/search?q=<script>alert(1)</script>")]
    findings = detect_xss_patterns(events)
    assert len(findings) == 1


def test_detect_sqli_patterns_flags_url_encoded_payload():
    events = [make_http_event("1.2.3.4", "/product.php?id=1'%20UNION%20SELECT%20user,pass%20FROM%20users--")]
    findings = detect_sqli_patterns(events)
    assert len(findings) == 1


def test_detect_xss_patterns_flags_url_encoded_script_tag():
    events = [make_http_event("1.2.3.4", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E")]
    findings = detect_xss_patterns(events)
    assert len(findings) == 1


def test_detect_path_traversal_flags_etc_passwd():
    events = [make_http_event("1.2.3.4", "/../../etc/passwd")]
    findings = detect_path_traversal(events)
    assert len(findings) == 1


def test_detect_ssh_brute_force_flags_burst():
    base = datetime(2023, 10, 10, 13, 55, 0)
    events = [
        LogEvent(timestamp=base + timedelta(seconds=i), source_ip="9.9.9.9",
                 event_type="ssh_auth_failure", detail="fail", status="failed",
                 raw_line=f"fail {i}")
        for i in range(6)
    ]
    findings = detect_ssh_brute_force(events, threshold=5, window=timedelta(minutes=5))
    assert len(findings) == 1
    assert findings[0].source_ip == "9.9.9.9"
    assert findings[0].count == 6


def test_detect_ssh_brute_force_ignores_few_attempts():
    base = datetime(2023, 10, 10, 13, 55, 0)
    events = [
        LogEvent(timestamp=base + timedelta(seconds=i), source_ip="9.9.9.9",
                 event_type="ssh_auth_failure", detail="fail", status="failed",
                 raw_line=f"fail {i}")
        for i in range(2)
    ]
    findings = detect_ssh_brute_force(events, threshold=5)
    assert findings == []


def test_detect_http_error_spike_flags_many_404s():
    events = [make_http_event("8.8.8.8", f"/path{i}", status="404") for i in range(25)]
    findings = detect_http_error_spike(events, threshold=20)
    assert len(findings) == 1
    assert findings[0].count == 25


def test_detect_firewall_deny_spike_flags_scan():
    events = [
        LogEvent(timestamp=datetime.now(), source_ip="7.7.7.7", event_type="firewall",
                 detail="DENY", status="DENY", raw_line=f"deny {i}",
                 extra={"dst_port": str(1000 + i)})
        for i in range(16)
    ]
    findings = detect_firewall_deny_spike(events, threshold=15)
    assert len(findings) == 1
    assert findings[0].count == 16
