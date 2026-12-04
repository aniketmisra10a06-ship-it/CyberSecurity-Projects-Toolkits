from loganalyzer.parsers import parse_combined_log, parse_firewall_csv, parse_ssh_auth_log


def test_parse_combined_log_basic():
    lines = ['198.51.100.10 - - [10/Oct/2023:13:55:30 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"']
    events = parse_combined_log(lines)
    assert len(events) == 1
    e = events[0]
    assert e.source_ip == "198.51.100.10"
    assert e.status == "200"
    assert e.extra["path"] == "/index.html"


def test_parse_combined_log_skips_unparsable_lines():
    lines = ["this is not a log line", ""]
    unparsed = []
    events = parse_combined_log(lines, on_unparsed=unparsed.append)
    assert len(events) == 0
    assert len(unparsed) == 1


def test_parse_ssh_auth_log_failed_and_accepted():
    lines = [
        "Oct 10 13:55:01 host sshd[1002]: Failed password for invalid user admin from 203.0.113.44 port 51502 ssh2",
        "Oct 10 13:56:30 host sshd[1050]: Accepted password for deploy from 198.51.100.9 port 51600 ssh2",
    ]
    events = parse_ssh_auth_log(lines, year=2023)
    assert len(events) == 2
    assert events[0].event_type == "ssh_auth_failure"
    assert events[0].source_ip == "203.0.113.44"
    assert events[1].event_type == "ssh_auth_success"
    assert events[1].source_ip == "198.51.100.9"


def test_parse_firewall_csv():
    lines = [
        "timestamp,src_ip,dst_ip,dst_port,action",
        "2023-10-10T14:00:00,203.0.113.200,10.0.0.5,22,DENY",
    ]
    events = parse_firewall_csv(lines)
    assert len(events) == 1
    assert events[0].source_ip == "203.0.113.200"
    assert events[0].status == "DENY"


def test_parse_firewall_csv_bad_header():
    lines = ["a,b,c", "1,2,3"]
    unparsed = []
    events = parse_firewall_csv(lines, on_unparsed=unparsed.append)
    assert events == []
    assert len(unparsed) == 1
