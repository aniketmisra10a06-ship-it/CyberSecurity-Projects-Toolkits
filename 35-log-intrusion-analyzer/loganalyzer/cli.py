"""
cli.py
------
Command-line entry point. Reads one or more local log files you already
have, parses them, and runs the heuristic detectors. This tool never
makes network connections and never requires an authorization prompt -
it only reads files you point it at.
"""

from __future__ import annotations

import argparse
import sys

from . import report
from .detectors import run_all_detectors
from .parsers import LogEvent, parse_combined_log, parse_firewall_csv, parse_ssh_auth_log

PARSERS = {
    "combined": parse_combined_log,
    "ssh": parse_ssh_auth_log,
    "firewall-csv": parse_firewall_csv,
}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Parse local log files and flag suspicious patterns (brute force, SQLi/XSS payloads, scanning).",
    )
    parser.add_argument("logfile", help="Path to the log file to analyze.")
    parser.add_argument("--format", choices=list(PARSERS.keys()), required=True,
                         help="Log format: 'combined' (Apache/Nginx combined access log), "
                              "'ssh' (Linux sshd auth log), 'firewall-csv' (timestamp,src_ip,dst_ip,dst_port,action).")
    parser.add_argument("--ssh-brute-threshold", type=int, default=5,
                         help="Failed SSH logins within the window to flag as brute force (default 5).")
    parser.add_argument("--http-error-threshold", type=int, default=20,
                         help="4xx responses from one IP to flag as possible scanning (default 20).")
    parser.add_argument("--firewall-deny-threshold", type=int, default=15,
                         help="Firewall denies from one IP to flag as possible port scan (default 15).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report to PATH.")
    parser.add_argument("--html", metavar="PATH", help="Write an HTML report to PATH.")
    parser.add_argument("--show-unparsed", action="store_true",
                         help="Print lines that didn't match the expected format (useful for debugging).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    unparsed_count = 0

    def on_unparsed(line: str) -> None:
        nonlocal unparsed_count
        unparsed_count += 1
        if args.show_unparsed:
            print(f"[unparsed] {line}", file=sys.stderr)

    try:
        with open(args.logfile, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError as exc:
        print(f"Could not read {args.logfile}: {exc}", file=sys.stderr)
        return 2

    parse_fn = PARSERS[args.format]
    events: list[LogEvent] = parse_fn(lines, on_unparsed=on_unparsed)

    print(f"Parsed {len(events)} event(s) from {args.logfile} ({unparsed_count} line(s) unparsed).")

    # Build detector list with user-configurable thresholds for the
    # threshold-based detectors; pattern-based detectors need no config.
    from . import detectors as det

    findings = []
    findings.extend(det.detect_sqli_patterns(events))
    findings.extend(det.detect_xss_patterns(events))
    findings.extend(det.detect_path_traversal(events))
    findings.extend(det.detect_ssh_brute_force(events, threshold=args.ssh_brute_threshold))
    findings.extend(det.detect_http_error_spike(events, threshold=args.http_error_threshold))
    findings.extend(det.detect_firewall_deny_spike(events, threshold=args.firewall_deny_threshold))
    severity_order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: severity_order.get(f.severity, 3))

    report.print_console(args.logfile, findings, len(events))

    if args.json:
        report.write_json(args.logfile, findings, len(events), args.json)
        print(f"JSON report written to {args.json}")
    if args.html:
        report.write_html(args.logfile, findings, len(events), args.html)
        print(f"HTML report written to {args.html}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
