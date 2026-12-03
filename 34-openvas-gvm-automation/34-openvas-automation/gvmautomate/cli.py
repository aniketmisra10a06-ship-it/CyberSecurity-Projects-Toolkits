"""
cli.py
------
Command-line entry point for scheduling and reporting OpenVAS/GVM scans.
Requires a running, reachable gvmd (OpenVAS manager) that you control,
and requires explicit, typed authorization confirmation before scanning.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from . import automation, results
from .connection import GvmConfig, gmp_session

AUTH_PHRASE = "I OWN THIS OR HAVE PERMISSION"


def confirm_authorization(hosts: list[str], skip: bool) -> None:
    if skip:
        return
    print(
        "\nYou are about to run an OpenVAS/GVM vulnerability scan against:\n  "
        + ", ".join(hosts)
        + "\nThis performs active vulnerability checks, which can generate "
          "significant network traffic and, rarely, affect fragile devices "
          "(e.g. some IoT/embedded systems). Only scan systems you own or "
          "have explicit written permission to test.\n"
    )
    answer = input(f'Type "{AUTH_PHRASE}" to continue: ').strip()
    if answer != AUTH_PHRASE:
        print("Authorization phrase not matched. Exiting.")
        raise SystemExit(1)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gvm-automate",
        description="Schedule and report OpenVAS/GVM scans against authorized targets via GMP.",
    )
    parser.add_argument("hosts", nargs="+", help="Host(s)/IP(s)/CIDR you are authorized to scan.")
    parser.add_argument("--name", default=None, help="Name for the target/task (default: derived from hosts).")
    parser.add_argument("--username", required=True, help="GVM/gvmd username.")
    parser.add_argument("--password", default=None, help="GVM/gvmd password (omit to be prompted securely).")
    parser.add_argument("--socket", default="/run/gvmd/gvmd.sock", help="Path to gvmd's Unix socket (default /run/gvmd/gvmd.sock).")
    parser.add_argument("--host", default=None, help="Use a TLS connection to this gvmd host instead of a Unix socket.")
    parser.add_argument("--port", type=int, default=9390, help="gvmd GMP TLS port (default 9390, used with --host).")
    parser.add_argument("--scan-config", default="Full and fast", help='Scan config name (default "Full and fast").')
    parser.add_argument("--scanner", default="OpenVAS Default", help='Scanner name (default "OpenVAS Default").')
    parser.add_argument("--poll-interval", type=float, default=15.0, help="Seconds between task status polls (default 15).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report to PATH.")
    parser.add_argument("--html", metavar="PATH", help="Write an HTML report to PATH.")
    parser.add_argument("--yes-i-own-this", action="store_true", help="Skip the interactive authorization prompt.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    confirm_authorization(args.hosts, args.yes_i_own_this)

    password = args.password or getpass.getpass("gvmd password: ")
    target_name = args.name or f"scan-{'-'.join(args.hosts)}"

    config = GvmConfig(username=args.username, password=password,
                        socket_path=args.socket, host=args.host, port=args.port)

    with gmp_session(config) as gmp:
        print(f"Connected and authenticated to GVM as '{args.username}'.")

        config_id = automation.find_scan_config_id(gmp, args.scan_config)
        scanner_id = automation.find_scanner_id(gmp, args.scanner)

        target_id = automation.create_target(gmp, name=f"{target_name}-target", hosts=args.hosts)
        print(f"Created target {target_id} for hosts: {', '.join(args.hosts)}")

        task_id, report_id = automation.create_and_start_task(
            gmp, task_name=target_name, target_id=target_id,
            config_id=config_id, scanner_id=scanner_id,
        )
        print(f"Started task {task_id} (report {report_id}). Polling for completion ...")

        def on_progress(status):
            print(f"  status={status.status} progress={status.progress}%", end="\r")

        final_status = automation.wait_for_task(gmp, task_id, poll_interval=args.poll_interval,
                                                 on_progress=on_progress)
        print(f"\nTask finished with status: {final_status.status}")

        report_response = gmp.get_report(report_id, report_format_id=None, details=True)
        findings = results.parse_results(report_response)

    results.print_console(", ".join(args.hosts), findings)

    if args.json:
        results.write_json(", ".join(args.hosts), findings, args.json)
        print(f"JSON report written to {args.json}")
    if args.html:
        results.write_html(", ".join(args.hosts), findings, args.html)
        print(f"HTML report written to {args.html}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
