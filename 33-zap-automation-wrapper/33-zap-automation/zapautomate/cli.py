"""
cli.py
------
Command-line entry point. Requires a running OWASP ZAP instance (with
its API enabled) that you control, and requires explicit, typed
authorization confirmation before scanning any target - especially
before `--mode full`, which is intrusive (sends attack payloads).
"""

from __future__ import annotations

import argparse
import sys

from . import report
from .scanner import run_baseline, run_full_scan
from .zap_client import ZapClient, ZapConfig

AUTH_PHRASE = "I OWN THIS OR HAVE PERMISSION"


def confirm_authorization(target: str, mode: str, skip: bool) -> None:
    if skip:
        return
    intrusive_note = (
        "\nMode 'full' is INTRUSIVE: ZAP will send attack payloads "
        "(SQLi/XSS/etc. test strings) to the target, which can trigger "
        "WAF alerts, fill logs, or in rare cases affect application "
        "state/data." if mode == "full" else
        "\nMode 'baseline' is non-intrusive: it only crawls the site and "
        "passively analyzes traffic - no attack payloads are sent."
    )
    print(
        f"\nYou are about to run a ZAP '{mode}' scan against: {target}\n"
        f"{intrusive_note}\n"
        "Only scan applications you own or have explicit written "
        "permission to test.\n"
    )
    answer = input(f'Type "{AUTH_PHRASE}" to continue: ').strip()
    if answer != AUTH_PHRASE:
        print("Authorization phrase not matched. Exiting.")
        raise SystemExit(1)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zap-automate",
        description="Drive OWASP ZAP baseline/full scans against an authorized target via its REST API.",
    )
    parser.add_argument("target", help="Full URL of the application to scan, e.g. http://192.168.56.20:8082")
    parser.add_argument("--mode", choices=["baseline", "full"], default="baseline",
                         help="'baseline' = spider + passive scan only (non-intrusive, default). "
                              "'full' = baseline + active scan (intrusive, sends attack payloads).")
    parser.add_argument("--zap-url", default="http://127.0.0.1:8080", help="Base URL of your running ZAP instance's API.")
    parser.add_argument("--api-key", default=None, help="ZAP API key, if configured (recommended).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report to PATH.")
    parser.add_argument("--html", metavar="PATH", help="Write an HTML report to PATH.")
    parser.add_argument("--new-session", action="store_true",
                         help="Start a fresh ZAP session first (clears previous results).")
    parser.add_argument("--yes-i-own-this", action="store_true",
                         help="Skip the interactive authorization prompt (for scripted/CI use against infra you own).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    client = ZapClient(ZapConfig(api_url=args.zap_url, api_key=args.api_key))
    if not client.ping():
        print(f"ERROR: could not reach a ZAP instance at {args.zap_url}.")
        print("Start ZAP with its API enabled first, e.g.:")
        print("  zap.sh -daemon -port 8080 -config api.disablekey=false -config api.key=<your-key>")
        return 2
    print(f"Connected to ZAP {client.version()} at {args.zap_url}")

    confirm_authorization(args.target, args.mode, args.yes_i_own_this)

    if args.new_session:
        client.new_session()

    if args.mode == "baseline":
        outcome = run_baseline(client, args.target)
    else:
        outcome = run_full_scan(client, args.target)

    report.print_console(outcome)

    if args.json:
        report.write_json(outcome, args.json)
        print(f"JSON report written to {args.json}")
    if args.html:
        report.write_html(outcome, args.html)
        print(f"HTML report written to {args.html}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
