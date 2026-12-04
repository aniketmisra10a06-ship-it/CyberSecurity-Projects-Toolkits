"""
cli.py
------
Command-line entry point. Reads a list of targets (IPs/hostnames) you
specify, looks up each one's current Shodan record, compares it against
the last known snapshot stored locally, and reports/alerts on anything
new. Requires a Shodan API key (https://account.shodan.io/).

This tool only reads data Shodan has already indexed; it does not scan
anything itself. Still, you should only monitor assets you own or
operate - looking up a third party's infrastructure on Shodan without a
legitimate reason is a courtesy/ethics issue even though the data is
public. See README.md and SECURITY.md.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import alerting, state as state_mod
from .client import ShodanClient, ShodanConfig, ShodanApiError, resolve_target, snapshot_from_shodan_response
from .diff import diff_snapshots

AUTH_PHRASE = "I OWN THIS OR HAVE PERMISSION"
DEFAULT_STATE_FILE = "shodan_monitor_state.json"


def confirm_authorization(targets: list[str], skip: bool) -> None:
    if skip:
        return
    print(
        "\nYou are about to look up Shodan's current data for:\n  "
        + ", ".join(targets)
        + "\nOnly monitor assets (IPs/domains) you own or operate.\n"
    )
    answer = input(f'Type "{AUTH_PHRASE}" to continue: ').strip()
    if answer != AUTH_PHRASE:
        print("Authorization phrase not matched. Exiting.")
        raise SystemExit(1)


def read_targets_file(path: str) -> list[str]:
    targets = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shodan-monitor",
        description="Monitor your own IPs/domains for newly exposed services using Shodan's existing index.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--targets", nargs="+", help="One or more IPs/hostnames to monitor.")
    group.add_argument("--targets-file", help="Path to a file with one IP/hostname per line (# comments allowed).")

    parser.add_argument("--api-key", default=os.environ.get("SHODAN_API_KEY"),
                         help="Shodan API key (or set the SHODAN_API_KEY environment variable).")
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE,
                         help=f"Path to the local state file tracking previous snapshots (default {DEFAULT_STATE_FILE}).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON summary of detected changes to PATH.")
    parser.add_argument("--webhook-url", default=None,
                         help="Optional webhook URL (Slack/Discord/Teams-style) to post alerts to.")
    parser.add_argument("--webhook-min-severity", choices=["info", "warning", "critical"], default="warning",
                         help="Minimum severity required to trigger a webhook post (default: warning).")
    parser.add_argument("--yes-i-own-this", action="store_true",
                         help="Skip the interactive authorization prompt (for scripted/cron use).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.api_key:
        print("ERROR: no Shodan API key provided. Use --api-key or set SHODAN_API_KEY.", file=sys.stderr)
        return 2

    targets = args.targets if args.targets else read_targets_file(args.targets_file)
    if not targets:
        print("No targets to monitor.", file=sys.stderr)
        return 2

    confirm_authorization(targets, args.yes_i_own_this)

    client = ShodanClient(ShodanConfig(api_key=args.api_key))
    try:
        info = client.api_info()
        print(f"Shodan API key OK. Query credits remaining: {info.get('query_credits', '?')}")
    except ShodanApiError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    previous_state = state_mod.load_state(args.state_file)
    new_state = dict(previous_state)
    all_changes = []

    for target in targets:
        try:
            ip = resolve_target(target)
            data = client.host_info(ip)
        except ShodanApiError as exc:
            print(f"[{target}] {exc}", file=sys.stderr)
            continue

        current = snapshot_from_shodan_response(target, ip, data)
        previous = state_mod.get_previous(previous_state, target)
        changes = diff_snapshots(previous, current)
        all_changes.extend(changes)
        new_state[target] = current

    alerting.print_console(all_changes)

    if args.json:
        alerting.write_json(all_changes, args.json)
        print(f"JSON summary written to {args.json}")

    if args.webhook_url:
        sent = alerting.send_webhook(args.webhook_url, all_changes, min_severity=args.webhook_min_severity)
        print("Webhook alert sent." if sent else "No webhook alert sent (nothing met the severity threshold).")

    state_mod.save_state(args.state_file, new_state)
    print(f"State saved to {args.state_file}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
