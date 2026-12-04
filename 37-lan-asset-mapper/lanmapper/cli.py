"""
cli.py
------
Command-line entry point. Sends ARP requests across the network range
you specify (requires root/raw-socket privileges), enriches results
with best-effort vendor and hostname info, and tracks changes against
a local inventory file across runs.

ARP scanning only works within your own local network segment (it
cannot cross routers/the internet), and because it uses the same
broadcast mechanism every device already uses to find its neighbors,
it is a normal, low-impact network operation - not an intrusive scan.
Still, only run this against networks you own or administer.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import report
from .discovery import DiscoveryError, arp_scan
from .inventory import build_inventory, diff_inventory, load_inventory, merge_inventory, save_inventory

AUTH_PHRASE = "I OWN THIS OR HAVE PERMISSION"
DEFAULT_INVENTORY_FILE = "lan_inventory.json"


def confirm_authorization(cidr: str, skip: bool) -> None:
    if skip:
        return
    print(
        f"\nThis will send ARP requests to every address in {cidr} to discover "
        "devices on your local network. Only run this against networks you "
        "own or administer.\n"
    )
    answer = input(f'Type "{AUTH_PHRASE}" to continue: ').strip()
    if answer != AUTH_PHRASE:
        print("Authorization phrase not matched. Exiting.")
        raise SystemExit(1)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lan-mapper",
        description="Discover devices on your own LAN via ARP and track changes over time.",
    )
    parser.add_argument("cidr", help='Network range to scan, e.g. "192.168.1.0/24".')
    parser.add_argument("-i", "--iface", default=None, help="Network interface to scan on (default: scapy's auto-detected default route interface).")
    parser.add_argument("-t", "--timeout", type=float, default=3.0, help="ARP response timeout in seconds (default 3.0).")
    parser.add_argument("--retry", type=int, default=1, help="Number of retries for unanswered requests (default 1).")
    parser.add_argument("--no-dns", action="store_true", help="Skip reverse DNS hostname lookups (faster).")
    parser.add_argument("--inventory-file", default=DEFAULT_INVENTORY_FILE,
                         help=f"Path to the persistent inventory file (default {DEFAULT_INVENTORY_FILE}).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report to PATH.")
    parser.add_argument("--html", metavar="PATH", help="Write an HTML report to PATH.")
    parser.add_argument("--yes-i-own-this", action="store_true", help="Skip the interactive authorization prompt.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("WARNING: ARP scanning typically requires root privileges to send raw "
              "packets. If this fails, try running with sudo.", file=sys.stderr)

    confirm_authorization(args.cidr, args.yes_i_own_this)

    print(f"Scanning {args.cidr} ...")
    try:
        discovered = arp_scan(args.cidr, timeout=args.timeout, iface=args.iface, retry=args.retry)
    except DiscoveryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Found {len(discovered)} device(s) responding.")

    current = build_inventory(discovered, resolve_dns=not args.no_dns)
    previous = load_inventory(args.inventory_file)
    diff = diff_inventory(previous, current)
    merged = merge_inventory(previous, current)

    report.print_console(merged, diff)

    if args.json:
        report.write_json(merged, diff, args.json)
        print(f"\nJSON report written to {args.json}")
    if args.html:
        report.write_html(merged, diff, args.html)
        print(f"HTML report written to {args.html}")

    save_inventory(args.inventory_file, merged)
    print(f"Inventory saved to {args.inventory_file}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
