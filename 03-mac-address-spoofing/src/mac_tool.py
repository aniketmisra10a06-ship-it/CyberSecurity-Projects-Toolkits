#!/usr/bin/env python3
"""
mac_tool.py - View, randomize, or set the MAC address of a network
interface ON YOUR OWN MACHINE, on Linux.

MAC "spoofing" simply means configuring the interface's hardware address to a
different value, which the OS and driver fully support. Uses include privacy
(preventing location/network tracking via a persistent MAC), testing network
access-control configurations you administer, and learning how Layer 2
addressing works.

Usage (Linux, requires root to actually change the address):
    python3 src/mac_tool.py show eth0
    sudo python3 src/mac_tool.py randomize eth0
    sudo python3 src/mac_tool.py set eth0 02:11:22:33:44:55
    sudo python3 src/mac_tool.py restore eth0

This script only ever touches the interface named on the command line, on the
machine it runs on. It has no remote/network capability.
"""
import argparse
import random
import re
import subprocess
import sys

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_BACKUP_FILE = "/tmp/mac_tool_original_{iface}.txt"


def run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"[!] Command failed: {' '.join(cmd)}\n{result.stderr}", file=sys.stderr)
        sys.exit(1)
    return result.stdout


def get_current_mac(iface: str) -> str:
    out = run(["ip", "link", "show", iface])
    match = re.search(r"link/ether ([0-9a-f:]{17})", out)
    if not match:
        print(f"[!] Could not find MAC address for interface '{iface}'.")
        sys.exit(1)
    return match.group(1)


def random_mac() -> str:
    # Locally administered, unicast (second hex digit of first octet = 2/6/A/E)
    first_octet = random.choice([0x02, 0x06, 0x0A, 0x0E])
    octets = [first_octet] + [random.randint(0x00, 0xFF) for _ in range(5)]
    return ":".join(f"{o:02x}" for o in octets)


def set_mac(iface: str, mac: str):
    if not MAC_RE.match(mac):
        print(f"[!] '{mac}' is not a valid MAC address (format xx:xx:xx:xx:xx:xx).")
        sys.exit(1)
    print(f"[*] Setting {iface} down...")
    run(["ip", "link", "set", "dev", iface, "down"])
    print(f"[*] Setting MAC to {mac}...")
    run(["ip", "link", "set", "dev", iface, "address", mac])
    print(f"[*] Bringing {iface} back up...")
    run(["ip", "link", "set", "dev", iface, "up"])
    print(f"[+] Done. {iface} now reports MAC {get_current_mac(iface)}")


def backup_original(iface: str):
    current = get_current_mac(iface)
    path = _BACKUP_FILE.format(iface=iface)
    try:
        with open(path, "x") as f:  # only write once, never overwrite a real backup
            f.write(current)
        print(f"[*] Backed up original MAC ({current}) to {path}")
    except FileExistsError:
        pass  # already backed up once


def restore_mac(iface: str):
    path = _BACKUP_FILE.format(iface=iface)
    try:
        with open(path) as f:
            original = f.read().strip()
    except FileNotFoundError:
        print(f"[!] No backup found for {iface}. Nothing to restore.")
        sys.exit(1)
    set_mac(iface, original)


def main():
    parser = argparse.ArgumentParser(description="Educational MAC address tool (Linux)")
    sub = parser.add_subparsers(dest="action", required=True)

    p_show = sub.add_parser("show", help="Show current MAC address")
    p_show.add_argument("iface")

    p_rand = sub.add_parser("randomize", help="Set interface to a random, valid MAC")
    p_rand.add_argument("iface")

    p_set = sub.add_parser("set", help="Set interface to a specific MAC")
    p_set.add_argument("iface")
    p_set.add_argument("mac")

    p_restore = sub.add_parser("restore", help="Restore the original hardware MAC")
    p_restore.add_argument("iface")

    args = parser.parse_args()

    if args.action == "show":
        print(f"{args.iface}: {get_current_mac(args.iface)}")
    elif args.action == "randomize":
        backup_original(args.iface)
        set_mac(args.iface, random_mac())
    elif args.action == "set":
        backup_original(args.iface)
        set_mac(args.iface, args.mac)
    elif args.action == "restore":
        restore_mac(args.iface)


if __name__ == "__main__":
    main()
