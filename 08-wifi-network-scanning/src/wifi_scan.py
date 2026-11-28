#!/usr/bin/env python3
"""
wifi_scan.py - Lists nearby Wi-Fi networks visible to your own wireless
adapter, using the operating system's built-in scanning tools (no raw packet
injection or monkey/monitor-mode capture).

Supports Linux (nmcli/iwlist) and prints a friendly table of SSID, signal
strength, channel, and security type - the same information your OS's Wi-Fi
picker already shows you.

Usage:
    python3 src/wifi_scan.py
    python3 src/wifi_scan.py --interface wlan0
"""
import argparse
import platform
import re
import subprocess
import sys


def scan_linux_nmcli(interface: str | None):
    cmd = ["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"]
    if interface:
        cmd += ["ifname", interface]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        return None
    if out.returncode != 0:
        print(f"[!] nmcli failed: {out.stderr.strip()}")
        return []
    networks = []
    for line in out.stdout.strip().splitlines():
        parts = line.split(":")
        if len(parts) >= 4:
            ssid, signal, chan, security = parts[0], parts[1], parts[2], ":".join(parts[3:])
            networks.append({
                "ssid": ssid or "<hidden>",
                "signal": signal,
                "channel": chan,
                "security": security or "Open",
            })
    return networks


def scan_linux_iwlist(interface: str):
    try:
        out = subprocess.run(["sudo", "iwlist", interface, "scan"],
                              capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        return None
    if out.returncode != 0:
        print(f"[!] iwlist failed: {out.stderr.strip()}")
        return []
    networks = []
    current = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("Cell "):
            if current:
                networks.append(current)
            current = {"ssid": "", "signal": "", "channel": "", "security": "Open"}
        m = re.search(r'ESSID:"(.*)"', line)
        if m:
            current["ssid"] = m.group(1) or "<hidden>"
        m = re.search(r"Signal level=(-?\d+)", line)
        if m:
            current["signal"] = m.group(1)
        m = re.search(r"Channel:(\d+)", line)
        if m:
            current["channel"] = m.group(1)
        if "Encryption key:on" in line:
            current["security"] = "Encrypted"
    if current:
        networks.append(current)
    return networks


def print_table(networks):
    if not networks:
        print("[!] No networks found (or scan not supported on this platform/tooling).")
        return
    print(f"{'SSID':30s} {'Signal':8s} {'Chan':6s} {'Security'}")
    print("-" * 65)
    for net in networks:
        print(f"{net['ssid'][:30]:30s} {net['signal']:8s} {net['channel']:6s} {net['security']}")


def main():
    parser = argparse.ArgumentParser(description="List nearby Wi-Fi networks (passive, OS-tool based)")
    parser.add_argument("--interface", help="Wireless interface name (e.g., wlan0)")
    args = parser.parse_args()

    system = platform.system()
    if system != "Linux":
        print(f"[!] This script currently supports Linux only (detected: {system}).")
        print("    On macOS: `system_profiler SPAirPortDataType -detailLevel basic`")
        print("    On Windows: `netsh wlan show networks mode=bssid`")
        sys.exit(1)

    networks = scan_linux_nmcli(args.interface)
    if networks is None:
        print("[*] nmcli not found, trying iwlist (requires sudo)...")
        if not args.interface:
            print("[!] --interface is required for the iwlist fallback.")
            sys.exit(1)
        networks = scan_linux_iwlist(args.interface)

    print_table(networks or [])


if __name__ == "__main__":
    main()
