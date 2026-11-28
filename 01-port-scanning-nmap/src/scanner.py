#!/usr/bin/env python3
"""
scanner.py - A beginner-friendly port scanner wrapper around Nmap.

This project is for learning how network reconnaissance works. It only
scans targets you own or are explicitly authorized to test.

Usage:
    python3 scanner.py --target 192.168.1.10 --ports 1-1024
    python3 scanner.py --target 127.0.0.1 --ports 22,80,443 --service-detect
    python3 scanner.py --target scanme.nmap.org --ports 1-100 --i-have-permission

Notes:
    - scanme.nmap.org is a host Nmap's maintainers explicitly set up for
      people to practice scanning against. Any other target must be something
      you own or have written authorization to test.
    - Requires the `nmap` binary installed and on PATH, and the `python-nmap`
      pip package (see requirements.txt). Falls back to a pure-socket scanner
      if python-nmap/nmap is unavailable.
"""
import argparse
import ipaddress
import socket
import sys
from datetime import datetime

AUTHORIZED_DEMO_HOSTS = {"scanme.nmap.org", "127.0.0.1", "localhost"}


def is_private_or_demo(target: str) -> bool:
    """Best-effort guardrail: warn (not block) if the target looks like it
    might be a public, third-party host the user hasn't confirmed ownership of."""
    if target in AUTHORIZED_DEMO_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(target))
        return ip.is_private or ip.is_loopback
    except Exception:
        return False


def confirm_authorization(target: str, assume_yes: bool) -> bool:
    if is_private_or_demo(target) or assume_yes:
        return True
    print(f"[!] '{target}' does not look like a private/lab address or the public")
    print("    Nmap practice host (scanme.nmap.org).")
    answer = input(
        "    Do you own this system or have explicit written authorization to "
        "scan it? [yes/NO]: "
    ).strip().lower()
    return answer == "yes"


def socket_fallback_scan(target: str, ports: list[int], timeout: float = 0.5):
    print(f"[*] Using pure-Python TCP connect scan fallback on {target}")
    open_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)
                print(f"    [+] Port {port:>5} OPEN")
    return open_ports


def nmap_scan(target: str, port_range: str, service_detect: bool):
    try:
        import nmap  # python-nmap
    except ImportError:
        print("[!] python-nmap not installed; falling back to socket scan.")
        ports = parse_port_range(port_range)
        return socket_fallback_scan(target, ports)

    scanner = nmap.PortScanner()
    args = "-sV" if service_detect else "-sT"
    print(f"[*] Running: nmap {args} -p {port_range} {target}")
    scanner.scan(target, port_range, arguments=args)

    results = []
    for host in scanner.all_hosts():
        print(f"\nHost: {host} ({scanner[host].hostname()})")
        print(f"State: {scanner[host].state()}")
        for proto in scanner[host].all_protocols():
            ports = sorted(scanner[host][proto].keys())
            for port in ports:
                info = scanner[host][proto][port]
                line = f"  {port}/{proto}\t{info['state']}"
                if service_detect:
                    line += f"\t{info.get('name', '')} {info.get('version', '')}".rstrip()
                print(line)
                results.append((port, proto, info["state"]))
    return results


def parse_port_range(port_range: str) -> list[int]:
    ports = set()
    for chunk in port_range.split(","):
        if "-" in chunk:
            start, end = chunk.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    return sorted(ports)


def main():
    parser = argparse.ArgumentParser(description="Educational Nmap-based port scanner")
    parser.add_argument("--target", required=True, help="IP or hostname to scan")
    parser.add_argument("--ports", default="1-1024", help="Port or range, e.g. 1-1024 or 22,80,443")
    parser.add_argument("--service-detect", action="store_true", help="Attempt service/version detection (-sV)")
    parser.add_argument("--i-have-permission", action="store_true",
                         help="Skip the interactive authorization prompt (you still must have real authorization)")
    args = parser.parse_args()

    if not confirm_authorization(args.target, args.i_have_permission):
        print("[-] Authorization not confirmed. Exiting without scanning.")
        sys.exit(1)

    start = datetime.now()
    print(f"[*] Scan started at {start.isoformat(timespec='seconds')}")
    nmap_scan(args.target, args.ports, args.service_detect)
    print(f"[*] Scan finished in {(datetime.now() - start).total_seconds():.2f}s")


if __name__ == "__main__":
    main()
