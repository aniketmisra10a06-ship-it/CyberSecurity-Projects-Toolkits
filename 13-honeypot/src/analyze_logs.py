#!/usr/bin/env python3
"""
analyze_logs.py - Summarizes honeypot.log: connection counts per service,
top source IPs, and a peek at any payloads captured.

Usage:
    python3 src/analyze_logs.py
"""
import json
from collections import Counter
from pathlib import Path

LOG_PATH = Path(__file__).parent.parent / "logs" / "honeypot.log"


def main():
    if not LOG_PATH.exists():
        print(f"No log file found at {LOG_PATH}. Run the honeypot and connect to it first.")
        return

    service_counts = Counter()
    ip_counts = Counter()
    entries = []
    with open(LOG_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            entries.append(entry)
            service_counts[entry["service"]] += 1
            ip_counts[entry["src_ip"]] += 1

    print(f"Total logged connections: {len(entries)}\n")

    print("=== Connections per service ===")
    for service, count in service_counts.most_common():
        print(f"  {service:6s} {count}")

    print("\n=== Top source IPs ===")
    for ip, count in ip_counts.most_common(10):
        print(f"  {ip:16s} {count}")

    print("\n=== Most recent 5 events ===")
    for entry in entries[-5:]:
        print(f"  {entry['timestamp']}  {entry['service']:6s} {entry['src_ip']}:{entry['src_port']}"
              f"  data={entry['data_preview']!r}")


if __name__ == "__main__":
    main()
