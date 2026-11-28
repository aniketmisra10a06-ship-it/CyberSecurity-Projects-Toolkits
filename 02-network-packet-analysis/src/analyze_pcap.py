#!/usr/bin/env python3
"""
analyze_pcap.py - Offline network packet analysis using Scapy.

Reads a .pcap/.pcapng file (e.g., captured with Wireshark or tcpdump on your
own network) and prints a protocol breakdown, top talkers, and DNS queries.

Usage:
    python3 src/analyze_pcap.py --pcap sample_captures/demo.pcap
    python3 src/analyze_pcap.py --pcap sample_captures/demo.pcap --top 10
"""
import argparse
from collections import Counter

from scapy.all import rdpcap
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNSQR


def analyze(pcap_path: str, top_n: int):
    packets = rdpcap(pcap_path)
    print(f"[*] Loaded {len(packets)} packets from {pcap_path}\n")

    proto_counter = Counter()
    talkers = Counter()
    dns_queries = []
    tcp_ports = Counter()
    total_bytes = 0

    for pkt in packets:
        total_bytes += len(pkt)
        if IP in pkt:
            talkers[pkt[IP].src] += 1
            if TCP in pkt:
                proto_counter["TCP"] += 1
                tcp_ports[pkt[TCP].dport] += 1
            elif UDP in pkt:
                proto_counter["UDP"] += 1
            else:
                proto_counter["Other IP"] += 1
        else:
            proto_counter["Non-IP"] += 1

        if pkt.haslayer(DNSQR):
            try:
                dns_queries.append(pkt[DNSQR].qname.decode(errors="ignore"))
            except Exception:
                pass

    print("=== Protocol breakdown ===")
    for proto, count in proto_counter.most_common():
        print(f"  {proto:10s} {count}")

    print(f"\n=== Top {top_n} talkers (by source IP) ===")
    for ip, count in talkers.most_common(top_n):
        print(f"  {ip:16s} {count} packets")

    print(f"\n=== Top {top_n} destination TCP ports ===")
    for port, count in tcp_ports.most_common(top_n):
        print(f"  {port:6d} {count} packets")

    if dns_queries:
        print(f"\n=== DNS queries observed ({len(dns_queries)}) ===")
        for q in sorted(set(dns_queries))[:top_n]:
            print(f"  {q}")

    print(f"\n[*] Total capture size: {total_bytes} bytes across {len(packets)} packets")


def main():
    parser = argparse.ArgumentParser(description="Offline pcap analyzer (educational)")
    parser.add_argument("--pcap", required=True, help="Path to a .pcap/.pcapng file")
    parser.add_argument("--top", type=int, default=5, help="How many top entries to show per section")
    args = parser.parse_args()
    analyze(args.pcap, args.top)


if __name__ == "__main__":
    main()
