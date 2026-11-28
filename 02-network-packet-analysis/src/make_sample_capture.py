#!/usr/bin/env python3
"""
make_sample_capture.py - Generates a small synthetic .pcap file so you can
try analyze_pcap.py without needing to capture real traffic first.

This does NOT sniff any live network traffic; it builds fake packets
in-memory and writes them to disk.

Usage:
    python3 src/make_sample_capture.py --out sample_captures/demo.pcap
"""
import argparse

from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR


def build_packets():
    pkts = []
    # Fake HTTP-ish TCP traffic
    for i in range(5):
        pkts.append(IP(src="192.168.1.50", dst="93.184.216.34") /
                    TCP(sport=40000 + i, dport=443))
    # Fake DNS query
    pkts.append(IP(src="192.168.1.50", dst="192.168.1.1") /
                UDP(sport=53000, dport=53) /
                DNS(rd=1, qd=DNSQR(qname="example.com")))
    # Fake internal UDP chatter
    for i in range(3):
        pkts.append(IP(src="192.168.1.60", dst="192.168.1.255") /
                    UDP(sport=5353, dport=5353))
    return pkts


def main():
    parser = argparse.ArgumentParser(description="Build a synthetic demo pcap")
    parser.add_argument("--out", default="sample_captures/demo.pcap")
    args = parser.parse_args()
    pkts = build_packets()
    wrpcap(args.out, pkts)
    print(f"[*] Wrote {len(pkts)} synthetic packets to {args.out}")


if __name__ == "__main__":
    main()
