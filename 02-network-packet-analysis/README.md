# 02 · Network Packet Analysis

An offline packet analysis tool built on [Scapy](https://scapy.net/). Reads a
`.pcap`/`.pcapng` capture file and reports a protocol breakdown, top talkers,
busiest destination ports, and observed DNS queries.

> This project analyzes **capture files you already have** (e.g., from
> Wireshark/tcpdump on your own network). It does not itself sniff live
> traffic — see project **14 · Packet Sniffing with Scapy** for that.

## What this project is about

Packet analysis is core to network troubleshooting, intrusion detection, and
understanding how protocols behave on the wire. This project teaches:
- The structure of a pcap file and how to load it programmatically
- How to walk Scapy's layered packet objects (`IP`, `TCP`, `UDP`, `DNS`)
- Basic traffic statistics analysts look at first: protocol mix, top talkers,
  hot ports, DNS activity

## How it works

- `src/make_sample_capture.py` builds a small **synthetic** pcap (fake, in-memory
  packets — no real network access) so you have something to analyze immediately.
- `src/analyze_pcap.py` loads a pcap with `rdpcap()`, then iterates every
  packet, tallying:
  - Protocol counts (TCP/UDP/Other/Non-IP)
  - Packets per source IP ("top talkers")
  - Packets per destination TCP port
  - Any DNS query names seen (`DNSQR` layer)

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# 1. Generate a synthetic sample capture
python3 src/make_sample_capture.py --out sample_captures/demo.pcap

# 2. Analyze it
python3 src/analyze_pcap.py --pcap sample_captures/demo.pcap --top 5
```

To analyze a **real** capture instead, point `--pcap` at any `.pcap`/`.pcapng`
file you captured from a network you own (e.g., `tcpdump -w mine.pcap` on your
own router, or a Wireshark export).

Example output:
```
[*] Loaded 9 packets from sample_captures/demo.pcap

=== Protocol breakdown ===
  TCP        5
  UDP        4

=== Top 5 talkers (by source IP) ===
  192.168.1.50     6 packets
  192.168.1.60     3 packets

=== DNS queries observed (1) ===
  example.com.
```

## Project structure

```
02-network-packet-analysis/
├── src/
│   ├── analyze_pcap.py
│   └── make_sample_capture.py
├── sample_captures/
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add HTTP payload extraction for cleartext captures
- Plot traffic volume over time with matplotlib
- Flag unusually large numbers of SYN packets without matching ACKs (possible
  scan indicator)

## License
MIT — see `LICENSE`.
