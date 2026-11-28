# 14 · Packet Sniffing with Scapy

A live network packet sniffer built on [Scapy](https://scapy.net/), with BPF
filter support, a running per-protocol breakdown, and unique DNS query
tracking — the live-capture counterpart to project **02 · Network Packet
Analysis**, which analyzes files offline.

> ⚠️ Capturing traffic requires elevated privileges and must only be done on
> an interface/network you own or administer. See `SECURITY.md`.

## What this project is about

Packet sniffing captures traffic directly off a network interface in real
time, rather than from a saved file. This project teaches:
- How to put an interface into promiscuous/capture mode via Scapy's `sniff()`
- How Berkeley Packet Filter (BPF) expressions (`tcp port 80`, `udp port 53`)
  let you capture only what you care about, reducing noise and overhead
- How to maintain running statistics (protocol mix, DNS queries seen) as
  packets arrive, instead of a one-shot batch analysis

## How it works

`src/sniffer.py` calls `scapy.sniff()` with:
- `iface` — the interface to capture on
- `filter` — an optional BPF filter string, applied at the kernel level for
  efficiency
- `prn=handle_packet` — a callback invoked per captured packet, which prints
  a one-line summary (protocol, src/dst, ports, TCP flags) and tracks running
  counts in a `collections.Counter`
- `count` / `timeout` — optional stop conditions

On exit (Ctrl+C, or when `count`/`duration` is reached), it prints a summary:
total packets, protocol breakdown, and unique DNS names observed.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Linux also needs libpcap (`sudo apt install libpcap-dev` if not already
present) for Scapy's capture backend.

## Usage

```bash
# Safe, no special network access needed: sniff your own loopback traffic
sudo python3 src/sniffer.py --iface lo --count 20

# Watch HTTP traffic on a real interface you control
sudo python3 src/sniffer.py --iface eth0 --filter "tcp port 80" --duration 30

# Watch DNS queries leaving your machine
sudo python3 src/sniffer.py --iface eth0 --filter "udp port 53" --count 50
```

Generate some loopback traffic to try the `lo` example safely:
```bash
curl http://127.0.0.1:8080/ 2>/dev/null &
```

Example output:
```
[*] Sniffing on lo (filter='') - Ctrl+C to stop and see summary
TCP  127.0.0.1:52344 -> 127.0.0.1:8080 flags=S
TCP  127.0.0.1:8080 -> 127.0.0.1:52344 flags=SA
     DNS query: example.com.

=== Summary ===
  total      4
  ip         4
  tcp        3
  udp        1
  Unique DNS queries seen: 1
```

## Project structure

```
14-packet-sniffing-scapy/
├── src/sniffer.py
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Write captured packets to a pcap file (`wrpcap`) for later offline analysis
  with project 02
- Add alerting for unusual patterns (e.g., many SYNs with no matching ACKs,
  a possible SYN scan)
- Add protocol decoders beyond TCP/UDP/DNS (e.g., ICMP, ARP)

## License
MIT — see `LICENSE`.
