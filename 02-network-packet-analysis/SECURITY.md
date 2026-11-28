# Security Policy

## Purpose and intended use

This tool performs **offline** analysis of pcap files you already possess.
It is intended for:
- Learning packet/protocol analysis
- Reviewing captures taken from your own network/devices, or from a lab
  environment, with authorization

## ⚠️ Handling capture files responsibly

Pcap files can contain sensitive data: cleartext credentials, personal
information, internal hostnames, or proprietary traffic.

- Do not capture traffic on networks you do not own or do not have explicit
  permission to monitor — in many jurisdictions this implicates wiretapping /
  interception laws, separate from the analysis itself.
- Treat any `.pcap`/`.pcapng` file as sensitive: this repo's `.gitignore`
  excludes `*.pcap`/`*.pcapng` by default so you don't accidentally commit
  real captures. Keep synthetic/demo captures in `sample_captures/` only.
- Redact or discard captures containing real credentials or personal data
  before sharing them with anyone (e.g., when filing a bug report).

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

Scapy parses untrusted, attacker-controllable byte streams (the pcap file and
the packets inside it). Malformed or adversarial pcap files could in theory
trigger bugs in Scapy or this script.

If you find such an issue:
- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: network-packet-analysis`.

Include a minimal reproducing pcap (synthetic, not a real capture) and the
observed behavior.

## Known limitations

- No input size limits — extremely large pcap files will be loaded fully into
  memory by `rdpcap()`. For large files, consider Scapy's `PcapReader` for
  streaming instead.
- DNS/TCP/UDP parsing assumes well-formed packets; it does not defend against
  maliciously crafted pcaps beyond what Scapy itself handles.
