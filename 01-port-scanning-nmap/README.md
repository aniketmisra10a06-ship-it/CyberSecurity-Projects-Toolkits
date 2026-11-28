# 01 · Port Scanning with Nmap

A beginner project that teaches TCP port scanning fundamentals using
[Nmap](https://nmap.org/) via the `python-nmap` library, with a pure-Python
socket-based fallback so it still runs if Nmap isn't installed.

> ⚠️ **Scope & legality**: Only scan hosts you own, hosts on your own lab
> network, or `scanme.nmap.org` (a host the Nmap project set up specifically
> for practice scans). See `SECURITY.md` for full details. Port scanning
> systems without authorization is illegal in many jurisdictions.

## What this project is about

Port scanning is the process of probing a host's TCP/UDP ports to discover
which services are listening. It's one of the first steps in both offensive
security assessments (reconnaissance) and defensive security (asset
inventory — "what's actually open on my own servers?").

This project shows:
- How a TCP connect scan works at the socket level
- How to drive Nmap programmatically from Python
- How service/version detection (`-sV`) differs from a plain open/closed scan
- A basic authorization guardrail pattern you should build into any scanning tool

## How it works

`src/scanner.py`:
1. Parses `--target` and `--ports`.
2. Runs a lightweight check: is the target a private/loopback address or the
   designated public practice host? If not, it interactively asks you to
   confirm you have authorization before proceeding (`--i-have-permission`
   skips the prompt for scripted use — you must still actually have permission).
3. If `python-nmap` and the `nmap` binary are available, it runs Nmap with
   `-sT` (TCP connect scan) or `-sV` (service/version detection) and prints
   each host's open ports and (optionally) service banners.
4. If Nmap isn't available, it falls back to a simple Python
   `socket.connect_ex()` loop over the requested ports.

## Setup

```bash
# 1. Install Nmap (optional but recommended)
sudo apt install nmap        # Debian/Ubuntu
brew install nmap            # macOS

# 2. Create a virtual environment and install Python deps
python3 -m venv venv
source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
# Scan your own loopback interface, ports 1-1024
python3 src/scanner.py --target 127.0.0.1 --ports 1-1024

# Scan a device on your own LAN with service detection
python3 src/scanner.py --target 192.168.1.10 --ports 1-1024 --service-detect

# Practice against the official public test target
python3 src/scanner.py --target scanme.nmap.org --ports 1-100
```

Example output:
```
[*] Scan started at 2026-11-21T10:00:00
[*] Running: nmap -sT -p 1-100 127.0.0.1
Host: 127.0.0.1 (localhost)
State: up
  22/tcp	open
  80/tcp	open
[*] Scan finished in 1.84s
```

## Project structure

```
01-port-scanning-nmap/
├── src/scanner.py      # Main scanner
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add UDP scanning (`-sU`)
- Add OS fingerprinting (`-O`, requires root)
- Export results to JSON/CSV
- Add a `--rate-limit` flag to throttle the socket fallback scan

## License
MIT — see `LICENSE`.
