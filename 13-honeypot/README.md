# 13 · Setting Up a Honeypot

A simple multi-service honeypot (standard library only, no third-party deps)
that mimics SSH and HTTP banners, logs every connection attempt in JSON-lines
format, and ships a log analyzer to summarize what it caught.

## What this project is about

A honeypot is a decoy service: it looks like a real SSH/HTTP server from the
outside, but grants no real functionality — its only job is to **attract and
record** connection attempts, which is useful for:
- Learning what unsolicited scanning/probing traffic actually looks like
- Early-warning monitoring on a network you control (anything hitting the
  honeypot port is, by definition, not a legitimate user of that service)
- Understanding how real honeypot projects (e.g., Cowrie for SSH) work under
  the hood, at a much simpler scale

## How it works

- `src/honeypot.py` starts one thread-per-service listener for each
  `service:port` pair you request (`ssh` and `http` are implemented).
  - The **ssh** handler sends a realistic-looking SSH version banner, reads
    whatever the client sends next, and logs it — no real SSH protocol
    negotiation occurs, so no authentication is ever possible.
  - The **http** handler reads the request and responds with a generic
    `200 OK` + fake `Server:` header, logging the full request.
  - Every connection is logged to `logs/honeypot.log` as one JSON object per
    line: timestamp, service, source IP/port, and a preview of any data sent.
- `src/analyze_logs.py` reads that log and prints connection counts per
  service, top source IPs, and the most recent events.

## Setup

```bash
python3 --version   # 3.9+, standard library only, no pip install needed
```

## Usage

```bash
# Start honeypot services on localhost (default, safe anywhere)
python3 src/honeypot.py --services ssh:2222 http:8080

# In another terminal, "attack" your own honeypot to see it work
nc 127.0.0.1 2222
curl http://127.0.0.1:8080/

# Then summarize what was captured
python3 src/analyze_logs.py
```

Example `analyze_logs.py` output:
```
Total logged connections: 2

=== Connections per service ===
  ssh    1
  http   1

=== Top source IPs ===
  127.0.0.1        2
```

## Project structure

```
13-honeypot/
├── src/
│   ├── honeypot.py
│   └── analyze_logs.py
├── logs/                 (created at runtime)
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add a fake Telnet or FTP banner handler
- Alert (e.g., email/webhook) on first contact from a new source IP
- Compare captured payloads against known scanner signatures (e.g., Shodan/
  Censys scanner IP ranges) to distinguish mass internet scanning from
  targeted probing
- Graduate to a mature project like [Cowrie](https://github.com/cowrie/cowrie)
  for a much more complete, production-grade SSH/Telnet honeypot

## License
MIT — see `LICENSE`.
