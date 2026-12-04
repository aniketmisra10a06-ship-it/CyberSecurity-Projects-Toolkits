# Network Log Intrusion Analyzer

A pure-Python, read-only blue-team tool that parses logs you already
have (web server access logs, Linux SSH authentication logs, firewall
logs) and flags suspicious patterns — brute-force login attempts, SQL
injection / XSS / path-traversal payloads in request paths, and
scanning-style bursts of errors or firewall denies.

> This tool never makes a network connection and never requires
> authorization confirmation — it only reads local files you point it
> at. See [SECURITY.md](SECURITY.md) for its intended use and
> limitations.

## What this project is about

Security teams generate huge volumes of logs and need a fast first pass
to triage them before a human (or a SIEM) digs in properly. This tool
gives you that first pass for three common log sources, entirely
offline:

1. **Apache/Nginx combined access logs** — flags request paths that
   look like SQL injection, XSS, or path-traversal payloads (after
   URL-decoding), and source IPs generating unusually many 4xx
   responses (a classic signature of directory/endpoint scanning tools
   like `dirb`, `ffuf`, `nikto`).
2. **Linux SSH auth logs** (`/var/log/auth.log` / `journalctl -u ssh`)
   — flags source IPs with a burst of failed logins within a short
   window (brute-force heuristic).
3. **Generic firewall CSV logs** — flags source IPs generating many
   DENY/DROP/REJECT events across different destination ports (a
   classic port-scan signature).

All detectors are simple, explainable, and produce **heuristic leads**,
not confirmed incidents — they're designed to point a human at the
right 20 lines in a 2-million-line log file, not to replace judgment.

## How it works

```
loganalyzer/
├── parsers.py      # Turns raw log lines into typed LogEvent records
├── detectors.py     # Pattern/threshold rules that flag suspicious LogEvents
├── report.py        # Console / JSON / HTML report rendering
└── cli.py           # argparse CLI tying parsing -> detection -> reporting together
```

- `parsers.parse_combined_log()` / `parse_ssh_auth_log()` /
  `parse_firewall_csv()` turn raw lines into `LogEvent` objects
  (timestamp, source IP, event type, status, raw line, format-specific
  `extra` fields). Lines that don't match the expected format are
  skipped rather than raising, since real logs are messy; use
  `--show-unparsed` to see what didn't match.
- `detectors.py` contains independent, composable rule functions:
  - `detect_sqli_patterns` / `detect_xss_patterns` / `detect_path_traversal`
    — regex matching against the **URL-decoded** request path (so
    `%3Cscript%3E` is caught the same as a literal `<script>`).
  - `detect_ssh_brute_force` — flags an IP once it accumulates
    `--ssh-brute-threshold` (default 5) failed logins inside any
    sliding 5-minute window.
  - `detect_http_error_spike` — flags an IP once it generates
    `--http-error-threshold` (default 20) 4xx responses.
  - `detect_firewall_deny_spike` — flags an IP once it generates
    `--firewall-deny-threshold` (default 15) denied connections across
    distinct ports.
- `report.py` renders a sorted (highest severity first) console summary,
  plus optional JSON and a dark-mode HTML report.

## Setup

```bash
git clone <this-repo-url>
cd network-log-intrusion-analyzer
python3 -m venv .venv && source .venv/bin/activate   # optional but recommended
pip install -r requirements.txt   # only needed for running tests (pytest)
```

No third-party packages are required to *run* the analyzer — only the
Python standard library (`re`, `csv`, `datetime`, `argparse`) is used.

## Usage

Three ready-to-try sample logs are included in `sample_logs/` so you can
see it work immediately:

```bash
# Apache/Nginx combined access log (SQLi/XSS/traversal + scanning detection):
python3 -m loganalyzer.cli sample_logs/access_combined.log --format combined

# Linux SSH auth log (brute-force detection):
python3 -m loganalyzer.cli sample_logs/auth.log --format ssh

# Generic firewall CSV log (port-scan detection):
python3 -m loganalyzer.cli sample_logs/firewall.csv --format firewall-csv

# Write JSON + HTML reports, tune thresholds, see what didn't parse:
python3 -m loganalyzer.cli /var/log/auth.log --format ssh \
  --ssh-brute-threshold 8 --json out/report.json --html out/report.html --show-unparsed
```

### Full option list

```
usage: log-analyzer [-h] --format {combined,ssh,firewall-csv}
                     [--ssh-brute-threshold N] [--http-error-threshold N]
                     [--firewall-deny-threshold N] [--json PATH] [--html PATH]
                     [--show-unparsed]
                     logfile

--format                      Required: which parser to use.
--ssh-brute-threshold N       Failed SSH logins in 5 min to flag (default 5)
--http-error-threshold N      4xx responses from one IP to flag (default 20)
--firewall-deny-threshold N   Firewall denies from one IP to flag (default 15)
--json PATH                   Write a JSON report
--html PATH                   Write an HTML report
--show-unparsed               Print lines that didn't match the expected format
```

### Expected firewall CSV format

```
timestamp,src_ip,dst_ip,dst_port,action
2023-10-10T14:00:00,203.0.113.200,10.0.0.5,22,DENY
```

`action` is typically one of `ALLOW`, `DENY`, `DROP`, `REJECT`. Export
this from your firewall/router's own logging (most enterprise firewalls,
pfSense, and cloud security-group flow logs can be converted to this
shape with a small script).

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

The test suite uses small, hand-built log lines and `LogEvent` objects —
no external files or network access required.

## Extending it

- Add more log formats (e.g. Windows Event Log exports, cloud WAF logs,
  Suricata/Zeek `eve.json`) by writing a new `parse_*` function that
  returns `LogEvent` objects — the detectors work on any `LogEvent` list
  regardless of source format.
- Add a geolocation/ASN lookup (e.g. via MaxMind GeoLite2) to enrich
  findings with "this IP is from an unexpected country" context.
- Feed `report.write_json()` output into a SIEM, Slack webhook, or
  ticketing system for alerting.
- Add an allowlist of known-good IPs/CIDRs (internal scanners, your own
  VPN range) to reduce false positives from authorized security testing
  traffic.

## License

MIT — see [LICENSE](LICENSE).
