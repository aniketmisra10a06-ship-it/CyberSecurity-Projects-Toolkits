# 17 - DNS Enumeration

A beginner-friendly, self-contained Python tool for performing standard DNS
enumeration against a target domain, built for an "ethical hacking"
learning curriculum. This is project #17: **DNS Enumeration**.

## What is DNS Enumeration, and why does it matter in recon?

DNS enumeration is the process of discovering all the DNS records and
hostnames associated with a target domain. It is one of the very first
steps in the **reconnaissance ("recon")** phase of a penetration test,
because DNS is effectively a public map of an organization's infrastructure:

- `A` / `AAAA` records reveal which IP addresses host which services.
- `MX` records reveal the mail infrastructure (useful for phishing-defense
  and mail-server attack surface assessment).
- `NS` records reveal who operates the domain's authoritative name servers.
- `TXT` records often leak information: SPF/DKIM/DMARC policies, domain
  ownership verification strings for third-party services (which can reveal
  what SaaS products an org uses), and sometimes forgotten debug data.
- `SOA` records reveal zone administration details (serial numbers, refresh
  intervals, the "hostmaster" contact).
- `CNAME` records reveal aliasing, which can expose internal naming
  conventions or third-party-hosted subdomains (a common source of
  "subdomain takeover" vulnerabilities).
- Subdomains that are not obvious from the main website (e.g. `vpn.`,
  `staging.`, `jenkins.`, `admin.`) dramatically expand the attacker's view
  of the organization's real attack surface.

Because DNS enumeration is almost entirely passive/semi-passive (you are
just asking public DNS servers questions they are designed to answer) it is
taught as one of the safest and most foundational recon skills, and it
directly feeds every later stage of a test: port scanning, service
fingerprinting, and vulnerability analysis all need a list of real
hostnames/IPs to target, and that list starts here.

## Features

- **Standard record lookups**: A, AAAA, MX, NS, TXT, SOA, CNAME
- **Zone transfer (AXFR) attempts** against every discovered authoritative
  name server, with graceful handling of the (expected, normal) refusal
- **Subdomain brute forcing** using a user-supplied wordlist (a ~70-entry
  sample list of common subdomain names is included)
- **Concurrent lookups** for brute forcing via a configurable thread pool
  (default: 20 threads) so large wordlists complete quickly without being
  needlessly abusive to the target's DNS infrastructure
- **Clean console table output**
- **Optional JSON or CSV file output** for feeding results into other tools
  or reports
- **Graceful degradation**: if `dnspython` is not installed, or if DNS
  queries fail/timeout/are blocked, the tool prints clear, friendly
  messages instead of crashing with a raw traceback
- Full `--help` text with usage examples

## How It Works Internally

### 1. Resolver flow (standard record lookups)

For each requested record type (A, AAAA, MX, NS, TXT, SOA, CNAME), the tool
uses `dnspython`'s `Resolver.resolve()` to send a query to the system's
configured recursive DNS resolver. That resolver walks the DNS hierarchy on
our behalf (root servers -> TLD servers -> the domain's authoritative name
servers) if the answer is not already cached, and returns the matching
resource records back to us. Each lookup is wrapped so that `NXDOMAIN`
(domain doesn't exist), `NoAnswer` (record type not present), and timeouts
are all reported cleanly rather than raising unhandled exceptions.

### 2. Zone transfer (AXFR) explanation

A DNS **zone transfer** (`AXFR`) is the mechanism a secondary/backup name
server uses to replicate an *entire* zone file from the primary name
server in one request. A correctly configured name server only permits
AXFR from pre-authorized secondary-server IP addresses. A **misconfigured**
one will hand over every record in the zone to anyone who asks - instantly
revealing every subdomain, internal hostname, and sometimes internal IP
ranges in one shot. This has been a known, well-documented misconfiguration
for decades, and testing for it is standard methodology in every
introductory pentesting course (and tool, e.g. `dig axfr`, `fierce`,
`dnsrecon`).

This tool takes every name server discovered in the `NS` lookup step and
attempts `dns.query.xfr()` (an AXFR request) against each one. **The normal,
expected outcome is a refusal** (most of the internet is configured
correctly) - the tool reports this as "refused/failed" rather than treating
it as an error. If a transfer *does* succeed, the tool flags the name
server as **VULNERABLE** and reports the records it obtained.

### 3. Subdomain brute-force explanation

DNS has no built-in "list every subdomain" query available to an outside
party - that's effectively what a zone transfer is, and (as above) it's
normally locked down. So instead, enumeration tools **guess**: they take a
wordlist of common subdomain names (`www`, `mail`, `vpn`, `dev`, `admin`,
...), prepend each one to the target domain, and simply ask "does this
hostname resolve to an A record?" If it does, that subdomain exists.

Because each guess is an independent, blocking network round-trip (mostly
spent *waiting* on a response, not using CPU), this is a textbook use case
for **threading**: the tool uses a `concurrent.futures.ThreadPoolExecutor`
to run many lookups in parallel (default: 20 worker threads, configurable
with `--threads`), turning what would be a slow serial scan into a fast
parallel one, while still remaining a reasonable, rate-limited load on the
target's DNS infrastructure.

## Prerequisites

- Python 3.8+
- `dnspython` (listed in `requirements.txt`)
- Outbound network/DNS access to the target's DNS infrastructure (not
  needed just to read `--help`)

## Setup

```bash
cd 17-dns-enumeration
python3 -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

If `dnspython` is missing, the tool itself will print these same
instructions instead of crashing.

## Usage

```
python3 dns_enum.py --help
```

```
usage: dns_enum.py [-h] [--wordlist WORDLIST] [--threads THREADS]
                    [--timeout TIMEOUT] [--no-zone-transfer] [--output OUTPUT]
                    [--format {json,csv}]
                    [domain]

DNS Enumeration tool for ethical hacking education. Performs standard record
lookups, zone transfer attempts, and wordlist-based subdomain brute forcing
against a target domain.

positional arguments:
  domain               Target domain to enumerate (default: example.com -
                        IANA reserved test domain)

options:
  -h, --help            show this help message and exit
  --wordlist WORDLIST   Path to a subdomain wordlist file (one name per
                        line). If omitted, subdomain brute forcing is
                        skipped. Sample: wordlists/subdomains_small.txt
  --threads THREADS     Number of concurrent threads for subdomain brute
                        forcing (default: 20). Keep this reasonable to avoid
                        hammering the target's DNS infrastructure.
  --timeout TIMEOUT     Per-query timeout in seconds (default: 3.0)
  --no-zone-transfer    Skip zone transfer (AXFR) attempts entirely.
  --output OUTPUT       File path to write results to (combine with
                        --format).
  --format {json,csv}   Output file format when --output is given (default:
                        json).
```

### Basic lookup (uses the default, IANA-reserved `example.com`)

```bash
python3 dns_enum.py example.com
```

### Full run against an authorized target, with subdomain brute forcing and JSON output

```bash
python3 dns_enum.py example.org \
    --wordlist wordlists/subdomains_small.txt \
    --threads 30 \
    --output results.json \
    --format json
```

### Sample output (illustrative - a live, reachable domain with normal DNS behavior)

```
======================================================================
 DNS Enumeration Report for: example.org
 Generated: 2026-11-22 10:15:03
======================================================================

[+] DNS Records
----------------------------------------------------------------------
  A        93.184.216.34
  AAAA     2606:2800:21f:cb07:6820:80da:af6b:8b2c
  MX       (no records found)
  NS       a.iana-servers.net
  NS       b.iana-servers.net
  TXT      "v=spf1 -all"
  SOA      a.iana-servers.net. noc.dns.icann.org. 2024010101 7200 3600 1209600 3600
  CNAME    (no records found)
----------------------------------------------------------------------

[+] Zone Transfer (AXFR) Attempts
----------------------------------------------------------------------
  a.iana-servers.net            refused/failed - transfer refused/failed (...)
  b.iana-servers.net            refused/failed - transfer refused/failed (...)
----------------------------------------------------------------------

[+] Starting subdomain brute force using 'wordlists/subdomains_small.txt' with 30 threads...
[*] Brute forcing subdomains... 72/72 checked, 2 found

[+] Subdomain Brute Force Results
----------------------------------------------------------------------
  www.example.org                     93.184.216.34
  mail.example.org                     93.184.216.35
----------------------------------------------------------------------

[+] Results written to results.json (JSON format)

[+] Done.
```

> Note on testing environment: this project was tested in a sandboxed
> development environment where outbound DNS traffic is blocked by network
> policy. In that environment, every query (even basic `socket.gethostbyname`
> calls) comes back as `NXDOMAIN`, and the tool handled this gracefully -
> printing a clear `<NXDOMAIN: domain does not exist>` marker for every
> record type and `(no name servers to test)` for zone transfers, with no
> crashes or unhandled tracebacks. `--help` was also verified. When run with
> real network/DNS access (e.g. on a normal workstation or VM), the tool
> will return real records as shown in the sample output above.

## Project Structure

```
17-dns-enumeration/
├── dns_enum.py                      # Main CLI tool
├── wordlists/
│   └── subdomains_small.txt         # Sample subdomain wordlist (~70 entries)
├── requirements.txt                 # Python dependencies (dnspython)
├── README.md                        # This file
├── SECURITY.md                      # Responsible-use & vulnerability reporting
├── LICENSE                          # MIT License
└── .gitignore
```

## Legal & Ethical Use

**Only run this tool against domains you own or for which you have
explicit, documented authorization to test** (e.g. a signed penetration
test scope/rules-of-engagement document, or a domain you personally
registered for a lab/CTF).

- **Zone transfer attempts** are a well-known recon technique, but they are
  also easily logged, and repeated AXFR attempts against servers you don't
  own can look identical to an actual attack from the target's point of
  view.
- **Subdomain brute forcing** generates a burst of DNS queries that can be
  noisy, trigger security monitoring/alerting, and in some configurations
  place unwanted load on the target's DNS infrastructure.
- Running either technique against infrastructure you are not authorized to
  test may violate the target's Terms of Service / Acceptable Use Policy,
  and may violate computer-crime law in your jurisdiction (e.g. the
  U.S. Computer Fraud and Abuse Act, the UK Computer Misuse Act, and
  equivalents elsewhere) - even if no data is "stolen" and no system is
  "broken into."
- This project defaults to `example.com` / `example.org`, which are
  IANA-reserved specifically for documentation and testing use and are
  always safe to query.

Use this tool only for authorized security testing, CTFs, your own lab
environments, or education.

## Security Considerations

- This tool only performs **read-only DNS queries**. It does not exploit
  anything, does not modify any remote system, and does not attempt to
  gain unauthorized access.
- A successful zone transfer is a finding to *report*, not something to
  exploit further with this tool.
- Be mindful of `--threads`: very high thread counts against a single
  target can resemble a denial-of-service attempt. See `SECURITY.md` for
  more on this.
- Treat any JSON/CSV output file as sensitive - it may contain internal
  hostnames, IP ranges, or (in the rare case of a successful zone
  transfer) an entire zone's worth of DNS records.

## License

Released under the [MIT License](LICENSE).
