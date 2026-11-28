# 10 · Information Gathering with Recon-ng

A set of resource scripts and a thin Python wrapper for driving
[Recon-ng](https://github.com/lanmaster53/recon-ng), the open-source web
reconnaissance framework, to perform **passive** OSINT (open-source
intelligence) gathering against a domain you specify.

## What this project is about

Information gathering ("recon") is the first phase of any security
assessment: discovering subdomains, associated hosts, public contact/WHOIS
records, and other publicly available information about a target domain —
*without* actively touching the target's systems (no scanning, no exploitation).
This matters for:
- Attack-surface discovery on **your own** organization (what's publicly
  knowable about us?)
- The reconnaissance phase of an authorized penetration test
- Learning how OSINT frameworks structure data (workspaces, modules, a local
  results database)

## How it works

Recon-ng organizes work into **workspaces** containing results from
**modules** (small Python plugins, e.g., `recon/domains-hosts/hackertarget`
for subdomain discovery via a public API, `recon/domains-contacts/whois_pocs`
for WHOIS contacts) you load and run against a `SOURCE` (your target domain).

- `resource_scripts/passive_recon.rc` — a Recon-ng resource script (a batch of
  CLI commands) that creates a workspace, runs a couple of passive modules
  against a domain, and exports a CSV report.
- `src/run_recon.py` — generates the same kind of resource script
  dynamically for a `--domain` you pass on the command line, and invokes the
  real `recon-ng` binary with it (this project doesn't reimplement Recon-ng;
  it automates the official tool).

## Setup

```bash
# Install Recon-ng (not bundled here - it's a separate, actively maintained
# open-source project)
git clone https://github.com/lanmaster53/recon-ng.git
cd recon-ng && pip install -r REQUIREMENTS
python3 recon-ng   # first run installs marketplace modules
```

Then from this project's directory:
```bash
python3 --version   # wrapper script uses stdlib only
```

## Usage

**Option A — edit and run the resource script directly:**
```bash
# Edit resource_scripts/passive_recon.rc, replacing example.com with your domain
recon-ng -r resource_scripts/passive_recon.rc
```

**Option B — use the Python wrapper:**
```bash
python3 src/run_recon.py --domain example.com --i-have-permission
```

Only ever point either of these at a domain you **own** or have **explicit
written authorization** to research (see `SECURITY.md`).

## Project structure

```
10-recon-ng-osint/
├── src/run_recon.py
├── resource_scripts/passive_recon.rc
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add more passive modules (certificate transparency logs, Shodan lookups
  with your own API key, etc.)
- Parse the CSV report into a simple HTML summary
- Compare results across repeated runs to track an organization's changing
  public footprint over time

## License
MIT — see `LICENSE`.
