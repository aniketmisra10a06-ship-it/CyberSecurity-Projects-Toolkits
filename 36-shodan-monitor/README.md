# Shodan Asset Exposure Monitor

A Python CLI that monitors what [Shodan](https://www.shodan.io/) — the
"search engine for internet-connected devices" — currently shows as
exposed for **your own** IPs/domains, and alerts you when something
changes: a newly opened port, a new CVE Shodan associates with the host,
or a changed service banner.

> This tool only *reads* data Shodan has already collected through its
> own internet-wide scanning. It does not scan anything itself. See
> [SECURITY.md](SECURITY.md) for the intended, authorized use of this
> tool.

## What this project is about

Shodan continuously scans the public internet and indexes what it
finds. That means it already has a record of what *your* internet-facing
infrastructure looks like from the outside — which is exactly the view
an attacker doing reconnaissance would start from. This tool turns that
into a recurring check:

1. Look up each of your targets' current Shodan record.
2. Compare it against the last snapshot you took (stored locally).
3. Flag:
   - **New open ports** (warning) — e.g. you meant to firewall off RDP
     but a new box shipped with it open.
   - **New CVEs** Shodan associates with the host (critical) — Shodan
     tags some services with known vulnerabilities based on banner
     fingerprinting.
   - **Service/banner changes** (info) — e.g. a web server version
     changed, which can also surface unintended software changes.
   - **Closed ports** (info) — useful for confirming a remediation
     worked.
4. Optionally post an alert to a Slack/Discord/Teams-style webhook when
   changes meet a severity threshold, so you can run this on a schedule
   (cron/CI) and only get pinged when something matters.

## How it works

```
shodanmonitor/
├── client.py    # Thin REST client for Shodan's /shodan/host/{ip} and /api-info
├── state.py     # Loads/saves the last-known snapshot per target as local JSON
├── diff.py       # Compares previous vs. current snapshot -> list of Changes
├── alerting.py   # Console / JSON / webhook rendering of changes
└── cli.py        # argparse CLI: resolve -> fetch -> diff -> alert -> save state
```

- `client.snapshot_from_shodan_response()` turns Shodan's raw JSON
  response into a small `HostSnapshot` (ports, per-port product/service
  name, hostnames, org, associated CVEs).
- `state.py` persists one `HostSnapshot` per target as JSON
  (`shodan_monitor_state.json` by default), written atomically
  (write-to-temp-then-rename) so a crash mid-write can't corrupt it.
- `diff.diff_snapshots()` is pure logic with no I/O, so it's fully unit
  tested without any network access (see `tests/test_diff.py`).
- `cli.py` ties it together: resolve each target to an IP, fetch its
  current Shodan record, diff against the stored snapshot, print/alert,
  then save the new snapshot as the baseline for next time.

## Setup

### 1. Get a Shodan API key

Sign up at [shodan.io](https://www.shodan.io/) and grab your API key
from [account.shodan.io](https://account.shodan.io/). The free tier
includes a limited number of query credits per month, which is enough
for periodically checking a handful of your own assets.

### 2. Install

```bash
git clone <this-repo-url>
cd shodan-asset-exposure-monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export SHODAN_API_KEY="your-api-key-here"
```

## Usage

```bash
# Monitor a couple of your own IPs:
python3 -m shodanmonitor.cli --targets 203.0.113.10 203.0.113.11

# Monitor targets listed in a file (one per line, # comments allowed):
python3 -m shodanmonitor.cli --targets-file my_assets.txt

# Write a JSON summary and post alerts to a Slack-compatible webhook
# only for warning-or-above severity changes:
python3 -m shodanmonitor.cli --targets-file my_assets.txt \
  --json out/changes.json \
  --webhook-url https://hooks.slack.com/services/XXX/YYY/ZZZ \
  --webhook-min-severity warning

# Skip the interactive confirmation for scheduled/cron use:
python3 -m shodanmonitor.cli --targets-file my_assets.txt --yes-i-own-this
```

Example `my_assets.txt`:
```
# Production web servers
203.0.113.10
203.0.113.11
# Office VPN endpoint
vpn.example.com
```

### Running it on a schedule

Add it to cron (or a scheduled CI job) to get a recurring check:

```cron
# Check your assets every morning at 7am and alert only on real changes
0 7 * * * cd /path/to/shodan-asset-exposure-monitor && \
  SHODAN_API_KEY=xxx .venv/bin/python -m shodanmonitor.cli \
  --targets-file my_assets.txt --webhook-url https://hooks.slack.com/... \
  --yes-i-own-this >> monitor.log 2>&1
```

### Full option list

```
usage: shodan-monitor [-h] (--targets TARGETS [TARGETS ...] | --targets-file TARGETS_FILE)
                       [--api-key API_KEY] [--state-file STATE_FILE] [--json PATH]
                       [--webhook-url URL] [--webhook-min-severity {info,warning,critical}]
                       [--yes-i-own-this]
```

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

Tests use the `responses` library to mock Shodan's HTTP API and
`tmp_path` fixtures for state-file persistence — no real API key or
network access is required to run the suite.

## Legal / ethical use — read this

**Only monitor IPs/domains you own or operate.** While Shodan's data is
itself public, repeatedly and specifically querying a third party's
infrastructure without a legitimate reason raises ethical/ToS concerns
even though no scanning is performed by this tool. See
[SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
