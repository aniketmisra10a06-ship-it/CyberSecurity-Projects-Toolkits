# OpenVAS / GVM Scan Automation

A Python CLI and library that automates scheduling, polling, and
reporting of vulnerability scans run by your own
[Greenbone Vulnerability Management (GVM) / OpenVAS](https://www.greenbone.net/en/community-edition/)
installation, using the official
[`python-gvm`](https://github.com/greenbone/python-gvm) library and the
GMP (Greenbone Management Protocol).

> ⚠️ This tool schedules **real, active vulnerability scans** on your own
> GVM instance. It does not include or reimplement any scan engine —
> OpenVAS/gvmd does all vulnerability detection. See
> [SECURITY.md](SECURITY.md).

## What this project is about

Running scans by hand through the GVM web UI (Greenbone Security
Assistant) doesn't scale for recurring, scripted, or CI-driven security
checks of your own infrastructure. This tool automates the standard GMP
workflow:

1. Resolve a scan config (e.g. `"Full and fast"`) and scanner
   (`"OpenVAS Default"`) by name.
2. Create a **target** from the hosts you specify.
3. Create and **start a task**.
4. **Poll** the task until it finishes (`Done`, `Stopped`, or an error
   state).
5. Pull the resulting **report**, parse its findings, and render a
   sorted console summary plus JSON/HTML reports.

## How it works

```
gvmautomate/
├── connection.py   # gmp_session(): connects + authenticates via python-gvm
├── automation.py   # create_target / create_and_start_task / wait_for_task / get_report_xml
├── results.py      # Parses GMP report XML into Finding objects; JSON/console/HTML rendering
└── cli.py          # argparse CLI, authorization gate, end-to-end orchestration
```

- `connection.gmp_session()` wraps `python-gvm`'s own
  `with Gmp(connection=..., transform=...) as gmp:` pattern, supporting
  either a local Unix socket (`/run/gvmd/gvmd.sock`, the common default
  for a local install) or a TLS host:port connection for a remote/
  containerized `gvmd`.
- `automation.py` functions all take an already-authenticated `gmp`
  object as their first argument (dependency injection), which is what
  makes the whole thing unit-testable without a real GVM server — see
  `tests/test_automation.py`, which feeds in hand-built XML responses.
- `results.parse_results()` walks the GMP report XML's
  `report/results/result` elements into typed `Finding` objects (name,
  CVSS severity, threat level, host, port, description), sorted by
  severity.

## Setup

### 1. A running GVM/OpenVAS instance you control

The easiest way to get one locally is Greenbone's official Docker
Compose setup:

```bash
# See https://greenbone.github.io/docs/latest/22.4/container/ for the current compose file.
docker compose up -d
```

Create a GVM user if you haven't already (the above setup typically
creates an `admin` user with a generated password printed to the logs).

### 2. Install this tool

```bash
git clone <this-repo-url>
cd openvas-gvm-automation
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

`python-gvm` is pinned to the `24.x` line in `requirements.txt`, which
exposes the well-documented, stable GMP method names used in this
project (`create_target`, `create_task`, `start_task`, `get_report`,
etc.). Newer `python-gvm` releases have restructured their internals; if
you upgrade, check the
[python-gvm changelog](https://github.com/greenbone/python-gvm/blob/main/CHANGELOG.md)
for any method signature changes.

## Usage

```bash
# Scan a single host on your own network via a local Unix socket:
python3 -m gvmautomate.cli 192.168.1.50 \
  --username admin --json out/report.json --html out/report.html

# Scan multiple hosts, connecting over TLS to a remote/containerized gvmd:
python3 -m gvmautomate.cli 192.168.1.50 192.168.1.51 \
  --username admin --host gvm.internal.example --port 9390 \
  --json out/report.json

# Use a different scan config/scanner, skip the interactive prompt for CI:
python3 -m gvmautomate.cli 10.0.0.0/28 \
  --username admin --scan-config "Discovery" --yes-i-own-this
```

You'll be prompted securely for the password (`getpass`) unless you pass
`--password` (not recommended on shared machines — prefer the prompt or
an environment-variable-based secret manager in CI).

### Full option list

```
usage: gvm-automate [-h] --username USERNAME [--password PASSWORD]
                     [--socket SOCKET] [--host HOST] [--port PORT]
                     [--scan-config SCAN_CONFIG] [--scanner SCANNER]
                     [--poll-interval POLL_INTERVAL] [--json PATH] [--html PATH]
                     [--yes-i-own-this] [--name NAME]
                     hosts [hosts ...]
```

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

Tests build small, hand-crafted GMP XML responses with `lxml.etree` and
feed them to `automation.py` functions via a `unittest.mock.MagicMock`
GMP client — no real GVM server is needed to run the suite.

## Legal / ethical use — read this

**Only scan systems you own, or for which you have explicit, documented
authorization to test.** Active vulnerability scanning sends real probe
traffic and, on fragile or embedded devices, can occasionally cause
instability. See [SECURITY.md](SECURITY.md) for the full policy.

## License

MIT — see [LICENSE](LICENSE).
