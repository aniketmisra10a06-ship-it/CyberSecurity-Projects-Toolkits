# OWASP ZAP Automation Wrapper

A Python CLI and library that automates driving [OWASP ZAP](https://www.zaproxy.org/)
(Zed Attack Proxy) — the industry-standard, free, open-source web
application security scanner — against a target you control, via ZAP's
own local REST API. It does not reimplement any scanning logic itself;
it orchestrates ZAP (spider → passive scan → optional active scan) and
produces clean JSON/HTML reports.

> ⚠️ `--mode full` performs an **active scan**, which is intrusive (it
> sends real attack payloads to the target). Only use it against
> applications you own or are explicitly authorized to test. See
> [SECURITY.md](SECURITY.md).

## What this project is about

ZAP is a mature, well-documented tool, but driving it by hand through its
UI for repeatable scans (e.g. in CI, or across a list of your own
staging apps) is tedious. This wrapper gives you:

- A **baseline mode**: spider the site, let ZAP's passive scanner analyze
  traffic as it crawls — completely non-intrusive, safe to run often.
- A **full mode**: baseline, then an **active scan** that sends crafted
  test payloads (SQLi, XSS, etc.) to actually probe for vulnerabilities —
  intrusive, gated behind an explicit confirmation.
- Clean **JSON** and **HTML** reports, sorted by risk, in addition to
  ZAP's own built-in reporting.
- The same authorization-confirmation pattern used across this project
  set, so scans don't happen by accident.

## How it works

```
zapautomate/
├── zap_client.py   # Thin REST client for ZAP's JSON API (spider, pscan, ascan, alerts)
├── scanner.py      # run_baseline() / run_full_scan() orchestration
├── report.py       # JSON / console / HTML report rendering
└── cli.py          # argparse CLI, authorization gate, ZAP connectivity check
```

1. `cli.py` connects to your running ZAP instance and checks it's
   reachable (`/JSON/core/view/version/`).
2. It requires an explicit typed authorization confirmation before
   scanning (stronger wording for `--mode full`, since it's intrusive).
3. `scanner.run_baseline()`:
   - Starts ZAP's spider against the target and polls
     `/JSON/spider/view/status/` until it reaches 100%.
   - Waits for ZAP's passive scanner to finish analyzing everything the
     spider collected (`/JSON/pscan/view/recordsToScan/` reaches 0).
   - Pulls alerts via `/JSON/core/view/alerts/`.
4. `scanner.run_full_scan()` does all of the above, then additionally
   starts ZAP's **active scan** (`/JSON/ascan/action/scan/`), which
   sends real test payloads, and waits for it to finish.
5. `report.py` renders the result as a sorted, readable console summary,
   JSON, and a dark-mode HTML report.

## Setup

### 1. Install and start OWASP ZAP

Download ZAP from the [official site](https://www.zaproxy.org/download/)
or run it via its official Docker image:

```bash
docker run -u zap -p 8080:8080 -i zaproxy/zap-stable \
  zap.sh -daemon -host 0.0.0.0 -port 8080 \
  -config api.disablekey=false -config api.key=changeme
```

(Replace `changeme` with your own key — never run ZAP's API without a
key on anything but a fully isolated/local setup.)

### 2. Install this wrapper

```bash
git clone <this-repo-url>
cd zap-automation-wrapper
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Non-intrusive baseline scan against your own staging app:
python3 -m zapautomate.cli http://localhost:3000 \
  --zap-url http://127.0.0.1:8080 --api-key changeme \
  --json out/baseline.json --html out/baseline.html

# Full (intrusive) scan - requires typed confirmation:
python3 -m zapautomate.cli http://localhost:3000 --mode full \
  --zap-url http://127.0.0.1:8080 --api-key changeme

# Scripted/CI use against infrastructure you own (skips the prompt):
python3 -m zapautomate.cli http://localhost:3000 \
  --zap-url http://127.0.0.1:8080 --api-key changeme --yes-i-own-this
```

### Full option list

```
usage: zap-automate [-h] [--mode {baseline,full}] [--zap-url ZAP_URL]
                     [--api-key API_KEY] [--json PATH] [--html PATH]
                     [--new-session] [--yes-i-own-this]
                     target

positional arguments:
  target                 Full URL of the application to scan.

options:
  --mode {baseline,full} baseline (default, non-intrusive) or full (intrusive)
  --zap-url ZAP_URL       Base URL of your running ZAP instance (default http://127.0.0.1:8080)
  --api-key API_KEY       ZAP API key, if configured (recommended)
  --json PATH             Write a JSON report to PATH
  --html PATH             Write an HTML report to PATH
  --new-session           Start a fresh ZAP session first
  --yes-i-own-this        Skip the interactive authorization prompt
```

## Try it against the lab from Project #2

If you built the **Pentest Virtual Lab Setup Kit** from this same
project set, point this wrapper at Juice Shop or DVWA:

```bash
python3 -m zapautomate.cli http://127.0.0.1:8082 --mode full --zap-url http://127.0.0.1:8080 --api-key changeme
```

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

Tests use the `responses` library to mock ZAP's HTTP API — no real ZAP
instance is required to run the test suite.

## Legal / ethical use — read this

**Only scan applications you own, or for which you have explicit,
documented authorization to test.** `--mode full` sends real attack
payloads and can affect application state, trigger alerting/WAF systems,
or generate significant load. See [SECURITY.md](SECURITY.md) for the
full policy.

## License

MIT — see [LICENSE](LICENSE).
