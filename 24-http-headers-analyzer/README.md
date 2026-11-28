# 24 — HTTP Headers Analyzer

A local, command-line tool for analyzing HTTP **security headers** — the
same idea behind the public service [securityheaders.com](https://securityheaders.com),
but running entirely on your own machine, with no data sent to a third
party. It fetches a site's response headers with a normal HTTP GET request,
checks them against a set of well-known security headers, scores the
result, and prints a readable (and optionally JSON) report with concrete
remediation advice for anything that's missing or misconfigured.

This is project **#24** in a beginner ethical-hacking / web-security
curriculum: *HTTP Headers Analysis*.

---

## Why HTTP security headers matter

When a browser requests a page, the server's response includes HTTP
*headers* — metadata alongside the page content. A specific subset of these
headers exist purely to tell the browser how to treat the page more
safely. They cost nothing to add (no code changes to the application
itself, usually just a server/framework config change), yet a missing or
weak security header is one of the most common, highest-leverage findings
in a real web application security review. This tool checks for the
following:

| Header | What it does | What happens if it's missing |
|---|---|---|
| **Content-Security-Policy (CSP)** | Tells the browser which sources of scripts/styles/images/frames are allowed to load. | The single biggest mitigation for Cross-Site Scripting (XSS) is absent — injected `<script>` tags execute freely. |
| **Strict-Transport-Security (HSTS)** | Forces the browser to only ever use HTTPS for this site, for a set duration. | An attacker on the network (e.g. public Wi-Fi) can downgrade the connection to plain HTTP and intercept/modify traffic (SSL stripping). |
| **X-Frame-Options** | Controls whether the page can be embedded in an `<iframe>` on another site. | The site can be invisibly framed by an attacker's page, enabling **clickjacking** (tricking users into clicking real buttons they can't see). |
| **X-Content-Type-Options** | Stops the browser from guessing ("MIME-sniffing") a different content type than declared. | A file uploaded as e.g. an "image" might get executed as HTML/JS by the browser, enabling stored XSS via upload features. |
| **Referrer-Policy** | Controls how much of the URL is sent in the `Referer` header when a user clicks a link away from the site. | Full URLs (which can contain session tokens, internal paths, or search terms) can leak to third-party sites. |
| **Permissions-Policy** | Explicitly allows/denies powerful browser features (camera, mic, geolocation, USB, payment, etc.), including for embedded frames. | A compromised third-party script/ad embedded on the page can access sensitive device features. |
| **Set-Cookie flags** (`Secure`, `HttpOnly`, `SameSite`) | Restrict when/how cookies are sent and whether JavaScript can read them. | Cookies can be stolen via XSS (missing `HttpOnly`), sent over plaintext HTTP (missing `Secure`), or sent cross-site in CSRF attacks (missing `SameSite`). |
| **Server / X-Powered-By** | *(Informational)* Reveals server software/framework and often its exact version. | Attackers can fingerprint your stack and look up known CVEs for that exact version much faster. |
| **Access-Control-Allow-Origin (CORS)** | Controls which other websites' JavaScript may read this response cross-origin. | A wildcard (`*`) combined with credentials, or an overly permissive origin, can let any site read authenticated/sensitive data on a victim's behalf. |

---

## Features

- Analyze a **single URL** (`-u/--url`) or a **list of URLs from a file**
  (`-f/--file`, one per line, `#` comments supported).
- Checks all 9 header categories above, each returning **PASS / WARN / FAIL
  / INFO** with an explanation and (for WARN/FAIL) a concrete remediation
  suggestion.
- **Scored report**: points per check, aggregated into a percentage and a
  letter grade (A–F).
- **Pretty console table** output by default.
- **Optional JSON export** (`--json report.json`) for machine-readable
  results, or `--json-only` to print JSON instead of the table (handy for
  piping into `jq` or other tooling).
- **Built-in rate limiting** (`--delay`, default 1s) between requests when
  scanning a list of URLs, to avoid hammering third-party servers.
- Follows redirects, reports the final URL if different from the input.
- Handles unreachable hosts, timeouts, and TLS errors gracefully (prints a
  clear error instead of crashing) and sets a meaningful **process exit
  code** (0 = all good, 1 = at least one site graded D/F, 2 = at least one
  URL could not be reached) so it can be used in CI pipelines.
- Normalizes bare domains (e.g. `example.com` → `https://example.com`).
- `--insecure` flag to skip TLS verification for self-signed lab/test
  targets only.
- Full `--help` with usage examples.

---

## How it works (architecture)

The tool is a single, well-commented Python script with four clear stages:

```
 fetch()                analyze()                 score()                 report()
┌────────────┐        ┌──────────────┐        ┌────────────────┐       ┌──────────────────┐
│ requests.  │  raw    │ one check     │  list  │ aggregate      │ final │ console table /  │
│ get(url)   │ ------> │ function per  │ ------>│ PASS/WARN/FAIL │------>│ JSON export       │
│ (GET, w/   │ headers │ header type,  │ checks │ -> points,     │ report│                   │
│ redirects) │  dict   │ returns a     │        │ percent, grade │       │                   │
└────────────┘        │ HeaderCheck   │        └────────────────┘       └──────────────────┘
                       └──────────────┘
```

1. **`fetch_headers(url)`** — performs a single, standard HTTP GET (via
   `requests`, which wraps `urllib3`) with a normal browser-like
   `User-Agent`, follows redirects, and returns the status code, a
   lower-cased headers dict, the final URL, and an error message if the
   request failed (DNS failure, timeout, TLS error, connection refused,
   etc.).
2. **`analyze(headers)`** — runs each of the 9 independent `check_*()`
   functions against the headers dict. Each check returns a `HeaderCheck`
   dataclass: `status` (PASS/WARN/FAIL/INFO), the raw `found_value`, an
   `explanation` of what the header does, and a `remediation` string when
   the status isn't PASS/INFO. Checks are independent and easy to extend —
   add a new `check_*()` function and register it in `ALL_CHECKS`.
3. **`score_checks(checks)`** — PASS = 1 point, WARN = 0.5, FAIL = 0; INFO
   checks (e.g. Server header, CORS when absent) don't count toward the
   denominator since their absence isn't necessarily a problem. Percentage
   maps to a letter grade: A ≥ 90%, B ≥ 80%, C ≥ 65%, D ≥ 50%, else F.
4. **`print_report()` / JSON export** — renders a `SiteReport` as a console
   table (with a details/remediation section for WARN/FAIL items), and/or
   serializes the full result to JSON via `dataclasses.asdict`.

For multiple URLs, each is fetched/analyzed/scored independently, with a
configurable delay between requests, and a one-line-per-site summary table
is printed at the end.

---

## Prerequisites

- Python 3.8+
- `pip`
- Outbound internet access to whichever site(s) you want to analyze

---

## Setup / Install

```bash
# from inside this project directory
python3 -m venv venv
source venv/bin/activate        # on Windows: venv\Scripts\activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Full help
python3 headers_analyzer.py --help

# Analyze a single URL (scheme optional, defaults to https://)
python3 headers_analyzer.py -u https://example.com
python3 headers_analyzer.py -u example.com

# Export JSON alongside the console report
python3 headers_analyzer.py -u https://example.com --json report.json

# JSON only (e.g. for piping into jq), no console table
python3 headers_analyzer.py -u https://example.com --json-only | jq '.results[0].grade'

# Analyze a list of URLs from a file (one per line, '#' = comment)
python3 headers_analyzer.py -f urls.txt --delay 2 --json results.json

# Hide the detailed remediation section (just the table)
python3 headers_analyzer.py -u https://example.com --no-remediation

# Self-signed / lab target: skip TLS verification
python3 headers_analyzer.py -u https://localhost:8443 --insecure
```

`urls.txt` example:

```
# Sites to review
https://example.com
example.org
https://internal-staging.example.com
```

### Sample output

The example below is **genuine output from a real run** of this tool
against `https://pypi.org/` (the Python Package Index) — a well-known
public site. Fetching a site's headers with a normal GET request (the same
thing your browser does when you visit the page) is standard, passive web
use, not an intrusive security test; see "Legal & Ethical Use" below.

```
==============================================================================
URL        : https://pypi.org
Final URL  : https://pypi.org/ (redirected)
HTTP Status: 200
Score      : 6/6 (100.0%)  Grade: A
------------------------------------------------------------------------------
STATUS HEADER / CHECK                         VALUE FOUND
------------------------------------------------------------------------------
[PASS] Content-Security-Policy                base-uri 'self'; connect-sr...
[PASS] Strict-Transport-Security              max-age=31536000; includeSu...
[PASS] X-Frame-Options                        deny
[PASS] X-Content-Type-Options                 nosniff
[PASS] Referrer-Policy                        origin-when-cross-origin
[PASS] Permissions-Policy                     publickey-credentials-creat...
[INFO] Set-Cookie flags                       -
[INFO] Server / X-Powered-By (info disclos... Server: gunicorn
[INFO] Access-Control-Allow-Origin (CORS)     -
------------------------------------------------------------------------------
==============================================================================
```

For contrast, here is genuine output from a site that is missing several
headers (`https://files.pythonhosted.org/`, which returns a 404 on `/` but
still shows its real security header posture):

```
==============================================================================
URL        : https://files.pythonhosted.org
Final URL  : https://files.pythonhosted.org/ (redirected)
HTTP Status: 404
Score      : 3/6 (50.0%)  Grade: D
------------------------------------------------------------------------------
STATUS HEADER / CHECK                         VALUE FOUND
------------------------------------------------------------------------------
[FAIL] Content-Security-Policy                -
[PASS] Strict-Transport-Security              max-age=31536000; includeSu...
[PASS] X-Frame-Options                        deny
[PASS] X-Content-Type-Options                 nosniff
[FAIL] Referrer-Policy                        -
[FAIL] Permissions-Policy                     -
------------------------------------------------------------------------------
Details & remediation:

  [FAIL] Content-Security-Policy
    Why it matters: Controls which sources of scripts, styles, images, frames,
    etc. the browser is allowed to load. It is the single most effective
    mitigation against Cross-Site Scripting (XSS)...
    Fix:
      Add a Content-Security-Policy header. Start restrictive, e.g.:
          Content-Security-Policy: default-src 'self'
      then loosen only the directives you need...
==============================================================================
```

When analyzing a list of URLs, a summary table is printed at the end:

```
SUMMARY
------------------------------------------------------------------------------
URL                                           GRADE    SCORE      STATUS
------------------------------------------------------------------------------
https://pypi.org                              A        100.0%     HTTP 200
https://files.pythonhosted.org                D        50.0%      HTTP 404
https://unreachable-example.invalid           -        -          ERROR: Connection error...
------------------------------------------------------------------------------
```

An unreachable host (typo'd domain, offline server, network block) is
handled gracefully and does not crash the tool:

```
==============================================================================
URL        : https://this-domain-does-not-exist-abc123xyz.invalid
RESULT     : ERROR - Connection error (DNS failure, refused, or unreachable): ...
==============================================================================
```

---

## Project Structure

```
24-http-headers-analyzer/
├── headers_analyzer.py   # the CLI tool (fetch -> analyze -> score -> report)
├── requirements.txt      # Python dependencies (requests)
├── README.md             # this file
├── SECURITY.md           # supported versions, responsible-use notes
├── LICENSE               # MIT License
└── .gitignore            # Python / venv / tool output ignores
```

---

## Legal & Ethical Use

- **Fetching a public site's HTTP headers with a normal GET request is not
  an intrusive security test.** It is exactly what your web browser does
  every time you visit a page — this tool simply reads and reports on
  response metadata the server already sends to anyone who asks. The sample
  output above was generated this way against real, public websites.
- **Respect `robots.txt` and each site's Terms of Service** when doing
  automated, repeated, or bulk checks (e.g. `--file` with many URLs). Some
  sites' ToS restrict automated access even for passive requests.
- **Get authorization before running high-volume automated scans** against
  any site or list of sites you do not own or operate — even though a
  single header check is lightweight, hundreds or thousands of automated
  requests can resemble a denial-of-service attempt, trip abuse detection,
  or simply be unwelcome load on infrastructure that isn't yours.
- This tool defaults to a **1-second delay between requests** in file/bulk
  mode specifically to reduce this risk (see `--delay`); don't disable it
  against third-party infrastructure.
- Use this tool against your own sites, sites you have explicit permission
  to test, or well-known public sites purely to read their already-public
  response headers (as in the examples above) — not to probe for
  vulnerabilities beyond what headers disclose, and never as a step toward
  unauthorized access.
- This is an educational tool built for a web-security learning curriculum.
  It performs no exploitation, no authentication bypass, and no denial-of
  -service testing of any kind.

## Security Considerations

Each check in this tool reports what you are exposed to when a header is
missing or weak — summarized here for quick reference (see the table under
"Why HTTP security headers matter" above for full detail):

- **Missing CSP** → higher risk of Cross-Site Scripting (XSS) and
  data-injection attacks succeeding.
- **Missing/weak HSTS** → vulnerable to SSL-stripping man-in-the-middle
  attacks on untrusted networks.
- **Missing X-Frame-Options (and no CSP `frame-ancestors`)** → vulnerable
  to clickjacking.
- **Missing X-Content-Type-Options** → vulnerable to MIME-sniffing-based
  content execution (e.g. XSS via file upload).
- **Missing/weak Referrer-Policy** → can leak sensitive URL data to
  third-party sites via the `Referer` header.
- **Missing Permissions-Policy** → third-party/embedded content has
  unrestricted access to powerful browser APIs.
- **Weak Set-Cookie flags** → cookies can be stolen via XSS (`HttpOnly`
  missing), intercepted over plaintext (`Secure` missing), or abused in
  CSRF (`SameSite` missing).
- **Verbose Server/X-Powered-By** → easier fingerprinting and faster
  exploit targeting by attackers.
- **Overly permissive CORS** → risk of cross-origin data leakage,
  especially when combined with credentials.

This tool only *reports* these exposures from header metadata it is freely
given in a normal response — it does not attempt to exploit any of them.

---

## License

MIT License — see [LICENSE](LICENSE).
