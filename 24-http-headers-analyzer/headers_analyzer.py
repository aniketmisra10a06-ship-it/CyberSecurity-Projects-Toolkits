#!/usr/bin/env python3
"""
headers_analyzer.py
====================

A local, command-line HTTP security headers analyzer.

This tool is conceptually similar to the public service securityheaders.com,
but runs entirely on your own machine: it fetches the HTTP response headers
for a URL (or a list of URLs), checks them against a set of well-known
security-relevant headers, scores the result, and prints a readable report
(with an optional JSON export).

Architecture (see README.md for more detail):

    fetch()   -> performs the HTTP request and returns status + headers
    analyze() -> runs each header "check" against the fetched headers
    score()   -> aggregates per-header results into points + a letter grade
    report()  -> renders the result as a console table and/or JSON

Author: Project Author
License: MIT (see LICENSE)
"""

import argparse
import json
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover - friendly error if dependency missing
    print(
        "ERROR: the 'requests' package is required.\n"
        "Install it with:  pip install -r requirements.txt",
        file=sys.stderr,
    )
    sys.exit(1)


# --------------------------------------------------------------------------
# Constants / configuration
# --------------------------------------------------------------------------

DEFAULT_TIMEOUT = 10          # seconds, per request
DEFAULT_USER_AGENT = "headers-analyzer/1.0 (+educational security scanner)"
DEFAULT_RATE_LIMIT_DELAY = 1.0  # seconds between requests in bulk/file mode

# Status used per-check
PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
INFO = "INFO"  # informational only, does not affect score (e.g. Server header)

# Points awarded per status for headers that contribute to scoring.
STATUS_POINTS = {
    PASS: 1.0,
    WARN: 0.5,
    FAIL: 0.0,
    INFO: None,  # not scored
}


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class HeaderCheck:
    """Result of analyzing a single header."""
    name: str                 # human readable header/check name
    status: str                # PASS / WARN / FAIL / INFO
    found_value: Optional[str]  # raw value found (or None if absent)
    explanation: str           # what this header does / why it matters
    remediation: Optional[str] = None  # how to fix if not PASS/INFO


@dataclass
class SiteReport:
    """Full analysis result for a single URL."""
    url: str
    final_url: Optional[str] = None
    status_code: Optional[int] = None
    error: Optional[str] = None
    checks: List[HeaderCheck] = field(default_factory=list)
    score_points: float = 0.0
    score_max: float = 0.0
    score_percent: float = 0.0
    grade: str = "F"

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

def normalize_url(url: str) -> str:
    """Ensure the URL has a scheme; default to https:// if missing."""
    url = url.strip()
    if not url:
        return url
    parsed = urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
    return url


def fetch_headers(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    insecure: bool = False,
    method: str = "GET",
) -> Tuple[Optional[int], Dict[str, str], Optional[str], Optional[str]]:
    """
    Fetch HTTP response headers for a URL.

    Returns a tuple: (status_code, headers_dict, final_url, error_message)
    On success, error_message is None. On failure, status_code/headers/final_url
    are None and error_message describes what went wrong.

    Uses a normal GET (or HEAD) request via `requests`, exactly like a web
    browser or curl would -- this is passive, standard web use, not an
    intrusive scan.
    """
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    try:
        resp = requests.request(
            method,
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=True,
            verify=not insecure,
        )
        # requests.headers is case-insensitive; normalize to lowercase keys
        # for consistent lookups while preserving original casing in values.
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status_code, hdrs, resp.url, None
    except requests.exceptions.SSLError as e:
        return None, {}, None, f"SSL/TLS error: {e}"
    except requests.exceptions.ConnectionError as e:
        return None, {}, None, f"Connection error (DNS failure, refused, or unreachable): {e}"
    except requests.exceptions.Timeout as e:
        return None, {}, None, f"Request timed out after {timeout}s: {e}"
    except requests.exceptions.RequestException as e:
        return None, {}, None, f"Request failed: {e}"


# --------------------------------------------------------------------------
# Individual header checks
# --------------------------------------------------------------------------
# Each check function takes the lowercase-keyed headers dict and returns a
# HeaderCheck. Keeping these as small, independent functions makes it easy
# to add new checks later.

def check_csp(headers: Dict[str, str]) -> HeaderCheck:
    name = "Content-Security-Policy"
    explanation = (
        "Controls which sources of scripts, styles, images, frames, etc. the "
        "browser is allowed to load. It is the single most effective "
        "mitigation against Cross-Site Scripting (XSS) and data-injection "
        "attacks, because even if an attacker injects a <script> tag, a "
        "strict CSP can prevent it from executing or exfiltrating data."
    )
    value = headers.get("content-security-policy")
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation=(
                "Add a Content-Security-Policy header. Start restrictive, e.g.:\n"
                "    Content-Security-Policy: default-src 'self'\n"
                "then loosen only the directives you need (script-src, style-src, "
                "img-src, connect-src, frame-ancestors, ...). Avoid 'unsafe-inline' "
                "and 'unsafe-eval' where possible."
            ),
        )
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered or "default-src *" in lowered:
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation=(
                "CSP is present but weakened by 'unsafe-inline', 'unsafe-eval', "
                "or a wildcard default-src. Tighten the policy: use nonces/hashes "
                "instead of 'unsafe-inline', and avoid 'unsafe-eval' entirely."
            ),
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_hsts(headers: Dict[str, str]) -> HeaderCheck:
    name = "Strict-Transport-Security"
    explanation = (
        "HTTP Strict Transport Security (HSTS) tells browsers to only ever "
        "connect to this site over HTTPS, never plain HTTP, for a given "
        "duration. This prevents SSL-stripping man-in-the-middle attacks "
        "where an attacker on the network downgrades a connection to HTTP."
    )
    value = headers.get("strict-transport-security")
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation=(
                "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
                "Only enable 'preload' once you are certain all subdomains support HTTPS, "
                "since browser preload lists are very hard to remove from."
            ),
        )
    # try to extract max-age
    max_age = 0
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age"):
            try:
                max_age = int(part.split("=", 1)[1].strip())
            except (IndexError, ValueError):
                max_age = 0
    if max_age < 15552000:  # less than ~180 days
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation=(
                "HSTS is present but max-age is short (<180 days). Increase it to at "
                "least 15552000 (180 days), ideally 31536000 (1 year), for stronger protection."
            ),
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_x_frame_options(headers: Dict[str, str]) -> HeaderCheck:
    name = "X-Frame-Options"
    explanation = (
        "Controls whether the page can be rendered inside a <frame>/<iframe> "
        "on another site. Without it, attackers can embed your page invisibly "
        "and trick users into clicking real buttons on your site (clickjacking)."
    )
    value = headers.get("x-frame-options")
    csp = headers.get("content-security-policy", "")
    if "frame-ancestors" in csp.lower():
        return HeaderCheck(
            name, PASS, value or "(covered by CSP frame-ancestors)", explanation
        )
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation=(
                "Add: X-Frame-Options: DENY  (or SAMEORIGIN if you need same-site framing)\n"
                "Modern alternative: use CSP's frame-ancestors directive, which is more "
                "flexible and is this header's long-term replacement."
            ),
        )
    if value.strip().upper() not in ("DENY", "SAMEORIGIN"):
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation="Use a standard value: DENY or SAMEORIGIN.",
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_x_content_type_options(headers: Dict[str, str]) -> HeaderCheck:
    name = "X-Content-Type-Options"
    explanation = (
        "Prevents browsers from MIME-sniffing a response away from its "
        "declared Content-Type. Without it, a browser might execute a file "
        "uploaded as an image (for example) as JavaScript or HTML, enabling "
        "stored XSS via file upload features."
    )
    value = headers.get("x-content-type-options")
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation="Add: X-Content-Type-Options: nosniff",
        )
    if value.strip().lower() != "nosniff":
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation="The only valid/useful value is 'nosniff'; set it exactly.",
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_referrer_policy(headers: Dict[str, str]) -> HeaderCheck:
    name = "Referrer-Policy"
    explanation = (
        "Controls how much information (the full URL, origin only, or "
        "nothing) is sent in the Referer header when users navigate away "
        "from your site. A loose policy can leak sensitive URL paths, "
        "session tokens in query strings, or internal URLs to third parties."
    )
    value = headers.get("referrer-policy")
    weak_values = {"unsafe-url", "no-referrer-when-downgrade"}
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation=(
                "Add: Referrer-Policy: strict-origin-when-cross-origin\n"
                "(or 'no-referrer' for maximum privacy)."
            ),
        )
    if value.strip().lower() in weak_values:
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation=(
                "Current policy can leak full URLs cross-origin. Prefer "
                "'strict-origin-when-cross-origin' or 'no-referrer'."
            ),
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_permissions_policy(headers: Dict[str, str]) -> HeaderCheck:
    name = "Permissions-Policy"
    explanation = (
        "Lets a site explicitly allow or deny use of powerful browser "
        "features (camera, microphone, geolocation, USB, payment, etc.), "
        "including for embedded third-party frames. Reduces the blast "
        "radius if a third-party script or ad is compromised."
    )
    value = headers.get("permissions-policy") or headers.get("feature-policy")
    if not value:
        return HeaderCheck(
            name, FAIL, None, explanation,
            remediation=(
                "Add a Permissions-Policy header disabling features you don't use, e.g.:\n"
                "    Permissions-Policy: geolocation=(), camera=(), microphone=(), "
                "payment=(), usb=()"
            ),
        )
    return HeaderCheck(name, PASS, value, explanation)


def check_set_cookie(headers: Dict[str, str]) -> HeaderCheck:
    name = "Set-Cookie flags"
    explanation = (
        "Cookies should be marked Secure (only sent over HTTPS), HttpOnly "
        "(not readable via JavaScript, mitigating XSS-based theft), and "
        "SameSite (restricts cross-site sending, mitigating CSRF)."
    )
    # requests merges multiple Set-Cookie headers into resp.headers using the
    # last one for dict access; for a thorough check in real-world use you'd
    # want resp.raw.headers.get_all / a HEAD per cookie, but for this
    # educational tool we check what's visible.
    value = headers.get("set-cookie")
    if not value:
        return HeaderCheck(
            name, INFO, None,
            explanation + " (No Set-Cookie header was observed on this response.)",
        )
    lowered = value.lower()
    missing = []
    if "secure" not in lowered:
        missing.append("Secure")
    if "httponly" not in lowered:
        missing.append("HttpOnly")
    if "samesite" not in lowered:
        missing.append("SameSite")
    if not missing:
        return HeaderCheck(name, PASS, value, explanation)
    status = FAIL if len(missing) >= 2 else WARN
    return HeaderCheck(
        name, status, value, explanation,
        remediation=(
            f"Cookie is missing: {', '.join(missing)}. Set all three attributes, e.g.:\n"
            "    Set-Cookie: session=...; Secure; HttpOnly; SameSite=Strict"
        ),
    )


def check_info_disclosure(headers: Dict[str, str]) -> HeaderCheck:
    name = "Server / X-Powered-By (info disclosure)"
    explanation = (
        "The Server and X-Powered-By headers can reveal the exact web "
        "server, framework, or language version in use, helping attackers "
        "quickly find known CVEs for that specific version. Removing or "
        "genericizing them raises the effort required for fingerprinting."
    )
    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    found = []
    if server:
        found.append(f"Server: {server}")
    if powered_by:
        found.append(f"X-Powered-By: {powered_by}")

    if not found:
        return HeaderCheck(name, PASS, None, explanation)

    value = "; ".join(found)
    # Heuristic: flag as WARN if a version number is present (more specific
    # fingerprint), otherwise INFO since some disclosure is hard to avoid
    # entirely (e.g. generic "nginx" / "gunicorn" with no version).
    has_version = any(char.isdigit() for char in value)
    status = WARN if has_version else INFO
    remediation = None
    if status == WARN:
        remediation = (
            "Remove or mask version numbers from Server/X-Powered-By headers "
            "(e.g. 'server_tokens off;' in nginx, disable 'X-Powered-By' in "
            "Express with app.disable('x-powered-by'))."
        )
    return HeaderCheck(name, status, value, explanation, remediation=remediation)


def check_cors(headers: Dict[str, str]) -> HeaderCheck:
    name = "Access-Control-Allow-Origin (CORS)"
    explanation = (
        "Controls which other origins may read this response via "
        "cross-origin JavaScript (fetch/XHR). A wildcard '*' combined with "
        "credentials, or reflecting arbitrary Origins, can let any website "
        "read authenticated data from this one on a victim's behalf."
    )
    value = headers.get("access-control-allow-origin")
    if not value:
        # Not every site needs CORS at all; absence is not a failure.
        return HeaderCheck(name, INFO, None, explanation)
    if value.strip() == "*":
        creds = headers.get("access-control-allow-credentials", "").lower() == "true"
        if creds:
            # Technically invalid per spec but sometimes misconfigured -> FAIL
            return HeaderCheck(
                name, FAIL, value, explanation,
                remediation=(
                    "ACAO is '*' together with Allow-Credentials: true. This is a "
                    "serious misconfiguration (and invalid per the Fetch spec) that "
                    "can expose authenticated data cross-origin. Set an explicit, "
                    "validated origin allow-list instead of '*'."
                ),
            )
        return HeaderCheck(
            name, WARN, value, explanation,
            remediation=(
                "Wildcard CORS allows ANY site to read this (non-credentialed) "
                "response. If this is a public API that's fine; if it returns "
                "sensitive data, restrict to specific trusted origins instead."
            ),
        )
    return HeaderCheck(name, PASS, value, explanation)


# Order matters for the printed report.
ALL_CHECKS = [
    check_csp,
    check_hsts,
    check_x_frame_options,
    check_x_content_type_options,
    check_referrer_policy,
    check_permissions_policy,
    check_set_cookie,
    check_info_disclosure,
    check_cors,
]


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------

def grade_from_percent(pct: float) -> str:
    if pct >= 90:
        return "A"
    if pct >= 80:
        return "B"
    if pct >= 65:
        return "C"
    if pct >= 50:
        return "D"
    return "F"


def analyze(headers: Dict[str, str]) -> List[HeaderCheck]:
    """Run every registered check against the given headers dict."""
    return [check(headers) for check in ALL_CHECKS]


def score_checks(checks: List[HeaderCheck]) -> Tuple[float, float, float, str]:
    """Aggregate per-check results into (points, max_points, percent, grade)."""
    points = 0.0
    max_points = 0.0
    for c in checks:
        weight = STATUS_POINTS.get(c.status)
        if weight is None:  # INFO checks don't count toward the score
            continue
        points += weight
        max_points += 1.0
    pct = (points / max_points * 100.0) if max_points else 0.0
    return points, max_points, pct, grade_from_percent(pct)


def analyze_url(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    insecure: bool = False,
) -> SiteReport:
    """Fetch + analyze + score a single URL, returning a SiteReport."""
    url = normalize_url(url)
    status_code, headers, final_url, error = fetch_headers(
        url, timeout=timeout, insecure=insecure
    )
    if error:
        return SiteReport(url=url, error=error)

    checks = analyze(headers)
    points, max_points, pct, grade = score_checks(checks)
    return SiteReport(
        url=url,
        final_url=final_url,
        status_code=status_code,
        checks=checks,
        score_points=points,
        score_max=max_points,
        score_percent=round(pct, 1),
        grade=grade,
    )


# --------------------------------------------------------------------------
# Reporting / console output
# --------------------------------------------------------------------------

STATUS_SYMBOL = {
    PASS: "[PASS]",
    WARN: "[WARN]",
    FAIL: "[FAIL]",
    INFO: "[INFO]",
}


def _truncate(s: Optional[str], width: int) -> str:
    if not s:
        return "-"
    s = s.replace("\n", " ")
    return s if len(s) <= width else s[: width - 3] + "..."


def print_report(report: SiteReport, show_remediation: bool = True) -> None:
    """Pretty-print a single SiteReport as a console table."""
    print("=" * 78)
    print(f"URL        : {report.url}")
    if report.error:
        print(f"RESULT     : ERROR - {report.error}")
        print("=" * 78)
        return

    if report.final_url and report.final_url != report.url:
        print(f"Final URL  : {report.final_url} (redirected)")
    print(f"HTTP Status: {report.status_code}")
    print(
        f"Score      : {report.score_points:g}/{report.score_max:g} "
        f"({report.score_percent}%)  Grade: {report.grade}"
    )
    print("-" * 78)
    header_fmt = "{:<6} {:<38} {:<30}"
    print(header_fmt.format("STATUS", "HEADER / CHECK", "VALUE FOUND"))
    print("-" * 78)
    for c in report.checks:
        print(
            header_fmt.format(
                STATUS_SYMBOL.get(c.status, c.status),
                _truncate(c.name, 38),
                _truncate(c.found_value, 30),
            )
        )
    print("-" * 78)

    if show_remediation:
        issues = [c for c in report.checks if c.status in (FAIL, WARN)]
        if issues:
            print("Details & remediation:")
            for c in issues:
                print(f"\n  {STATUS_SYMBOL[c.status]} {c.name}")
                print(f"    Why it matters: {c.explanation}")
                if c.remediation:
                    indented = "\n".join(
                        "      " + line for line in c.remediation.splitlines()
                    )
                    print(f"    Fix:\n{indented}")
    print("=" * 78)


def print_summary_table(reports: List[SiteReport]) -> None:
    """Print a compact one-line-per-URL summary, used for multi-URL runs."""
    print("\nSUMMARY")
    print("-" * 78)
    fmt = "{:<45} {:<8} {:<10} {}"
    print(fmt.format("URL", "GRADE", "SCORE", "STATUS"))
    print("-" * 78)
    for r in reports:
        if r.error:
            print(fmt.format(_truncate(r.url, 45), "-", "-", f"ERROR: {r.error}"))
        else:
            print(
                fmt.format(
                    _truncate(r.url, 45),
                    r.grade,
                    f"{r.score_percent}%",
                    f"HTTP {r.status_code}",
                )
            )
    print("-" * 78)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headers_analyzer.py",
        description=(
            "Analyze HTTP security headers for one or more URLs and produce "
            "a scored, human-readable report (like a local securityheaders.com)."
        ),
        epilog=(
            "Examples:\n"
            "  %(prog)s -u https://example.com\n"
            "  %(prog)s -u example.com --json out.json\n"
            "  %(prog)s -f urls.txt --delay 2 --json results.json\n"
            "\n"
            "Legal & ethical note: this tool only performs normal, passive HTTP\n"
            "GET requests (like a browser visiting the page). See README.md's\n"
            "'Legal & Ethical Use' section before running bulk scans against\n"
            "sites you do not own or operate."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "-u", "--url", help="A single URL to analyze (scheme optional, defaults to https://)."
    )
    target.add_argument(
        "-f", "--file",
        help="Path to a text file with one URL per line (blank lines and lines "
             "starting with # are ignored).",
    )
    parser.add_argument(
        "--json", metavar="PATH",
        help="Write the full machine-readable report to PATH as JSON, in "
             "addition to the console report.",
    )
    parser.add_argument(
        "--json-only", action="store_true",
        help="Suppress the console table and only write/print JSON.",
    )
    parser.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--delay", type=float, default=DEFAULT_RATE_LIMIT_DELAY,
        help=(
            "Seconds to wait between requests when analyzing multiple URLs "
            f"from --file, to avoid hammering servers (default: {DEFAULT_RATE_LIMIT_DELAY}). "
            "Set to 0 to disable (not recommended for third-party sites)."
        ),
    )
    parser.add_argument(
        "--insecure", action="store_true",
        help="Disable TLS certificate verification (useful for self-signed "
             "lab/test targets only -- do not use against production sites).",
    )
    parser.add_argument(
        "--no-remediation", action="store_true",
        help="Hide the detailed explanation/remediation section in console output.",
    )
    return parser


def read_urls_from_file(path: str) -> List[str]:
    urls = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            urls.append(line)
    return urls


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.url:
        urls = [args.url]
    else:
        try:
            urls = read_urls_from_file(args.file)
        except OSError as e:
            print(f"ERROR: could not read URL file '{args.file}': {e}", file=sys.stderr)
            return 2
        if not urls:
            print(f"ERROR: no URLs found in '{args.file}'.", file=sys.stderr)
            return 2

    reports: List[SiteReport] = []
    for i, raw_url in enumerate(urls):
        report = analyze_url(raw_url, timeout=args.timeout, insecure=args.insecure)
        reports.append(report)
        if not args.json_only:
            print_report(report, show_remediation=not args.no_remediation)
        # Rate limiting between requests in multi-URL (file) mode, so we
        # don't hammer third-party servers or trip abuse/DoS protections.
        if args.file and i < len(urls) - 1 and args.delay > 0:
            time.sleep(args.delay)

    if len(reports) > 1 and not args.json_only:
        print_summary_table(reports)

    if args.json or args.json_only:
        payload = {
            "generated_with": "headers_analyzer.py",
            "results": [r.to_dict() for r in reports],
        }
        json_text = json.dumps(payload, indent=2)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(json_text)
            if not args.json_only:
                print(f"\nJSON report written to: {args.json}")
        if args.json_only:
            print(json_text)

    # Exit code: 0 if everything reachable and graded C or better, 1 if any
    # grade is D/F, 2 if any URL could not be fetched at all. This makes the
    # tool usable in CI pipelines.
    had_error = any(r.error for r in reports)
    had_poor_grade = any((not r.error) and r.grade in ("D", "F") for r in reports)
    if had_error:
        return 2
    if had_poor_grade:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
