# Security Policy

## Purpose and scope of this tool

**OWASP ZAP Automation Wrapper** is an orchestration layer around your
own [OWASP ZAP](https://www.zaproxy.org/) instance. It is intended for:

- Application owners/developers running repeatable security scans
  against their own staging/pre-production applications.
- Security professionals operating under explicit, documented
  authorization (e.g. a signed penetration-testing scope-of-work).

It does not bypass authentication, does not exfiltrate data from scanned
applications beyond what ZAP's standard alerts report, and does not
perform any action beyond what ZAP itself does when driven through its
UI.

## Authorized use policy

By using this tool you agree to only point it at:

1. Applications you personally own or administer, **or**
2. Applications for which you hold current, written authorization to
   perform security testing, **or**
3. Deliberately-vulnerable training applications in an isolated lab you
   control (e.g. DVWA, OWASP Juice Shop — see the companion "Pentest
   Virtual Lab Setup Kit" project).

**`--mode full` is intrusive.** It sends ZAP's active-scan attack
payloads (SQL injection test strings, XSS payloads, path traversal
attempts, etc.) to every discovered endpoint. Running this against a
system without authorization, or against a production system without
understanding the potential impact, can:

- Trigger security monitoring/incident-response processes at the target
  organization.
- Create test records, modify data, or in rare cases disrupt service,
  depending on the application's own input handling.
- Violate computer-crime laws such as the U.S. CFAA or UK Computer
  Misuse Act if run without authorization — regardless of intent.

## Built-in safety limits

- Requires an interactive, typed authorization confirmation before every
  scan, with stronger wording shown before `--mode full` specifically,
  unless `--yes-i-own-this` is passed for scripted use against your own
  infrastructure.
- Defaults to `--mode baseline` (non-intrusive) rather than `full`.
- Performs connectivity/version checks before scanning so failures are
  explicit rather than silent.
- Does not store or transmit scan results anywhere other than the local
  files you specify with `--json` / `--html`.

## Recommended precautions when running active scans

- Run `--mode full` against staging/test environments, not production,
  whenever possible.
- Notify your own security/ops team before scanning shared
  infrastructure, even infrastructure you're authorized to test, so
  alerts aren't mistaken for a real attack.
- Always set a ZAP API key (`api.key=...`) and avoid exposing ZAP's API
  port beyond localhost/your lab network.
- Review ZAP's own documentation on
  [active scan rules](https://www.zaproxy.org/docs/desktop/start/features/ascan/)
  before your first full scan so you understand what it will do.

## Reporting a security issue in this project's code

If you find a bug in this wrapper itself (e.g. the authorization gate
can be bypassed unintentionally, or a report-writing path has a path-
traversal or injection flaw), please report it privately via GitHub's
"Report a vulnerability" feature on this repository rather than a public
issue.

## Vulnerabilities found using this tool

If a scan reveals a genuine vulnerability in an application you're
authorized to test:

1. Confirm it manually — ZAP, like all scanners, produces false
   positives.
2. Follow responsible/coordinated disclosure: report it to the
   application owner first and allow reasonable remediation time before
   any public disclosure.
3. Never use findings to access data or functionality beyond your
   authorized scope.

## Upstream project security

This wrapper depends on your own OWASP ZAP installation. For
vulnerabilities in ZAP itself, see the
[ZAP project's security page](https://www.zaproxy.org/security/).

## No warranty

This software is provided "as is", without warranty of any kind. See
[LICENSE](LICENSE).
