# Security Policy

## Purpose and scope of this tool

**OpenVAS / GVM Scan Automation** is an orchestration layer around your
own Greenbone Vulnerability Management / OpenVAS installation. It is
intended for:

- Owners/operators of infrastructure running scheduled, repeatable
  vulnerability scans against systems they control.
- Security professionals operating under explicit, documented
  authorization.

It performs no scanning logic of its own — OpenVAS/gvmd's scan engine
does all probing and detection. This tool only automates the
create-target / create-task / poll / fetch-report workflow via the GMP
protocol.

## Authorized use policy

By using this tool you agree to only create targets/tasks for:

1. Infrastructure you personally own or administer, **or**
2. Infrastructure for which you hold current, written authorization to
   perform vulnerability scanning, **or**
3. Isolated lab/training environments you control.

**OpenVAS active scans send real vulnerability-probe traffic** (version
checks, authenticated and unauthenticated checks depending on your scan
config, and in some configs limited safe-exploit checks for
confirmation). This can:

- Generate substantial network traffic.
- Occasionally cause instability on fragile, embedded, or industrial
  control devices that were not designed to handle unexpected traffic —
  use a lighter scan config (e.g. "Discovery" or "System Discovery")
  and extra caution on such networks.
- Trigger security monitoring/alerting at the target organization if run
  without coordination.

Scanning systems without authorization may violate laws such as the U.S.
CFAA, UK Computer Misuse Act, and equivalent statutes elsewhere,
regardless of intent.

## Built-in safety limits

- Requires an interactive, typed authorization confirmation before every
  scan, unless `--yes-i-own-this` is explicitly passed for scripted use
  against infrastructure you already control.
- Defaults to GVM's standard `"Full and fast"` scan config rather than
  more aggressive options; you choose any config explicitly via
  `--scan-config`.
- Prompts for the GVM password via `getpass` by default rather than
  accepting it as a bare CLI argument (which would leak into shell
  history / process listings).
- Does not store credentials anywhere; they exist only in memory for the
  duration of the run.

## Recommended precautions

- Use a **dedicated, least-privilege GVM user** for automated scanning
  rather than the admin account where possible.
- On networks with sensitive or fragile devices (medical, industrial,
  IoT), use a non-intrusive discovery scan config first, and consult the
  device vendor's guidance before running a full vulnerability scan.
- Coordinate with your own security/ops team before scheduled scans of
  shared infrastructure, even infrastructure you're authorized to scan.
- Keep your GVM feed (vulnerability test definitions) up to date via
  Greenbone's standard feed-sync process so results are current.

## Reporting a security issue in this project's code

If you find a bug in this tool itself (credential handling, the
authorization gate, report parsing/XML handling), please report it
privately via GitHub's "Report a vulnerability" feature on this
repository rather than a public issue.

## Vulnerabilities found using this tool

If a scan reveals a genuine, exploitable vulnerability in a system
you're authorized to test:

1. Validate findings manually — automated scanners, including OpenVAS,
   can produce false positives, particularly for version-based checks.
2. Follow responsible/coordinated disclosure practices: notify the
   system/application owner first and allow reasonable remediation time
   before any public disclosure.
3. Keep scan reports (which may contain sensitive infrastructure
   details) access-controlled; don't commit them to public repositories.

## Upstream project security

This tool depends on your own Greenbone/OpenVAS installation and the
`python-gvm` library. For vulnerabilities in those components, see:

- Greenbone security advisories: https://www.greenbone.net/en/security-advisories/
- python-gvm issues: https://github.com/greenbone/python-gvm/security

## No warranty

This software is provided "as is", without warranty of any kind. See
[LICENSE](LICENSE).
