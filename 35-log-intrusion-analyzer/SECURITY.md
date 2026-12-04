# Security Policy

## Purpose and scope of this tool

**Network Log Intrusion Analyzer** is a purely defensive, read-only
analysis tool. It:

- Reads local log files you already have access to (your own servers'
  access logs, your own SSH auth logs, your own firewall/export logs).
- Makes **no network connections of any kind**.
- Performs **no scanning, no active probing, and no exploitation**.
- Produces heuristic findings meant to direct a human analyst's
  attention, not automatic verdicts or automatic blocking actions.

There is effectively no "unauthorized use" surface for this tool beyond
the general principle that you should only analyze logs you're
authorized to access (e.g. your own systems', or a client's under a
signed engagement/NDA) — which is true of log analysis generally, not
specific to this tool.

## Accuracy and limitations — read before acting on findings

This tool uses **simple, explainable heuristics** (regex pattern
matching and count/threshold rules), not machine learning or a
vulnerability database. This means:

- **False positives are expected and normal.** A legitimate user
  mistyping a password five times, an internal vulnerability scanner you
  run yourselves, or a search engine bot crawling many 404'd old URLs
  can all trigger findings. Always investigate before acting (e.g.
  before blocking an IP or opening an incident).
- **False negatives are also expected.** A sophisticated, low-and-slow
  attacker who spaces out login attempts beyond the detection window, or
  who obfuscates payloads in ways the regex patterns don't catch, will
  not be flagged. This tool is a triage aid, not a complete intrusion
  detection system (IDS/IPS) — consider it a complement to, not a
  replacement for, tools like Suricata, Zeek, Wazuh, or a commercial
  SIEM.
- **Timestamps depend on log format assumptions.** The SSH parser
  assumes the current year unless you pass `--year` explicitly handling
  via its `year` parameter in code; syslog-format timestamps don't
  include a year, so logs spanning a December-to-January boundary need
  care.

## Handling log data responsibly

Logs often contain sensitive information: user IPs (which may be
personal data under regulations like GDPR), usernames, and sometimes
accidentally-logged credentials or session tokens in URLs (especially
if the "SQLi/XSS payload" findings surface a real attacker's attempt
containing other users' leaked data). When using this tool:

- Treat generated JSON/HTML reports with the same sensitivity as the
  source logs — don't commit them to public repositories or share them
  outside your authorized team.
- Redact or avoid collecting full request paths/query strings beyond
  what's needed if your logs may contain customer PII in query
  parameters.
- Follow your organization's and applicable law's data-retention and
  handling requirements for security log data.

## Reporting a security issue in this project's code

If you find a bug in this tool itself (e.g. a ReDoS-vulnerable regex
pattern, a path that could cause the CLI to read arbitrary files it
shouldn't, or a flaw in report rendering that could enable HTML/script
injection if an attacker crafts a malicious log line specifically to
exploit the HTML report), please report it privately via GitHub's
"Report a vulnerability" feature on this repository rather than a public
issue. (Note: `report.py` does HTML-escape all dynamic values before
writing the HTML report specifically to mitigate this risk — if you find
a bypass, that's exactly the kind of issue to report.)

## Acting on findings

If this tool surfaces what looks like a genuine ongoing attack against
infrastructure you operate:

1. Validate manually — check the full context around the flagged lines.
2. Follow your organization's incident response process.
3. Only take action (blocking IPs, disabling accounts, rotating
   credentials) within your own authority/scope.
4. If the activity appears to originate from infrastructure you don't
   control and you believe it constitutes a genuine attack on your
   systems, consider reporting it to the source's abuse contact
   (commonly `abuse@<provider>`) or relevant authorities, following your
   organization's established process.

## No warranty

This software is provided "as is", without warranty of any kind. See
[LICENSE](LICENSE). This tool's findings are not a substitute for
professional security monitoring or incident response.
