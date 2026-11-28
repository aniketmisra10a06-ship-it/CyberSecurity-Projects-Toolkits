# Security Policy

## Project Nature

This repository is **educational material** for a beginner ethical-hacking /
web-security curriculum ("Burp Suite Basics", lab #27). It ships a small
intentionally-vulnerable Flask practice application (`practice_app.py`) whose
entire purpose is to be probed with Burp Suite Community Edition. It is not
production software and carries none of the hardening a real application
would need.

## Supported Versions

| Component | Status |
|---|---|
| `practice_app.py` (this lab) | Educational only; "supported" only in the sense that the maintainers will keep it runnable for teaching purposes. No security patches are issued because its vulnerabilities are intentional and documented. |
| Burp Suite Community Edition | Third-party software from PortSwigger. For its security status, updates, and advisories, refer to PortSwigger directly: https://portswigger.net/burp |

## Scope

This policy covers only the files in this repository. It does **not** cover:

- Burp Suite itself (a PortSwigger product -- report issues to PortSwigger).
- Flask, or any other third-party library pulled in via `requirements.txt`
  (report issues to the respective upstream project).
- Any target you point Burp Suite at other than `practice_app.py` running on
  your own machine.

## Vulnerability Reporting (placeholder)

This is a learning-lab repository with no production deployment and no
user data. There is no live bug bounty or CERT process for it. If you spot a
problem with the *teaching content itself* (e.g. an exercise step that no
longer matches current Burp Suite UI, or a genuine bug in `practice_app.py`
that breaks the exercises), please open an issue in the project tracker /
contact the maintainer listed in the course materials. Do not use this
contact path for reports about Burp Suite or Flask -- see "Scope" above.

## Responsible Use Notes

- **Never expose `practice_app.py` beyond localhost.** The app binds to
  `127.0.0.1` by default and must stay that way. It has hardcoded demo
  credentials, an intentionally spoofable `role` parameter, and a
  brute-forceable 4-digit PIN endpoint with no rate limiting or lockout.
  None of this should ever be reachable from another host, a Wi-Fi network,
  or the public internet. Running it on `0.0.0.0` or behind a public
  reverse proxy would turn a safe classroom exercise into a real
  vulnerability.
- **Burp Suite is a dual-use tool.** It is the industry-standard proxy/
  interception tool for legitimate web application penetration testing, bug
  bounty work, and security research -- and the same features (Repeater,
  Intruder, etc.) can be used against systems you do not own or do not have
  permission to test. Only point Burp Suite at `practice_app.py` on your own
  machine, or at systems for which you have explicit, documented
  authorization to test. See the "Legal & Ethical Use" section of
  `README.md` for the full statement.
- **No real secrets.** The credentials and PIN in `practice_app.py` are
  teaching fixtures. Do not reuse them anywhere, and do not treat this app's
  "security" (or lack thereof) as representative of any real system's
  actual design.
- **Debug mode is off by default.** `practice_app.py` runs with
  `debug=False`. Do not flip this to `True` and then expose the app beyond
  localhost -- Flask's debugger allows arbitrary code execution if reachable
  by an attacker.
