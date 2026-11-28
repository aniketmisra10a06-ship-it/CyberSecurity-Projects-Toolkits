# Security Policy

## Project Nature

This repository is an **educational, intentionally-vulnerable** application
built for a beginner ethical-hacking curriculum (Project 22: "SQLmap Usage
for SQL Injection"). `vulnerable_app.py` contains SQL injection vulnerabilities
**on purpose**, as a safe, local, self-contained practice target for the
`sqlmap` tool. `fixed_app.py` is the corresponding safe reference
implementation.

Because the vulnerabilities are intentional, **please do not file a
vulnerability report for the SQL injection in `vulnerable_app.py` itself** --
that is the entire point of the lab. Reports about anything else (e.g. a flaw
in `fixed_app.py`, something that would let the vulnerable app's bugs affect
systems outside of this lab, or a problem with the project's documentation)
are welcome.

## Supported Versions

| File               | Status                         | Notes                               |
| ------------------ | ------------------------------ | ------------------------------------ |
| `vulnerable_app.py` | Educational only, unsupported  | Intentionally insecure, do not harden |
| `fixed_app.py`      | Reference / supported          | Demonstrates the secure pattern       |
| `setup_db.py`       | Supported                      | Generates fake demo data only        |

There is no production "version" of this project -- it exists only for local,
offline, hands-on learning.

## Scope

In scope for reports:
- Issues that could cause `fixed_app.py` (the safe reference app) to be
  injectable.
- Issues that would let the lab affect anything outside of the local
  `lab.db` SQLite file and the local Flask process (e.g. path traversal,
  arbitrary file write, code that reaches outside the project directory).
- Documentation that gives unsafe or misleading advice about using `sqlmap`.

Out of scope (expected, by design):
- SQL injection in `vulnerable_app.py` itself.
- Weak/plaintext demo passwords and fake secrets seeded by `setup_db.py`.
- The app running in Flask debug mode, binding only to `127.0.0.1`.

## Reporting a Vulnerability

This is a learning repository without a dedicated security team. If you find
an in-scope issue (see Scope above), please open an issue in this repository
describing:

1. What you found and why it's in scope.
2. Steps to reproduce.
3. Suggested fix, if you have one.

(Placeholder: if this project is hosted somewhere with private reporting,
e.g. GitHub's "Report a vulnerability" flow, prefer that over a public issue.)

There is no bug bounty associated with this project.

## Responsible Use

This lab is a **dual-use security tool pairing**: a deliberately vulnerable
web app, and instructions for using `sqlmap`, a real, powerful, automated
SQL injection and database takeover tool. Please follow these rules:

1. **Never expose `vulnerable_app.py` to any network you do not fully
   control.** It must only ever listen on `127.0.0.1` (localhost). Do not
   port-forward it, do not run it on a shared/cloud host, do not disable the
   `host="127.0.0.1"` binding.
2. **Never run `sqlmap` (or any other pentesting tool) against any system
   you do not own or do not have explicit, written authorization to test.**
   This includes this lab app if you ever deviate from running it locally.
3. Treat `sqlmap` like any other dual-use penetration-testing tool: it is
   legal and valuable for authorized testing and education, and illegal to
   use against systems without authorization. See `README.md`'s
   "Legal & Ethical Use" section for details.
4. Do not reuse the fake credentials, fake API keys, or code patterns from
   this lab in any real application.
