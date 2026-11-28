# Security Policy

## Purpose and intended use

This app contains **intentionally vulnerable** endpoints for educational
purposes, meant to run locally on `127.0.0.1` only.

## ⚠️ Do not deploy this application

- Never expose this app to a real network or the internet. The vulnerable
  endpoints will execute attacker-supplied JavaScript in any visitor's
  browser, and `debug=True` enables Flask's interactive debugger, which is a
  remote-code-execution risk if ever reachable by untrusted users.
- Stored guestbook comments live only in an in-memory Python list for the
  life of the process — do not adapt this into a real guestbook without a
  proper database, auth, and output escaping throughout.
- Do not paste real, sensitive data into the vulnerable guestbook form, even
  locally — treat the whole app as a sandbox.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

The XSS in `/reflected/vulnerable` and `/guestbook/vulnerable` is intentional
and documented — no need to report that. If you find an **unintended** issue
(e.g., something that escapes the local-only scope of the demo, or lets it
affect the host beyond the in-memory comment list):

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: xss-vulnerabilities`.

## Known limitations

- Uses Flask's development server, not suitable for production use.
- No Content-Security-Policy header is set anywhere in this demo (even on the
  "safe" routes) so that the focus stays on output escaping; a real
  application should layer CSP on top of escaping, not instead of it.
- `debug=True` is enabled for a better learning experience and must never run
  on a publicly reachable instance.
