# Security Policy

## About this project

Byte Harbor CTF is an **intentionally vulnerable educational application**,
built as the capstone project of a beginner ethical-hacking curriculum. It
exists to teach, in a hands-on way, how insecure cookie/session handling
and "security through obscurity" encoding can be exploited — and how to fix
them. See the "Security Considerations" section of [README.md](README.md)
for a full breakdown of each intentional weakness and its real-world fix.

**Because every vulnerability in this app is intentional and documented,
please do not report the challenge's own puzzle mechanics (the forgeable
`harbor_session` cookie, the ROT13+base64 "obfuscated" flag, the lack of
`Secure`/`HttpOnly` cookie flags, use of the Flask dev server, etc.) as
security issues** — those are the lesson, not bugs. See
[SOLUTION.md](SOLUTION.md) for confirmation of exactly how the challenge is
meant to be solved.

## Supported versions

This is a static, single-purpose educational project, not a maintained
service with ongoing releases. There is only one version at any time — the
code currently in this repository/folder.

| Component | Status |
|---|---|
| App as published here | Educational use only — not maintained as a security-hardened product |

There are no "supported" vs "unsupported" historical versions to track;
treat the current contents of this folder as the only relevant version.

## Reporting a vulnerability

If you find an issue that is **not** one of the intentional teaching
vulnerabilities described in `README.md` — for example, a bug that lets
someone escape the sandboxed container, crash the app in a way unrelated
to the challenge design, or any flaw in the surrounding infrastructure
(`Dockerfile`, `docker-compose.yml`, dependency versions) rather than the
challenge logic itself — please report it so it can be addressed:

- **Where to report:** open an issue in this project's repository (or, if
  distributed outside of version control, contact the maintainer/instructor
  who provided you this curriculum material).
- **What to include:** a clear description of the issue, steps to
  reproduce, and why it falls outside the intended challenge design (i.e.
  not one of the documented teaching vulnerabilities).
- **Response time:** this is a volunteer/educational project maintained on
  a best-effort basis; there is no guaranteed SLA for triage or fixes.

Please do **not** use this reporting channel to submit the flag or ask for
solution help — see [SOLUTION.md](SOLUTION.md) for the full walkthrough.

## Scope

In scope for security reports:
- The infrastructure around the challenge (Dockerfile, dependency
  versions, container configuration).
- Any way to break out of the intended challenge sandbox (e.g. path
  traversal unrelated to the cookie/encoding lessons, container escape,
  etc.).

Out of scope (these are the challenge, by design):
- The forgeable `is_admin` cookie and lack of server-side session
  verification.
- The ROT13 + base64 "obfuscated" flag being recoverable by anyone who can
  reach `/static/console.js` or `/api/console/status`.
- Use of Flask's development server instead of a production WSGI server.
- Cookies set without `Secure`/`HttpOnly` flags.
- Any hint deliberately placed in response headers or HTML comments.

## Responsible use

This application is meant to be run **locally or in an isolated lab
environment that you control** — never exposed to the public internet or
to a network of users who have not opted into the exercise. See
"Legal & Ethical Use" in [README.md](README.md) for full details. Do not
use the techniques demonstrated here against any system you do not have
explicit, documented authorization to test.
