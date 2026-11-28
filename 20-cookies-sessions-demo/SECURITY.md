# Security Policy

This is project #20 in a beginner ethical-hacking / web-security teaching
curriculum: **"Understanding Cookies and Sessions."** It is an educational
demo app, not production software.

## Supported Versions

This is a single-version educational project. There are no maintained
release branches and no ongoing security patch cadence — treat the `main`
branch as the only "supported" version.

| Version | Supported |
| ------- | --------- |
| main    | Yes (educational use only) |

## Scope

This policy covers the demo Flask application in this repository
(`app.py`, `templates/`, `static/`). It intentionally includes a built-in
"insecure mode" (missing `HttpOnly`/`Secure`/`SameSite`, predictable session
IDs) as a **teaching aid**. Reports about that intentional, documented
insecure-mode behavior are not vulnerabilities — they are the lesson.

Out of scope:
- Anything about the insecure-mode demo working "as designed" (no HttpOnly,
  no Secure, predictable session IDs, in-memory session store).
- Flask, Werkzeug, or Python itself — report those upstream.
- Any deployment of this app outside of `localhost` / a local teaching
  environment (see Responsible Use below) — such deployments are not a
  supported or intended use of this project.

## Reporting a Vulnerability

If you find a genuine security issue in this project that is **not** part of
the intentional insecure-mode teaching material (for example, a bug in the
"secure mode" code that undermines its stated protections, or a bug that lets
the insecure demo affect the secure demo), please report it privately:

- Open a private security advisory on the repository's GitHub "Security"
  tab, or
- Email the maintainer at `security@example.invalid` (placeholder — replace
  with a real contact before any public release).

Please include: steps to reproduce, the affected route/file, and what you
expected vs. observed. This is a small educational project maintained on a
best-effort basis; there is no bug bounty and no guaranteed response time,
but reports will be read and acknowledged.

## Responsible Use

- **This app is a local teaching tool.** Run it only on `localhost` or in an
  isolated lab/classroom network you control.
- **Never deploy the "insecure mode" routes (`/login/insecure`,
  `/dashboard/insecure`) on any public, shared, or production server.** They
  deliberately omit `HttpOnly`, `Secure`, and `SameSite`, and use predictable
  session IDs — exactly so a learner can observe a vulnerable pattern. On
  the open internet, this would be a real, exploitable weakness.
- Demo credentials (`alice`/`bob` with hardcoded passwords) are public in
  this repository by design. Do not reuse them, and do not wire this app up
  to any real user data or real authentication backend.
- If you adapt this code for a public-facing app, remove the insecure-mode
  routes and hand-rolled session logic entirely, and rely on Flask's signed
  sessions (or a vetted session library) configured per the "secure mode"
  example, with `SESSION_COOKIE_SECURE=True` behind HTTPS.
