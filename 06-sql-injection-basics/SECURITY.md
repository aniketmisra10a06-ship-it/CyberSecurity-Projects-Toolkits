# Security Policy

## Purpose and intended use

This app contains an **intentionally vulnerable** endpoint for educational
purposes. It is meant to run locally on `127.0.0.1` with Flask's debug server,
against a throwaway in-memory database it seeds itself with fake data.

## ⚠️ Do not deploy this application

- **Never** expose this app to a real network, the internet, or any
  multi-user environment. `/vulnerable/login` is deliberately broken and
  `app.run(debug=True)` enables the Werkzeug debugger/reloader, which itself
  is a remote-code-execution risk if ever reachable by untrusted users.
- Do not reuse `app.py`'s patterns (string-built SQL, no auth, debug mode) in
  any real application — the "safe" endpoint shows the *query* fix, but the
  app as a whole still has no authentication, sessions, CSRF protection, or
  production hardening, by design, to keep the lesson focused.
- All seeded data (`alice`, `bob`, `admin` + passwords) is fake demo data
  hardcoded in `seed()` — do not substitute real credentials.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

Reports about the *intentional* vulnerability in `/vulnerable/login` are not
needed — that's the point of the project, and it's documented in the README.

If you find an **unintended** issue (e.g., something that lets the demo app
affect the host system beyond its in-memory DB, or a dependency CVE):

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: sql-injection-basics`.

## Known limitations

- Uses Flask's built-in development server (`app.run`), which is explicitly
  documented by Flask as unsuitable for production.
- `debug=True` is enabled on purpose for a nicer learning experience (auto
  reload, tracebacks) — this must never be enabled on an app reachable by
  anyone other than you, on your own machine.
- The in-memory SQLite database is wiped whenever the process restarts; use
  `/reset` to reseed it at any time.
