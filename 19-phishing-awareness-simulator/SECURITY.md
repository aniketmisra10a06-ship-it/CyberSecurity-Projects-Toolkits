# Security Policy

## Supported versions

This is an educational demo project, not a maintained product. There are no
version branches and no ongoing security support. Treat it as a reference
implementation to learn from, adapt internally, or replace with a maintained
platform (see README) — not as something to run unmodified in production.

## Reporting a vulnerability

This repository does not handle real user data or real credentials in its
default configuration, so there is no live attack surface to disclose
against. If you are adapting this code internally and find a security issue
in your own deployment, report it through your organization's normal
internal security vulnerability-reporting process. If you are reporting an
issue with this reference code itself, open an issue in the project's
repository (placeholder — replace with your organization's actual reporting
channel/email before relying on this notice).

## Scope

In scope: this Flask application's own code (`app.py`, templates, static
assets) as reviewed in this repository.

Out of scope: anything about how a given organization deploys, hosts, or
operationalizes a fork of this code — that is the deploying organization's
own responsibility, and must follow its own change-management and security
review process.

## Dual-use and responsible-use statement

This code intentionally resembles a phishing kit, because a *simulated*
phishing exercise must look enough like a real one to be useful training.
That makes it dual-use, and the following constraints are non-negotiable
security controls, not suggestions:

1. **Authorized internal use only.** This tool may only be used by an
   organization's own security team, against its own employees, under a
   management- and (where applicable) HR/legal-approved internal
   security-awareness training program. It must never be used against
   anyone outside such a program — including people outside the
   organization, or employees who have not been enrolled in it. Using a
   phishing simulation (or any derivative of this code with the banner
   removed or a real brand substituted) against people who have not
   consented through such a program can violate computer-fraud,
   wiretap/interception, and fraud laws, in addition to being a serious
   breach of trust.

2. **No real-brand impersonation.** The simulated login page must always use
   a clearly fictional company name, logo text, and generic styling (as
   shipped — "Northwind Example Corp"). Do not swap in a real company's
   name, logo, color scheme, or page layout. Doing so turns this from a
   training exercise into brand impersonation / trademark and fraud
   exposure, and defeats the purpose of keeping the exercise recognizably
   safe to a well-informed reviewer.

3. **Never persist typed credentials — this is an enforced control, not just
   a promise.** The `/simulate/<campaign>/submit` route in `app.py` reads
   `request.form.get("username")` and `request.form.get("password")` only to
   immediately discard them; neither value is ever written to the SQLite
   database, a log file, or any outbound request. The database schema itself
   (`training_events`) has no column capable of holding credential content —
   only an event id, campaign slug, event type, and timestamp. If you modify
   this code, preserve this property: do not add any code path that writes
   submitted form values to disk, logs, or a third party.

4. **The training banner is a UX control, not a technical safeguard.** Its
   purpose is to make the exercise unmistakable to anyone who looks closely,
   and it is deliberately rendered in bright, high-contrast HTML on every
   page. It is not cryptographically or technically enforced — anyone with
   the source code could strip it out. Do not treat its presence as a
   guarantee against misuse of a modified copy; the guarantee instead comes
   from restricting who has access to this code and how it is deployed
   (see point 1).

## Standard web-application security notes

- **Change the demo admin password** (`TRAINER_DEMO_PASSWORD` environment
  variable / the `ADMIN_PASSWORD` default in `app.py`) before any use beyond
  a local test. The shipped default (`change-me-training-2026`) is
  intentionally weak and well-known from this repo.
- **Change `FLASK_SECRET_KEY`** to a long random value in any non-local
  deployment; the shipped default is a placeholder and must not be used for
  real session security.
- **Do not deploy this externally (i.e. reachable from the public internet)
  without further hardening.** As shipped, it has no rate limiting, no CSRF
  protection on the trainer-login/dashboard forms, no account lockout, and a
  single shared admin password rather than per-trainer accounts with MFA.
- **Use HTTPS and a real secrets manager in any real deployment.** Run this
  behind TLS termination (e.g. a reverse proxy with a valid certificate),
  and load secrets (`FLASK_SECRET_KEY`, `TRAINER_DEMO_PASSWORD`) from your
  organization's secrets manager or environment configuration, not from
  source code.
- **Prefer a maintained platform for anything beyond learning/demo use.**
  [GoPhish](https://getgophish.com/) (open source) and
  [KnowBe4](https://www.knowbe4.com/) (commercial) are purpose-built,
  actively maintained platforms for real phishing-simulation programs, with
  proper authorization workflows, audit trails, and support. Use one of
  those for any program affecting real employees at scale.
