# Security Policy

## Purpose and scope (read before adapting this)

This kit is a minimal, **localhost-only** teaching aid for the mechanics of a
phishing-simulation click-tracking flow. By design it:
- Uses a **fictitious** brand ("Nimbus Cloud Suite") — never a real company,
  product, or login page
- **Never asks for or stores credentials**, personal data, or any sensitive
  information — the "success" condition is a link click, nothing more
- **Does not send email** — you generate static HTML pages and distribute
  them yourself through a channel you already control
- **Binds only to `127.0.0.1`** — `server.py` must not be modified to bind to
  `0.0.0.0` or exposed via port forwarding/tunneling

## ⚠️ Legal and ethical notice

Running a phishing simulation against real people, even internally, without
their organization's documented authorization (and, in many contexts, prior
leadership/legal/HR sign-off) can violate workplace policy, privacy law, or
computer-misuse law depending on jurisdiction. This kit is intended for:
- **Individual, self-directed learning** (e.g., clicking your own generated
  links to see the mechanism)
- **A supervised classroom/workshop exercise** where participants know in
  advance they'll be practicing with a simulation tool and generate/click
  their own links

Do **not** adapt this to impersonate a real brand, add credential capture, or
distribute it outside a context where every recipient has consented to and
is aware of the exercise. See the README's "Scaling this up" section for how
a real organizational program should be run instead (dedicated platforms,
documented authorization, no real-brand impersonation, no password capture).

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: phishing-awareness-simulation`.

Of particular interest: any change that would let the landing page collect
more than a name + timestamp, or any way the server could be reached from
outside `127.0.0.1` without the user deliberately reconfiguring it.

## Known limitations

- `data/clicks.json` stores whatever string you pass as `--recipients`,
  unsanitized beyond Flask/Jinja's default auto-escaping on render; don't
  feed it untrusted input.
- No authentication on `/results` — anyone who can reach `127.0.0.1:5050` on
  your machine can view the click log. Fine for a solo/local exercise; not
  suitable as-is for any shared or networked deployment.
- Uses Flask's development server, not intended for production/multi-user use.
