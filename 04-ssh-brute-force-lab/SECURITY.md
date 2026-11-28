# Security Policy

## Purpose and intended use

This project is a **lab exercise**, not a general-purpose attack tool. It is
designed to run entirely against a disposable local SSH server
(`local_test_ssh_server.py`) bound to `127.0.0.1`, so you can observe
credential-testing mechanics without touching any real system.

## ⚠️ Legal and ethical notice — read before using

Attempting to log into an SSH service you do not own or do not have
**explicit, written authorization** to test is illegal in most jurisdictions
(e.g., under the U.S. Computer Fraud and Abuse Act, the UK Computer Misuse
Act), regardless of whether the attempt succeeds. This applies even to
"just testing" a friend's server or a company's system without a signed
authorization.

### Built-in restriction (not a suggestion)

`ssh_credential_tester.py` calls `is_allowed_target()` before doing anything
else, and **exits immediately** if the resolved target IP is not RFC 1918
private or loopback. There is intentionally no command-line flag to bypass
this. If you have a legitimate, authorized engagement against a public host,
use an established, audited tool (e.g., Hydra) under your engagement's rules
of engagement — this learning script is not built or vetted for that.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: ssh-brute-force-lab`.

Of particular interest: any way to make `is_allowed_target()` incorrectly
classify a public address as private/loopback (e.g., via DNS rebinding,
IPv6 edge cases) — that would be treated as a real bug in this project, since
it undermines the one safety control it relies on.

## Handling the lab server

- `local_test_ssh_server.py` binds explicitly to `127.0.0.1` — do not modify
  it to bind to `0.0.0.0` or a real interface; it has no production-grade
  security (no logging, no lockout, a generated-at-runtime host key) and is
  not safe to expose to any real network.
- Never reuse the "weak" lab password for any real account.

## Known limitations

- `is_allowed_target()` resolves hostnames via `socket.gethostbyname`, which
  only returns an IPv4 address and could be tricked by unusual DNS setups —
  another reason to only ever point this at literal `127.0.0.1` /
  private-range IPs you've verified yourself.
- No TOFU host-key verification is enforced (`AutoAddPolicy`), appropriate
  only for this throwaway lab context, never for real SSH clients.
