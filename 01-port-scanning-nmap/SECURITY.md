# Security Policy

## Purpose and intended use

This tool performs active network reconnaissance (port scanning). It is built
for:
- Learning how scanning works
- Auditing **your own** systems/lab network
- Practicing against `scanme.nmap.org`, which is explicitly offered by the
  Nmap project for this purpose

## ⚠️ Legal and ethical notice

Scanning or probing a computer system without the owner's explicit, informed
authorization is illegal in many countries (e.g., under the U.S. Computer
Fraud and Abuse Act, the UK Computer Misuse Act, and equivalent laws
elsewhere), even if no damage occurs. **You are solely responsible for
ensuring you have written permission to scan any target you point this tool
at.** The built-in authorization prompt is a reminder, not a legal safeguard —
removing or bypassing it does not make unauthorized scanning legal.

Recommended safe targets:
- `127.0.0.1` / `localhost`
- Hosts on a private lab network you control (e.g., a home VM lab, a
  dedicated Capture-The-Flag range)
- `scanme.nmap.org`, within Nmap's documented, reasonable-use limits

## Supported versions

This is an educational single-version project; there are no older versions
receiving security patches. Always use the latest copy from the repository.

## Reporting a vulnerability in this tool

If you find a security issue in the *tool itself* (e.g., command injection
via a crafted `--target`/`--ports` value, unsafe handling of Nmap output),
please report it privately rather than opening a public issue:

- Open a **private security advisory** on the repository (GitHub: *Security →
  Advisories → Report a vulnerability*), or
- Email the maintainer listed in the repository's profile with the subject
  `SECURITY: port-scanning-nmap`.

Please include: the version/commit, steps to reproduce, and the impact you
observed. We aim to acknowledge reports within 5 business days.

## Known limitations

- Input to `--target`/`--ports` is passed to `python-nmap`, which shells out
  to the `nmap` binary; do not expose this script to untrusted remote input
  (e.g., behind a public web form) without additional input sanitization.
- The authorization check is heuristic (private/loopback IP detection) and
  can be bypassed with `--i-have-permission`. It exists to prompt reflection,
  not to enforce policy.
- No rate limiting is applied to the socket fallback scan; be considerate of
  target systems and intermediate network equipment.
