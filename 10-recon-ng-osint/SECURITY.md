# Security Policy

## Purpose and intended use

This project automates **passive** OSINT recon (public-record lookups —
WHOIS, public subdomain-discovery APIs) via Recon-ng. It does not perform
active scanning, exploitation, or any interaction with the target's own
infrastructure beyond what a public API/WHOIS query already does.

## ⚠️ Legal and ethical notice

- Only run recon against a domain you **own** or have **explicit written
  authorization** to research (e.g., a signed penetration-testing agreement
  naming that domain in scope).
- Even "passive" OSINT can surface sensitive information (employee names,
  email formats, infrastructure details) — handle any output responsibly and
  only share it with people authorized to see it.
- Some Recon-ng modules call third-party APIs (e.g., HackerTarget); using
  them may be subject to that third party's own terms of service and rate
  limits, independent of this project.

## Supported versions

This project (the wrapper/resource scripts) is educational and
single-version. **Recon-ng itself** is a separately maintained upstream
project — always install the latest release from
https://github.com/lanmaster53/recon-ng and watch its own security advisories.

## Reporting a vulnerability

For issues in **this wrapper** (`run_recon.py`, the `.rc` script):
- Open a **private security advisory** on this repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: recon-ng-osint`.

For issues in **Recon-ng itself**, report them upstream via the Recon-ng
project's own security/issue process — this project does not vendor or
modify Recon-ng's code.

## Known limitations

- `src/run_recon.py` shells out to the `recon-ng` binary and writes a
  temporary resource-script file containing the domain you pass; the domain
  argument is not extensively sanitized beyond basic CLI argument handling —
  don't feed it untrusted input.
- API-backed modules (e.g., `hackertarget`) depend on third-party service
  availability/rate limits outside this project's control.
- No results are encrypted at rest; CSV reports land in `./output/` in plain
  text (excluded from git via `.gitignore`).
