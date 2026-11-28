# Security Policy

## Project Scope

This repository is **educational material** for project #29 of a beginner
"ethical hacking" curriculum: *Password Hash Cracking with Hashcat*. It
contains:

- `generate_hashes.py`: a stdlib-only Python tool that generates small,
  hashcat-compatible hash-list files and a wordlist from a **built-in list
  of fake, generic demo passwords** (e.g. `password123`, `hunter2`).
- A pre-generated `examples/` directory with sample output so learners can
  try the real `hashcat` tool immediately.
- A `README.md` walkthrough covering installation, hashcat "modes",
  dictionary and mask/brute-force attacks, and the security lesson behind
  the exercise.

This repository does **not** ship, embed, bundle, or reimplement the
`hashcat` binary itself. `hashcat` is third-party, open-source software
maintained by the hashcat project; install it separately per the README.

## Supported Versions

This is a static educational project, not a running service with ongoing
version support in the traditional sense. For clarity:

| Component                 | "Supported" status                                   |
|----------------------------|-------------------------------------------------------|
| `generate_hashes.py`        | Latest version in this repo (no older versions kept)  |
| `examples/` sample files    | Regenerable at any time via `generate_hashes.py`      |
| Hashcat itself              | Not part of this repo — use the latest stable release from the upstream hashcat project |

There are no "patch releases" of this lab; fixes land directly on the
default branch.

## Reporting a Vulnerability

This is a training repository with a very small attack surface (a single
stdlib Python script with no network access, no external input parsing
beyond CLI flags, and no credential storage). That said, if you find:

- A bug in `generate_hashes.py` that produces an incorrect or
  non-hashcat-compliant hash format,
- A way the script could be misused to process or leak real (non-demo)
  sensitive data,
- Any other security-relevant issue in this repository,

please open an issue in this repository describing the problem, or contact
the maintainer at: **security@example.invalid** (placeholder address —
replace with a real contact before any public distribution of this
curriculum).

Please do **not** use this placeholder process to report vulnerabilities in
`hashcat` itself — report those upstream to the hashcat project
(https://github.com/hashcat/hashcat/security).

## Responsible Use Notes

Hashcat is a legitimate, widely used, **dual-use** security tool. It is
used every day by:

- Penetration testers and security auditors recovering/cracking password
  hashes from a client's own systems, **under a signed authorization /
  scope of work**.
- Security researchers and educators teaching password-security concepts.
- Individuals attempting to recover their own forgotten credentials from
  data they legitimately own.

It can equally be misused to attack credentials that do not belong to you
and that you are not authorized to test. This project exists to teach the
**defensive lesson** (why weak hashing schemes fail) using a safe, fully
synthetic, fake dataset — not to facilitate unauthorized access.

Because of this dual-use nature, please observe the following when using
or extending this lab:

1. **Only ever use the fake demo passwords provided**, or other passwords
   you create yourself for testing, when working through this lab.
2. **Never commit real password hashes, real hash dumps, or real
   credential data** (yours or anyone else's) to this repository or to
   any git history. Treat `output/` (gitignored) as scratch space only.
3. If you adapt this tooling to audit a real system's password hashes,
   do so only **with explicit written authorization** and keep any real
   hash material entirely out of version control.
4. See the "Legal & Ethical Use" section of `README.md` for the full
   policy this project operates under.

## Disclosure of Fake Data

Every password, hash, and wordlist entry in `examples/` and produced by
`generate_hashes.py`'s built-in list is a well-known, generic "bad
password" example used throughout security training material. None of it
corresponds to a real account, real person, or real organization.
