# Security Policy

## Project scope

This project (`23-firewall-evasion-guide`) is an **educational** resource
within a beginner "ethical hacking" / pentesting curriculum. It consists
of:

- `evasion_scan.py`, a thin CLI wrapper that shells out to the real,
  independently-maintained `nmap` tool to construct standard,
  publicly-documented evasion command lines, and
- Documentation (`README.md`) explaining those techniques conceptually.

It implements **no novel scanning, exploitation, or evasion capability**
of its own — all actual network behavior comes from the system `nmap`
binary, which is out of scope for this policy (see "Vulnerability
reporting" below for where upstream nmap issues belong).

## Supported versions

| Component | Version | Supported |
|---|---|---|
| `evasion_scan.py` | latest (this repo) | Yes, educational support only |
| Python | 3.7+ | Yes |
| nmap | any recent release (7.x recommended) | External dependency — see upstream project |

This is a teaching artifact, not production security tooling. There is no
long-term support guarantee, formal release cadence, or SLA.

## Vulnerability reporting

- **Issues in this wrapper script or documentation** (e.g. unsafe
  argument handling, a bug that lets `--dry-run` accidentally execute a
  scan, misleading/incorrect technique explanations): please open an
  issue in this project's repository, or contact the maintainer listed
  in the project's repository metadata.
- **Issues in `nmap` itself** (the underlying scanning engine) are out of
  scope for this project. Report those to the Nmap Project directly via
  their official channels (see https://nmap.org/).
- This is a learning-lab project maintained on a best-effort basis;
  there is no bug bounty and no guaranteed response time. Please do not
  submit reports expecting a formal disclosure process beyond a
  good-faith review.

## Scope

In scope for reports against this project:

- The `evasion_scan.py` wrapper's argument parsing, command construction,
  and safety gating (the `--i-have-authorization` / `--dry-run` logic).
- Documentation accuracy in `README.md`.

Out of scope:

- `nmap` itself and any of its underlying scan engines or flags.
- Any target system a user chooses to point this tool at — that is
  entirely the user's responsibility (see below).
- Network infrastructure, firewalls, or IDS/IPS products referenced
  conceptually in the documentation.

## Responsible use (dual-use disclosure)

This tool is **dual-use**: the same techniques that help a penetration
tester evade detection during an authorized engagement can be misused to
evade detection during an *unauthorized* intrusion. That dual-use nature
is exactly why this project exists in an educational curriculum — to
teach both the offensive mechanics and the defensive countermeasures
together (see `README.md`, Section 10).

By using this project you agree to:

1. **Only run live (non-dry-run) scans** against:
   - `scanme.nmap.org` (the Nmap Project's own public, lightly-scanned
     test target), used lightly and responsibly, **or**
   - Systems and networks you personally own, **or**
   - Systems covered by a signed, written penetration-testing
     authorization / rules-of-engagement document that you hold before
     you scan.
2. Treat the `--i-have-authorization` flag as a **personal affirmation**,
   not a technical permission control. The script cannot verify your
   authorization; you are solely responsible for having it before you
   pass that flag.
3. Comply with all applicable laws in your jurisdiction (e.g. computer
   misuse / unauthorized access statutes) and any applicable
   organizational policy, even when using `--dry-run` in a shared or
   monitored environment.
4. Not use this project, or knowledge gained from it, to attack, disrupt,
   or gain unauthorized access to any system.

Misuse of this software is solely the responsibility of the person doing
it. The authors and maintainers of this educational project disclaim all
liability for misuse, consistent with the MIT License's "as is"
disclaimer.
