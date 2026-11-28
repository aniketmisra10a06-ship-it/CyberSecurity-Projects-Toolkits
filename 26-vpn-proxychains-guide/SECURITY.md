# Security Policy

## Project Nature

This is project #26 of a beginner-level, educational "ethical hacking"
curriculum. It teaches the standard, widely-documented concepts behind:

- Connecting to an isolated practice/lab network over an OpenVPN tunnel
  (as used by platforms like Hack The Box and TryHackMe).
- Routing a tool's TCP traffic through a SOCKS5/HTTP proxy chain with
  `proxychains`/`proxychains-ng` (e.g. through a local Tor listener)
  during an **authorized** security engagement.

It is **documentation and sample configuration**, not a production
security product, and should be treated accordingly.

## Supported Versions

| Component                     | Status                              |
|--------------------------------|--------------------------------------|
| `check_proxy_setup.py`         | Educational reference, maintained on `main` only |
| `examples/sample-client.ovpn`  | Placeholder sample, not a real/working config |
| `examples/proxychains.conf`    | Sample config, intended to be copied/adapted |

There are no numbered releases to track; only the latest version of the
`main` branch is considered "supported" in the sense of receiving fixes.

## Reporting a Vulnerability

This is a learning project, not a monitored production service, but if
you find a genuine issue (e.g. the script crashes unexpectedly, handles
untrusted input unsafely, or a doc/config encourages an unsafe practice):

- Open an issue in this project's repository, or
- Contact the maintainer at: **security@example.invalid** (placeholder
  address -- replace with a real contact if you fork/adopt this project).

Please do **not** use this placeholder address to report vulnerabilities
in real third-party software such as OpenVPN, proxychains-ng, Tor, or
`requests` itself -- report those upstream to their respective projects.

There is no bug bounty associated with this educational project.

## Scope

In scope for reports:

- Bugs in `check_proxy_setup.py` (crashes, unhandled exceptions, unsafe
  handling of its own command-line arguments or responses).
- Clearly incorrect or misleading guidance in `README.md` that could lead
  a learner to do something unsafe or illegal by mistake.
- Accidental inclusion of real credentials, keys, or proxy/VPN
  endpoints anywhere in this repository (there should be none -- see
  below).

Out of scope:

- Vulnerabilities in OpenVPN, Tor, proxychains-ng, or any other
  third-party software this project merely documents the use of --
  report those to their own upstream projects.
- Anything related to using this project's concepts against systems you
  do not have explicit, written authorization to test.

## Responsible-Use Notes

- `examples/sample-client.ovpn` is **intentionally fake**: it contains no
  real server hostname, certificate, or private key material, and is
  safe to view, copy, and commit. It will not successfully connect to
  anything.
- **Never commit a real `.ovpn` file, certificate, or private key** to
  this or any other version-controlled repository. Real lab/VPN
  credentials are effectively login credentials and should be handled
  with the same care (kept local, rotated if ever exposed, excluded via
  `.gitignore`). This repo's `.gitignore` pre-emptively ignores common
  real-credential extensions (`*.key`, `*.crt`, `*.pem`, `*.ovpn`, etc.)
  while explicitly re-allowing the one known-fake sample file.
- **Tor / proxy misuse disclaimer:** the proxy-routing techniques
  documented here (proxychains, SOCKS5 chaining, Tor) are general-purpose
  privacy and lab-access tools with many legitimate uses. Using them to
  attack, scan, or access systems you are not explicitly authorized to
  test is illegal in most jurisdictions regardless of the tooling
  involved, and is explicitly out of scope and not endorsed by this
  project. See the "Legal & Ethical Use" section of `README.md` for
  details.
