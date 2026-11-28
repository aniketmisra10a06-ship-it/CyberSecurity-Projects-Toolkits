# Security Policy

## Purpose and intended use

This honeypot grants **no real functionality** by design — it only sends a
banner/fake response and logs whatever the connecting client sends. It is
meant for learning and for monitoring networks you own/administer.

## ⚠️ Before binding beyond localhost

By default, `--bind` is `127.0.0.1`, which is safe to run on any machine —
nothing outside that machine can reach it.

If you bind to `0.0.0.0` or a real network interface so the honeypot is
reachable from your LAN or the internet:
- Only do this on infrastructure you **own or administer**, and ideally on a
  network segment isolated from real production systems (a honeypot that
  shares a subnet with real services can itself become a pivot point if
  someone finds an unexpected bug in it).
- Be aware that exposing any listening service to the internet — even a fake
  one — will attract traffic from automated scanners within minutes; that is
  expected and is the point, but make sure you're prepared to review/rotate
  logs responsibly (see below).
- Running honeypots on IP space you don't control, or presenting a decoy
  service in a way designed to deceive specific third parties outside a
  monitoring/research context, can raise legal/ethical issues depending on
  jurisdiction and intent — when in doubt, keep it on infrastructure and IP
  ranges clearly yours.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

This honeypot parses raw bytes from untrusted, internet-facing (if you choose
to expose it) connections — handle reports of parsing bugs, crashes, or
resource-exhaustion issues seriously:

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: honeypot`.

## Known limitations

- No rate limiting or connection caps — a flood of connections could exhaust
  threads/file descriptors (a real DoS risk if exposed publicly). Consider
  adding a connection-rate limiter before any public-facing deployment.
- Logs (`logs/honeypot.log`) can grow unbounded and may contain attacker-
  supplied data (including attempted exploit payloads) — treat the log file
  itself as untrusted content, don't blindly execute or `eval()` anything
  recovered from it, and rotate/archive it periodically.
- The service handlers are intentionally minimal (banner + log) and do not
  implement the real SSH or HTTP protocols, so they will not fool a
  sophisticated attacker running protocol-aware tooling for long.
