# Security Policy

## Purpose and intended use

This is a purely defensive, educational quiz tool. It reads a local JSON file
of scenarios and runs entirely offline, with no network calls, no data
collection, and no capability to target or contact anyone.

## Scope

There is intentionally no "offensive" functionality here (no email sending,
no link generation, no data collection about quiz-takers). If you're looking
for a hands-on, lab-only phishing simulation to pair with this quiz, see
project **11 · Email Phishing Awareness Simulation** in this collection,
which has its own, stricter `SECURITY.md`.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting an issue

This tool has a minimal attack surface (local file read + stdin/stdout). If
you still find an issue (e.g., a crash on malformed `scenarios.json`, or a
scenario with factually incorrect security guidance):

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: social-engineering-awareness`.

For factual corrections to a scenario's guidance (not a security
vulnerability), a regular GitHub issue or pull request is fine.

## Known limitations

- The scenario set is illustrative, not exhaustive — real social engineering
  constantly evolves new pretexts and channels (e.g., AI-generated voice
  cloning, deepfake video calls).
- This tool measures recognition in a quiz context, which is a reasonable
  proxy for but not a guarantee of real-world behavior under pressure;
  organizational training programs should combine this with policy,
  reporting channels, and periodic authorized phishing simulations.
