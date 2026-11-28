# Security Policy

## Purpose and intended use

This tool cracks hashes **you generate yourself** from a password of your
choosing, in order to learn how dictionary/brute-force attacks and hash
strength work. It is not preloaded with any real leaked credential database.

## ⚠️ Legal and ethical notice

Using this technique against hashes obtained from a real breach, another
person's accounts, or any system/data you do not own or have authorization to
test is illegal and unethical. Only use this against hashes you created for
your own learning (via `make_target_hash.py`) or hashes you are explicitly
authorized to assess (e.g., auditing your own application's password storage
during a sanctioned security review).

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

This is a simple, offline CLI tool with no network exposure, so its attack
surface is small. Still, if you find a real issue (e.g., a crash on malformed
input that has security relevance, unsafe file handling):

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: simple-password-cracker`.

## Known limitations

- `wordlists/rockyou_sample.txt` is a small, illustrative list of well-known
  weak passwords for demonstration — it is **not** the real RockYou breach
  corpus and should not be treated as one.
- Brute-force mode is pure Python and intentionally slow; it is a teaching
  tool for understanding keyspace growth, not an optimized cracking engine
  (real tools like Hashcat use GPUs and are vastly faster — another reason
  not to rely on short/simple passwords).
- No salting/peppering is modeled; this tool only targets unsalted hashes on
  purpose, to illustrate why that's a bad practice.
