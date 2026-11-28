#!/usr/bin/env python3
"""
generate_hashes.py
===================

Educational hash-generation tool for the "Password Hash Cracking with
Hashcat" lab (project #29 in a beginner ethical-hacking curriculum).

PURPOSE
-------
This script does NOT crack passwords and does NOT reimplement hashcat.
It generates small, hashcat-compatible hash-list files and a matching
wordlist from a built-in list of clearly-FAKE demo passwords, so that
a learner can point the real `hashcat` binary at the output and
practice recovering the (already-known-to-us) plaintexts.

All passwords used here are generic, well-known "bad password" examples
(e.g. "password123", "letmein99"). They are NOT real credentials
belonging to any real person or account.

SUPPORTED OUTPUT FORMATS (and the hashcat -m mode that matches them)
---------------------------------------------------------------------
  md5            -> hashcat -m 0     (raw MD5)
  sha1           -> hashcat -m 100   (raw SHA1)
  sha256         -> hashcat -m 1400  (raw SHA256)
  salted_sha256  -> hashcat -m 1420  (sha256($salt.$pass), hex salt appended
                     after the hash, separated by ':' - hashcat's standard
                     "hash:salt" convention for this mode)

USAGE
-----
    python3 generate_hashes.py --help
    python3 generate_hashes.py --outdir output
    python3 generate_hashes.py --outdir output --formats md5 sha1
    python3 generate_hashes.py --outdir output --extra-decoys 10

No third-party dependencies are required; only Python's standard
library (`hashlib`, `argparse`, `os`, `secrets`) is used.
"""

import argparse
import hashlib
import os
import secrets
import sys

# ---------------------------------------------------------------------------
# Built-in demo password list.
#
# These are intentionally well-known, generic "weak password" examples used
# throughout security education/training material. They are NOT real
# credentials belonging to any real person, account, or organization.
# ---------------------------------------------------------------------------
DEMO_PASSWORDS = [
    "password123",
    "test1234",
    "hunter2",
    "letmein99",
    "qwerty123",
    "dragon2024",
    "iloveyou1",
    "admin2023",
    "welcome01",
    "sunshine7",
]

# Extra decoy words added to the wordlist (but NOT hashed) so that the
# wordlist isn't a trivial 1:1 match with the hash files. This is more
# representative of a real dictionary-attack wordlist, which typically
# contains far more candidates than there are valid hashes.
DECOY_WORDS = [
    "123456",
    "football",
    "monkey123",
    "trustno1",
    "superman1",
    "princess99",
    "shadow01",
    "baseball7",
    "michael1",
    "freedom22",
    "starwars1",
    "whatever1",
    "ninja007",
    "cheese99",
    "rainbow12",
]


def md5_hash(password: str) -> str:
    """Return the raw hex MD5 digest of a password (hashcat -m 0)."""
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def sha1_hash(password: str) -> str:
    """Return the raw hex SHA1 digest of a password (hashcat -m 100)."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


def sha256_hash(password: str) -> str:
    """Return the raw hex SHA256 digest of a password (hashcat -m 1400)."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def salted_sha256_hash(password: str, salt_hex: str) -> str:
    """
    Compute sha256(salt_text + password_bytes) and return it in hashcat's
    standard "hash:salt" line format for mode 1420 (sha256($salt.$pass)).

    Salt format documented here for learners:
      - The salt is generated as random bytes, then hex-encoded into a
        printable string (e.g. "eb276d51").
      - hashcat mode 1420 expects each line as:  <hex_digest>:<salt>
      - IMPORTANT: by default hashcat treats the text appearing after the
        ':' as the LITERAL salt string -- it does NOT hex-decode it back
        into raw bytes unless you explicitly wrap it as $HEX[...]. So the
        digest here must be computed over the salt's hex-encoded *text*
        (its ASCII/UTF-8 bytes), not over the raw bytes that hex string
        represents, or hashcat's own recomputation will never match.
      - The digest is therefore computed over: salt_hex_text || password
        (salt string PREPENDED to the password, then SHA256 of the
        concatenation) -- this is what hashcat itself does for -m 1420
        when the salt column is plain text.
    """
    digest = hashlib.sha256(salt_hex.encode("utf-8") + password.encode("utf-8")).hexdigest()
    return f"{digest}:{salt_hex}"


def generate_salt(num_bytes: int = 4) -> str:
    """Generate a random hex salt string of num_bytes*2 hex characters."""
    return secrets.token_hex(num_bytes)


def write_lines(path: str, lines) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")


def build_wordlist(passwords, extra_decoys: int, rng_seed=None) -> list:
    """
    Build a wordlist containing the correct demo passwords PLUS decoy
    (incorrect) candidate passwords, shuffled together, for use with
    hashcat's dictionary attack mode (-a 0).
    """
    decoys = list(DECOY_WORDS)
    if extra_decoys > 0:
        # Pad with generated decoy-like strings if more are requested than
        # the built-in list provides.
        i = 0
        while len(decoys) < extra_decoys:
            decoys.append(f"decoy{i:03d}pass")
            i += 1
        decoys = decoys[:extra_decoys] if extra_decoys < len(decoys) else decoys

    combined = list(passwords) + decoys
    # Deterministic-ish shuffle so the correct answers aren't all at the top,
    # but reproducible across runs for a stable teaching example.
    rnd = secrets.SystemRandom()
    rnd.shuffle(combined)
    return combined


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="generate_hashes.py",
        description=(
            "Generate hashcat-compatible hash-list files (MD5, SHA1, SHA256, "
            "salted-SHA256) and a matching wordlist from a built-in list of "
            "FAKE demo passwords, for use with the real 'hashcat' tool in "
            "this educational lab."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--outdir",
        default="output",
        help="Directory to write generated hash files and wordlist into.",
    )
    parser.add_argument(
        "--formats",
        nargs="+",
        choices=["md5", "sha1", "sha256", "salted_sha256"],
        default=["md5", "sha1", "sha256", "salted_sha256"],
        help="Which hash formats to generate.",
    )
    parser.add_argument(
        "--extra-decoys",
        type=int,
        default=0,
        help=(
            "Number of decoy (incorrect) words to include in the wordlist "
            "beyond the built-in decoy list (useful to pad wordlist size)."
        ),
    )
    parser.add_argument(
        "--salt-bytes",
        type=int,
        default=4,
        help="Number of random bytes to use per salt for salted_sha256 (hex-encoded in output).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress the summary printed to stdout after generation.",
    )

    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)

    passwords = DEMO_PASSWORDS
    generated_files = []

    if "md5" in args.formats:
        lines = [md5_hash(p) for p in passwords]
        path = os.path.join(args.outdir, "demo_md5.hash")
        write_lines(path, lines)
        generated_files.append(("MD5 (-m 0)", path, len(lines)))

    if "sha1" in args.formats:
        lines = [sha1_hash(p) for p in passwords]
        path = os.path.join(args.outdir, "demo_sha1.hash")
        write_lines(path, lines)
        generated_files.append(("SHA1 (-m 100)", path, len(lines)))

    if "sha256" in args.formats:
        lines = [sha256_hash(p) for p in passwords]
        path = os.path.join(args.outdir, "demo_sha256.hash")
        write_lines(path, lines)
        generated_files.append(("SHA256 (-m 1400)", path, len(lines)))

    if "salted_sha256" in args.formats:
        lines = []
        for p in passwords:
            salt = generate_salt(args.salt_bytes)
            lines.append(salted_sha256_hash(p, salt))
        path = os.path.join(args.outdir, "demo_salted_sha256.hash")
        write_lines(path, lines)
        generated_files.append(("Salted SHA256 (-m 1420, hash:salt)", path, len(lines)))

    wordlist = build_wordlist(passwords, args.extra_decoys)
    wordlist_path = os.path.join(args.outdir, "demo_wordlist.txt")
    write_lines(wordlist_path, wordlist)

    if not args.quiet:
        print("Hash generation complete.\n")
        print(f"{'Format':35s} {'File':30s} {'Count'}")
        print("-" * 80)
        for fmt_label, path, count in generated_files:
            print(f"{fmt_label:35s} {path:30s} {count}")
        print(f"\nWordlist written to: {wordlist_path} ({len(wordlist)} candidate words,"
              f" including {len(passwords)} correct demo passwords)")
        print("\nReminder: these are FAKE demo passwords for educational use only. "
              "See README.md for exact hashcat commands to try against these files.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
