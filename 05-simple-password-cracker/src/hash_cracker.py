#!/usr/bin/env python3
"""
hash_cracker.py - Educational hash cracker: dictionary attack and (bounded)
brute-force attack against unsalted MD5/SHA-1/SHA-256 hashes you generate
yourself.

This teaches why unsalted, fast hash functions are unsuitable for storing
passwords, and why slow, salted KDFs (bcrypt/scrypt/Argon2) exist.

Usage:
    # Dictionary attack
    python3 src/hash_cracker.py dictionary --hash <hex> --algo sha256 \
        --wordlist wordlists/rockyou_sample.txt

    # Bounded brute force (small search spaces only - this is for learning,
    # not for actually cracking strong passwords, which would take forever)
    python3 src/hash_cracker.py bruteforce --hash <hex> --algo md5 \
        --charset abc123 --max-length 4
"""
import argparse
import hashlib
import itertools
import time


def hash_with(algo: str, text: str) -> str:
    h = hashlib.new(algo)
    h.update(text.encode("utf-8"))
    return h.hexdigest()


def dictionary_attack(target_hash: str, algo: str, wordlist_path: str):
    target_hash = target_hash.lower()
    start = time.time()
    tried = 0
    with open(wordlist_path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            candidate = line.strip()
            if not candidate:
                continue
            tried += 1
            if hash_with(algo, candidate) == target_hash:
                elapsed = time.time() - start
                print(f"[+] MATCH FOUND: '{candidate}' (tried {tried} candidates in {elapsed:.3f}s)")
                return candidate
    print(f"[-] No match in wordlist after trying {tried} candidates.")
    return None


def bruteforce_attack(target_hash: str, algo: str, charset: str, max_length: int):
    target_hash = target_hash.lower()
    start = time.time()
    tried = 0
    for length in range(1, max_length + 1):
        print(f"[*] Trying length {length} ({len(charset) ** length} combinations)...")
        for combo in itertools.product(charset, repeat=length):
            candidate = "".join(combo)
            tried += 1
            if hash_with(algo, candidate) == target_hash:
                elapsed = time.time() - start
                print(f"[+] MATCH FOUND: '{candidate}' (tried {tried} candidates in {elapsed:.3f}s)")
                return candidate
    print(f"[-] No match found up to length {max_length} ({tried} candidates tried).")
    return None


def main():
    parser = argparse.ArgumentParser(description="Educational unsalted-hash cracker")
    parser.add_argument("--hash", required=True, help="Target hex digest to crack")
    parser.add_argument("--algo", default="sha256", choices=sorted(hashlib.algorithms_guaranteed))
    sub = parser.add_subparsers(dest="mode", required=True)

    p_dict = sub.add_parser("dictionary")
    p_dict.add_argument("--wordlist", required=True)

    p_brute = sub.add_parser("bruteforce")
    p_brute.add_argument("--charset", default="abcdefghijklmnopqrstuvwxyz0123456789")
    p_brute.add_argument("--max-length", type=int, default=4,
                          help="Keep this small (<=5-6) - brute force grows exponentially")

    args = parser.parse_args()

    if args.mode == "dictionary":
        dictionary_attack(args.hash, args.algo, args.wordlist)
    else:
        if args.max_length > 6:
            print("[!] max-length > 6 can take a very long time in pure Python. "
                  "Lower it, or use this to understand *why* longer passwords matter.")
        bruteforce_attack(args.hash, args.algo, args.charset, args.max_length)


if __name__ == "__main__":
    main()
