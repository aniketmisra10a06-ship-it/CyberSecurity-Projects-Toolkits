#!/usr/bin/env python3
"""
make_target_hash.py - Helper to generate a hash of a password YOU choose, so
you have a legitimate target to practice hash_cracker.py against.

Usage:
    python3 src/make_target_hash.py --password "letmein" --algo sha256
"""
import argparse
import hashlib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--password", required=True)
    parser.add_argument("--algo", default="sha256", choices=sorted(hashlib.algorithms_guaranteed))
    args = parser.parse_args()
    h = hashlib.new(args.algo)
    h.update(args.password.encode("utf-8"))
    print(f"{args.algo}({args.password!r}) = {h.hexdigest()}")


if __name__ == "__main__":
    main()
