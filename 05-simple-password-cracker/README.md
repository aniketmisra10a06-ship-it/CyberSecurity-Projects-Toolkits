# 05 · Simple Password Cracker

An educational hash-cracking tool supporting dictionary attacks and bounded
brute-force attacks against **unsalted** MD5/SHA-1/SHA-256 hashes, using
Python's standard-library `hashlib`. You generate the target hash yourself
from a password you choose, then try to recover it.

## What this project is about

Password cracking is the process of recovering a plaintext password from its
hash. This project demonstrates the two classic approaches:
- **Dictionary attack**: hash every word in a wordlist (like the real,
  famous `rockyou.txt` leak — a small illustrative sample is included here)
  and compare against the target hash.
- **Brute-force attack**: try every possible string up to a given length over
  a character set, which grows exponentially and quickly becomes infeasible —
  the whole point of the exercise.

The real lesson: **fast, unsalted hashes (plain MD5/SHA-256) are unsafe for
storing passwords**, because an attacker with the hash database can test
billions of guesses per second on commodity hardware. Real systems should use
slow, salted key-derivation functions like **bcrypt, scrypt, or Argon2**,
which this project deliberately does *not* implement an attack against,
because doing so at usable speed isn't practical in a learning script - that
resistance is the point.

## How it works

1. `src/make_target_hash.py` hashes a password of your choosing so you have a
   legitimate target (no pre-leaked real credentials are used or needed).
2. `src/hash_cracker.py`:
   - `dictionary` mode streams a wordlist, hashing each candidate with the
     chosen algorithm and comparing to the target hash.
   - `bruteforce` mode uses `itertools.product` to enumerate every string up
     to `--max-length` over `--charset`, hashing and comparing each one.

## Setup

```bash
python3 --version   # 3.9+, standard library only, no pip install needed
```

## Usage

```bash
# 1. Create a target hash from a password you choose
python3 src/make_target_hash.py --password "dragon" --algo sha256
# -> sha256('dragon') = 976cb1....

# 2. Crack it with the dictionary attack
python3 src/hash_cracker.py --hash 976cb1... --algo sha256 \
    dictionary --wordlist wordlists/rockyou_sample.txt

# 3. Try brute force on a short, made-up password instead
python3 src/make_target_hash.py --password "ab1" --algo md5
python3 src/hash_cracker.py --hash <hex> --algo md5 \
    bruteforce --charset "abcdefghijklmnopqrstuvwxyz0123456789" --max-length 4
```

Example output:
```
[+] MATCH FOUND: 'dragon' (tried 16 candidates in 0.001s)
```

## Project structure

```
05-simple-password-cracker/
├── src/
│   ├── hash_cracker.py
│   └── make_target_hash.py
├── wordlists/rockyou_sample.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Defensive takeaways

- Never store passwords as plain/unsalted MD5, SHA-1, or SHA-256
- Use bcrypt/scrypt/Argon2 with a per-user random salt and a tuned work factor
- Enforce password length/complexity and check against breach corpora
  (e.g., Have I Been Pwned's k-anonymity API) at signup

## License
MIT — see `LICENSE`.
