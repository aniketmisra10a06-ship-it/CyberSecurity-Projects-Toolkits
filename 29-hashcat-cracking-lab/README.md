# Password Hash Cracking with Hashcat

**Project #29 — Beginner Ethical Hacking Curriculum**

A hands-on lab for learning password-hash auditing with [hashcat](https://hashcat.net/hashcat/),
the real, open-source, GPU-accelerated password recovery tool. This repository does **not**
reimplement or bundle hashcat. It provides:

1. `generate_hashes.py` — a stdlib-only Python script that generates small, hashcat-compatible
   hash-list files and a matching wordlist from a built-in list of clearly-fake demo passwords.
2. `examples/` — a pre-generated sample set so you can try real hashcat commands immediately,
   without running the generator yourself.
3. This README — a walkthrough of hashcat modes, attack types, and exact commands to run.

---

## What Is Hash Cracking, and What Is Hashcat's Role?

When a system stores a password, it (ideally) does not store the password itself — it stores a
**hash** of it, computed with a one-way cryptographic function. To check a login attempt, the
system hashes the candidate password and compares it to the stored hash.

"Cracking" a hash means recovering the original plaintext password by hashing *candidate*
passwords and checking for a match against the stored hash — not by reversing the hash
mathematically (good cryptographic hashes cannot be reversed).

**Hashcat** is the industry-standard, open-source tool for doing this at scale. It is GPU-
accelerated (it can also run on CPU, which this lab uses, since the demo hash lists are tiny) and
supports hundreds of hash algorithms and formats, selected with a `-m` (`--hash-type`) mode
number.

### Legitimate uses of hash cracking / hashcat

- **Password auditing by penetration testers and security teams**, testing an organization's
  *own* password hash dumps (e.g. from an Active Directory extract or a database backup) as part
  of an **authorized, scoped engagement**, to find weak passwords before attackers do.
- **Recovering your own forgotten password's hash-equivalent** — e.g. you have an old backup, an
  encrypted archive, or a self-hosted system where you own the hash and have lost the plaintext.
- **Education and cryptography learning** — understanding how hash functions behave, why salting
  and slow key-derivation functions matter, and how fast an unsalted hash falls to commodity
  hardware. That is the purpose of this lab.

See [Legal & Ethical Use](#legal--ethical-use) below for the boundary between these uses and
illegal activity.

---

## Features

- Generates **four hash formats** from a built-in list of 10 fake "weak password" strings:
  raw MD5, raw SHA1, raw SHA256, and salted SHA256 (random per-password salt).
- Produces a matching **wordlist** containing the correct demo passwords mixed in with 15 decoy
  (incorrect) candidate words, for a realistic dictionary-attack target.
- 100% Python standard library — no third-party dependencies (`hashlib`, `argparse`, `os`,
  `secrets`).
- Ships a ready-to-use `examples/` directory, independently verified against the generator and
  against a real hashcat installation (see [Testing / Verification](#testing--verification)).
- Documents the **exact hashcat `-m` mode** and on-disk line format for every hash type it
  produces, so you never have to guess which mode to pass.

---

## How It Works (Architecture)

```
generate_hashes.py
        │
        ├── DEMO_PASSWORDS (10 fake "weak" passwords, hardcoded)
        │
        ├── md5_hash() / sha1_hash() / sha256_hash()   -> raw unsalted digests
        ├── salted_sha256_hash()                        -> per-password random salt + digest
        │
        └── writes:
              <outdir>/demo_md5.hash              (-m 0)
              <outdir>/demo_sha1.hash             (-m 100)
              <outdir>/demo_sha256.hash           (-m 1400)
              <outdir>/demo_salted_sha256.hash    (-m 1420, "hash:salt" lines)
              <outdir>/demo_wordlist.txt          (correct passwords + decoys, shuffled)

                        ↓ (you point the REAL hashcat binary at these files)

              hashcat -m <mode> -a <attack-mode> <hashfile> <wordlist-or-mask>
```

The script never calls hashcat itself and never attempts to crack anything — it only produces
**inputs** for the real `hashcat` binary, which you install and run separately.

### Hash format reference table

| Format          | Generator function      | hashcat mode | hashcat mode name                | On-disk line format                              |
|------------------|--------------------------|:------------:|-----------------------------------|---------------------------------------------------|
| MD5 (raw)        | `md5_hash()`              | `-m 0`       | Raw MD5                           | `<32-hex-char digest>`                            |
| SHA1 (raw)       | `sha1_hash()`             | `-m 100`     | Raw SHA1                          | `<40-hex-char digest>`                            |
| SHA256 (raw)     | `sha256_hash()`           | `-m 1400`    | Raw SHA2-256                      | `<64-hex-char digest>`                            |
| Salted SHA256    | `salted_sha256_hash()`    | `-m 1420`    | `sha256($salt.$pass)`             | `<64-hex-char digest>:<salt>`                     |

#### The salted-SHA256 format, in detail (mode 1420)

`generate_hashes.py` generates a random salt (`--salt-bytes`, default 4 bytes = 8 hex characters,
via `secrets.token_hex()`), then computes:

```
digest = SHA256( salt_text_bytes || password_bytes )
```

where `salt_text_bytes` is the salt's **hex string encoded as UTF-8/ASCII text** (e.g. the literal
8 characters `"a4f77e3f"`), *not* the raw bytes that hex string decodes to. This matters because
hashcat's `-m 1420` (`sha256($salt.$pass)`) treats whatever follows the `:` on each line as the
**literal salt string** and concatenates it, as-is, in front of the password candidate before
hashing — it does not hex-decode the salt column by default. The generator's digest computation
and hashcat's own recomputation must therefore operate on exactly the same bytes, which is why the
salt is hashed as its **text representation**, matching the text hashcat will read from the file.

Each output line looks like:

```
736a417faf5bb97c6b4fe996a37b3fa28a660f4eff852c4a714103f0a612df91:a4f77e3f
└──────────────────── 64-hex digest ────────────────────────────┘ └ salt ┘
```

> **Note:** an earlier draft of this script computed the digest over the *hex-decoded salt
> bytes* instead of the salt's text form. That produced hash files that looked plausible but
> that the real hashcat binary could **not** crack even with the correct password in the
> wordlist, because hashcat recomputes the hash over the literal salt text. This was caught by
> actually running hashcat against the generated file (see
> [Testing / Verification](#testing--verification)) and has been fixed in the current version of
> `generate_hashes.py` and in `examples/demo_salted_sha256.hash`.

---

## Dictionary Attack vs. Mask Attack

Hashcat supports several **attack modes** (`-a`), which control how candidate passwords are
generated:

- **`-a 0` — Dictionary (straight) attack.** Hashcat reads candidate passwords line-by-line from
  a wordlist file and hashes each one, comparing it to the target hash(es). This is fast and
  effective when the real password is a known/common word or a word in your list (optionally
  combined with "rules" that mangle each word — not used in this lab, but worth exploring later
  with hashcat's `-r` flag and the bundled `rules/` files).

- **`-a 3` — Mask (brute-force) attack.** Instead of a wordlist, you supply a **mask** describing
  the character composition of each position in the password, using placeholders:
  - `?l` = lowercase letter (`a-z`)
  - `?u` = uppercase letter (`A-Z`)
  - `?d` = digit (`0-9`)
  - `?s` = special/symbol character
  - `?a` = all of the above
  
  For example, the mask `?l?l?l?l?l?l?d` means "six lowercase letters followed by one digit" —
  exactly 7 characters, and hashcat will try every combination (26^6 × 10 ≈ 3.09 billion
  candidates) until it finds a match or exhausts the keyspace. Mask attacks are exhaustive within
  the pattern you specify, so they guarantee finding the password *if* it fits the mask, at the
  cost of a keyspace that grows exponentially with length and character-set breadth. They work
  best when you have some external knowledge about password length/composition (e.g. from a
  policy, or — as in this lab — because you already know the demo data).

This lab uses `-a 0` for all four hash files (against `examples/demo_wordlist.txt`) and
demonstrates one `-a 3` mask attack against the MD5 file for a password short enough to brute-force
in seconds on CPU.

---

## Prerequisites

You need the real `hashcat` binary installed. It works on CPU (slower, fine for this tiny demo —
cracking 10 toy hashes takes well under a second per file) or GPU (much faster, recommended for
real-world password audits with large hash dumps or long keyspaces).

### Install hashcat

**Kali Linux:** hashcat is preinstalled. Verify with `hashcat --version`.

**Debian / Ubuntu:**
```bash
sudo apt-get update
sudo apt-get install -y hashcat
```

**macOS (Homebrew):**
```bash
brew install hashcat
```

**GPU drivers (optional, for real-world speed):** install your vendor's OpenCL/CUDA runtime
(NVIDIA: CUDA toolkit or the NVIDIA OpenCL ICD; AMD: ROCm or the AMD OpenCL ICD; Intel: Intel
Compute Runtime). Not required for this lab — the CPU fallback (`pocl`/`libhwloc`-based OpenCL
CPU runtime, pulled in automatically by the `apt-get install hashcat` command above on
Debian/Ubuntu) comfortably handles everything here.

Verify your install:
```bash
hashcat --version
hashcat -I        # lists detected compute devices (CPU and/or GPU)
```

---

## Usage Walkthrough

Clone/open this repository, then run each command from the repository root (so the relative
paths `examples/...` resolve correctly).

### 1. Raw MD5 — dictionary attack (`-m 0 -a 0`)

```bash
hashcat -m 0 -a 0 examples/demo_md5.hash examples/demo_wordlist.txt
```

Expected cracked output (view anytime afterward with `hashcat -m 0 examples/demo_md5.hash --show`):

```
482c811da5d5b4bc6d497ffa98491e38:password123
16d7a4fca7442dda3ad93c9a726597e4:test1234
2ab96390c7dbe3439de74d0c9b0b1767:hunter2
4d67bc7b403791c738186a1d8e82c8a8:letmein99
3fc0a7acf087f549ac2b266baf94b8b1:qwerty123
936ca969784bfe546a096ff543db8270:dragon2024
caff9d47f432b83739e6395e2757c863:iloveyou1
81ce825ec1ace3ee7cf7e92df2cc9905:admin2023
c2e3b59f16703549efa15e6daec8de18:welcome01
05c6e8bf315391d303607ea841cbceb9:sunshine7
```

Result: **10/10 cracked** (verified — see [Testing / Verification](#testing--verification)).

### 2. Raw SHA1 — dictionary attack (`-m 100 -a 0`)

```bash
hashcat -m 100 -a 0 examples/demo_sha1.hash examples/demo_wordlist.txt
hashcat -m 100 examples/demo_sha1.hash --show
```

Expected output:

```
cbfdac6008f9cab4083784cbd1874f76618d2a97:password123
9bc34549d565d9505b287de0cd20ac77be1d3f2c:test1234
f3bbbd66a63d4bf1747940578ec3d0103530e21d:hunter2
20c02f5c23e5fd1bdf7ce0fa09553af818c782cf:letmein99
5cec175b165e3d5e62c9e13ce848ef6feac81bff:qwerty123
098c3fdea75ea905a838bc4833abcb13ca6cdcfc:dragon2024
043a558250409758b64f73d07d7f06b3df654bc0:iloveyou1
5b2de813b23de82181467ebb0b9b2bea23f67ce7:admin2023
ccc9ed562c403504292866c15ee1e9ecd289d4b8:welcome01
73ab3511512653f609284c27d9ee47052897c772:sunshine7
```

Result: **10/10 cracked**.

### 3. Raw SHA256 — dictionary attack (`-m 1400 -a 0`)

```bash
hashcat -m 1400 -a 0 examples/demo_sha256.hash examples/demo_wordlist.txt
hashcat -m 1400 examples/demo_sha256.hash --show
```

Expected output:

```
ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f:password123
937e8d5fbb48bd4949536cd65b8d35c426b80d2f830c5c308e2cdec422ae2244:test1234
f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7:hunter2
6c5cc8d413a49583bd40e1f0ba51aa329e5c0dbac2c784a60f94421ac5415bff:letmein99
daaad6e5604e8e17bd9f108d91e26afe6281dac8fda0091040a7a6d7bd9b43b5:qwerty123
75a4acb11c97f9426f0b8648d7b3d96b106a257470c0262a8cf48ddf0f40d085:dragon2024
69f5b43fa4a7ec67cc1e0aac24cc739f1273dbe1579d6f6439ed78405a15326d:iloveyou1
da23890e111536e631be13a069ebc5432c9cf28cdbc5deb2a70770ec9597db6d:admin2023
9e2ed9cb4bf54a6b9dc4669a1d295466b2585c4346092bffb5333098431cd61d:welcome01
c0e455dae172745191d9d3c1a472182baa04f054da36cc8d78ba738c98503727:sunshine7
```

Result: **10/10 cracked**.

### 4. Salted SHA256 — dictionary attack (`-m 1420 -a 0`)

```bash
hashcat -m 1420 -a 0 examples/demo_salted_sha256.hash examples/demo_wordlist.txt
hashcat -m 1420 examples/demo_salted_sha256.hash --show
```

Each line in `examples/demo_salted_sha256.hash` is `<digest>:<salt>` (see
[format details above](#the-salted-sha256-format-in-detail-mode-1420)). Because each password has
a *different random salt*, hashcat must recompute the dictionary against each salt separately —
notice in the status output that `Salts` is counted alongside `Digests`. The current
`examples/demo_salted_sha256.hash` cracks to the same 10 plaintexts as the other formats (salts
will differ from the listing below if you regenerate the file yourself, but the plaintexts will
not):

```
password123
test1234
hunter2
letmein99
qwerty123
dragon2024
iloveyou1
admin2023
welcome01
sunshine7
```

Result: **10/10 cracked, 10/10 salts** (verified).

### 5. Mask attack example (`-m 0 -a 3`)

One of the demo passwords, `hunter2`, is exactly 7 characters: six lowercase letters followed by
one digit. We can target it directly with a mask, with no wordlist at all:

```bash
hashcat -m 0 -a 3 examples/demo_md5.hash '?l?l?l?l?l?l?d'
hashcat -m 0 examples/demo_md5.hash --show
```

This mask enumerates the full keyspace of 6 lowercase letters + 1 digit
(26⁶ × 10 = 3,089,157,760 candidates) and, run against the whole `demo_md5.hash` file (all 10
hashes loaded at once), recovers exactly the one hash whose plaintext matches that pattern:

```
2ab96390c7dbe3439de74d0c9b0b1767:hunter2
```

Result: **1/10 cracked** (the other 9 demo passwords are longer than 7 characters or include
extra digits, so they fall outside this particular mask — that is expected and illustrates why
mask attacks need an accurate guess at length/composition, unlike dictionary attacks).

---

## Project Structure

```
29-hashcat-cracking-lab/
├── README.md                     # this file
├── LICENSE                       # MIT license
├── SECURITY.md                   # responsible-use / vulnerability-reporting policy
├── requirements.txt              # documents stdlib-only dependency (no pip installs needed)
├── .gitignore                    # ignores generated output/, keeps examples/ tracked
├── generate_hashes.py            # hash + wordlist generator (stdlib only)
└── examples/                     # pre-generated sample hash-cracking targets
    ├── demo_md5.hash              # -m 0
    ├── demo_sha1.hash              # -m 100
    ├── demo_sha256.hash            # -m 1400
    ├── demo_salted_sha256.hash     # -m 1420 ("hash:salt" lines)
    └── demo_wordlist.txt           # dictionary-attack wordlist (10 correct + 15 decoy words)
```

Running `python3 generate_hashes.py --outdir output` regenerates fresh versions of these same
four hash files (byte-for-byte identical for the unsalted MD5/SHA1/SHA256 formats, since the demo
password list is fixed; the salted-SHA256 file will differ because its salts are freshly random
each run) plus a newly-shuffled wordlist, into a local `output/` directory that is
git-ignored. `examples/` is intentionally tracked in git so the lab works immediately without
running the generator first.

```bash
python3 generate_hashes.py --help
python3 generate_hashes.py --outdir output
python3 generate_hashes.py --outdir output --formats md5 sha1
python3 generate_hashes.py --outdir output --extra-decoys 10
```

---

## Testing / Verification

Everything claimed in this README was independently verified, not assumed:

1. **hashlib cross-check** — every digest in `examples/demo_md5.hash`,
   `demo_sha1.hash`, and `demo_sha256.hash` was recomputed independently with Python's `hashlib`
   against the 10 known demo passwords (`password123`, `test1234`, `hunter2`, `letmein99`,
   `qwerty123`, `dragon2024`, `iloveyou1`, `admin2023`, `welcome01`, `sunshine7`, in that exact
   order) and matched exactly, e.g.:

   ```python
   >>> import hashlib
   >>> hashlib.md5(b"password123").hexdigest()
   '482c811da5d5b4bc6d497ffa98491e38'   # matches line 1 of demo_md5.hash
   >>> hashlib.sha1(b"password123").hexdigest()
   'cbfdac6008f9cab4083784cbd1874f76618d2a97'   # matches line 1 of demo_sha1.hash
   >>> hashlib.sha256(b"password123").hexdigest()
   'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f'  # matches line 1 of demo_sha256.hash
   ```

2. **Salted-SHA256 format bug found and fixed** — while verifying `demo_salted_sha256.hash`
   against an actual hashcat install, the dictionary attack recovered **0/10** passwords even
   though the correct plaintexts were in the wordlist. Root cause: the original generator
   computed `SHA256(hex_decode(salt) + password)`, but hashcat's `-m 1420` recomputes
   `SHA256(salt_as_literal_text + password)` and does not hex-decode the salt column by default.
   Fixed `salted_sha256_hash()` in `generate_hashes.py` to hash the salt's **text** form, regenerated
   `examples/demo_salted_sha256.hash`, and reran hashcat: **10/10 cracked, 10/10 salts**.
   This is documented in [the format section above](#the-salted-sha256-format-in-detail-mode-1420).

3. **`generate_hashes.py` executed directly** — `python3 generate_hashes.py --help` and a full
   `python3 generate_hashes.py --outdir <dir>` run both completed without errors. The freshly
   generated MD5/SHA1/SHA256 files were byte-for-byte identical to the checked-in `examples/`
   files (the demo password list and order are fixed, so these are deterministic); the salted
   file naturally differs run-to-run because its salts are randomly generated each time, but its
   format and crackability were confirmed as described above.

4. **Real hashcat installed and run in this environment** — hashcat v6.2.6 (CPU/OpenCL backend)
   was installed and every command in [Usage Walkthrough](#usage-walkthrough) above was executed
   against it:

   | Command | Result |
   |---|---|
   | `-m 0 -a 0` (MD5, dictionary) | 10/10 cracked |
   | `-m 100 -a 0` (SHA1, dictionary) | 10/10 cracked |
   | `-m 1400 -a 0` (SHA256, dictionary) | 10/10 cracked |
   | `-m 1420 -a 0` (salted SHA256, dictionary) | 10/10 cracked, 10/10 salts |
   | `-m 0 -a 3` with mask `?l?l?l?l?l?l?d` (MD5, mask) | 1/10 cracked (`hunter2`) |

   The `-m 1420` mode name reported by hashcat itself, `sha256($salt.$pass)`, matches the format
   documented in this README and in `generate_hashes.py`.

---

## Legal & Ethical Use

**Only crack password hashes that you own, that you generated yourself, or that you are
explicitly authorized in writing to audit** (for example, as part of an authorized penetration
test or security assessment with a signed scope of work / rules of engagement covering password
auditing).

- Cracking real third-party password hashes without authorization is **illegal** in most
  jurisdictions (e.g. under computer-fraud/unauthorized-access laws), even if you never log in
  with the recovered password.
- The demo data in this repository (`DEMO_PASSWORDS` in `generate_hashes.py`, and everything in
  `examples/`) consists of generic, widely-used "bad password" examples from security training
  material. None of it belongs to a real person, account, or organization.
- Never commit real password hashes, real credential dumps, or real hash material (yours or
  anyone else's) to this repository or any git history — `output/` is git-ignored specifically
  so that regenerated or real-world test data stays out of version control. See `SECURITY.md`
  for the full policy.
- If you adapt this tooling for a real engagement, keep all real hash material and crack results
  off of shared/public infrastructure, handle them as sensitive credential data, and delete them
  when the engagement's retention policy requires it.

---

## Security Considerations / Key Teaching Takeaway

This lab exists to make one lesson viscerally obvious: **fast, unsalted hashes are broken as a
password storage scheme**, and salting alone is not enough either. Notice how:

- A GPU-accelerated run of `hashcat` (even this lab's humble CPU fallback) tried **3 billion**
  MD5 candidates for the mask attack above in well under a minute. MD5, SHA1, and SHA256 were all
  *designed to be fast* — that is a feature for file integrity checks and digital signatures, and
  a serious liability for password storage, because an attacker with a stolen hash dump can try
  billions of candidate passwords per second on cheap hardware.
- **Salting** (as in the `demo_salted_sha256.hash` example) stops an attacker from pre-computing
  a single rainbow table that cracks every user at once, and it stops two users with the same
  password from having identical hashes — but it does **not** slow down the attacker's
  per-password guessing rate at all. A unique salt per password is necessary, but not sufficient.

**What should be used instead:** password storage should use a **slow, memory-hard, purpose-built
password hashing / key-derivation function** with a tunable work factor, such as:

- **Argon2** (specifically **Argon2id**) — the current recommended default for new systems
  (winner of the Password Hashing Competition), memory-hard and tunable for time, memory, and
  parallelism cost.
- **bcrypt** — long-established, built-in cost factor, widely supported.
- **scrypt** — memory-hard, designed to resist cheap GPU/ASIC parallelization.
- **PBKDF2** — acceptable when the above aren't available (e.g. some compliance/FIPS contexts),
  but weaker against GPU/ASIC attacks than the memory-hard options since it is CPU-time-hard only;
  needs a high iteration count that is re-tuned upward over time as hardware gets faster.

All of the above **include** a unique salt per password as part of their design, generated
automatically and stored alongside the hash (never secret, just unique).

**Peppering** is a complementary, optional extra: a single secret value (the "pepper"), *not*
stored in the database alongside the hash, mixed into the hashing input (e.g. via an HMAC step or
an additional KDF input) and kept instead in an application secret/config store or an HSM.
Unlike a salt, a pepper is the same for every user, and its secrecy — not its uniqueness — is
what adds value: even if the entire password hash database is stolen, an attacker without the
pepper cannot run an offline cracking attack like the ones demonstrated in this lab at all,
because they are missing one of the hash's required inputs.

---

## License

This project is licensed under the MIT License — see [`LICENSE`](LICENSE) for the full text.

Hashcat itself is separate, third-party software with its own license; see the
[hashcat project](https://hashcat.net/hashcat/) for details. This repository does not
redistribute or modify hashcat in any way.
