# 04 · SSH Credential Testing ("Brute Forcing SSH Login") — Lab Edition

A self-contained lab that teaches how SSH password-guessing attacks (and the
defenses against them) work. It ships **both** a disposable local SSH server
and a credential tester, so the whole exercise runs entirely on `127.0.0.1` —
no real server is ever required or targeted.

> 🔒 **Hard-coded safety limit**: `ssh_credential_tester.py` refuses to run
> against any host that isn't a private (RFC 1918) or loopback address — this
> is not a flag you can turn off. See `SECURITY.md`.

## What this project is about

Weak, reused, or default SSH passwords are one of the most common ways
servers get compromised. Tools like Hydra and Medusa automate testing a list
of candidate passwords against a login service — this is standard
penetration-testing technique, taught in every intro security/OSCP-style
course, and used defensively to check your *own* systems for weak credentials.

This project teaches:
- How an automated credential-testing loop works against SSH
- Why delays, lockouts (`fail2ban`), and rate limiting matter
- Why key-based auth (disabling password auth entirely) is the real fix

## How it works

1. **`src/local_test_ssh_server.py`** — spins up a tiny SSH server bound only
   to `127.0.0.1`, accepting one username/password you choose (intentionally
   weak, for the exercise).
2. **`src/ssh_credential_tester.py`** — connects to a target with
   [Paramiko](https://www.paramiko.org/), trying each password from a
   wordlist against the given username, with a configurable delay and a hard
   cap on attempts (`--max-attempts`) to mirror how a real lockout policy
   would stop you.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

**Terminal 1 — start the disposable lab server:**
```bash
python3 src/local_test_ssh_server.py --port 2222 --user testuser --password hunter2
```

**Terminal 2 — run the credential tester against it:**
```bash
python3 src/ssh_credential_tester.py \
  --host 127.0.0.1 --port 2222 \
  --user testuser \
  --wordlist wordlists/common_passwords.txt \
  --delay 0.5 --max-attempts 20
```

Expected output ends with something like:
```
[+] SUCCESS: testuser:hunter2
[!] This account has a weak password. Rotate it and consider disabling
    password auth in favor of SSH keys.
```

Try it again after changing the server's password to something **not** in
`wordlists/common_passwords.txt` to see the "no valid password found" path.

## Project structure

```
04-ssh-brute-force-lab/
├── src/
│   ├── ssh_credential_tester.py
│   └── local_test_ssh_server.py
├── wordlists/common_passwords.txt
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Defensive takeaways (the actual point of this project)

- Disable SSH password authentication; use key-based auth only
  (`PasswordAuthentication no` in `sshd_config`)
- Install `fail2ban` or equivalent to auto-block repeated failed logins
- Use non-default ports / a VPN / bastion host to reduce exposure
- Enforce strong, unique passwords and MFA where password auth is unavoidable

## License
MIT — see `LICENSE`.
