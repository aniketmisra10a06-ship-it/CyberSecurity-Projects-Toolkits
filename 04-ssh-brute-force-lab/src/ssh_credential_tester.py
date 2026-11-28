#!/usr/bin/env python3
"""
ssh_credential_tester.py - Educational SSH credential-strength tester
(what security courses call "SSH brute forcing"), restricted by default to
private/loopback addresses.

This is the same category of technique tools like Hydra/Medusa implement. The
goal here is to understand *why* weak SSH passwords are dangerous and how
rate limiting / fail2ban / key-only auth defend against this - by trying it,
safely, against a test server you control.

HARD SAFETY LIMIT: by default this script refuses to run against anything
that is not a private (RFC1918) or loopback address. There is no flag to
disable this - if you need to test a public host, you must have explicit
written authorization and should use an established, audited tool for that
engagement, not a learning script like this one.

Usage:
    python3 src/ssh_credential_tester.py --host 127.0.0.1 --port 2222 \
        --user testuser --wordlist wordlists/common_passwords.txt \
        --delay 0.5 --max-attempts 20
"""
import argparse
import ipaddress
import socket
import sys
import time

import paramiko


def is_allowed_target(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except Exception:
        return False
    return ip.is_private or ip.is_loopback


def try_login(host, port, username, password, timeout=4) -> bool:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host, port=port, username=username, password=password,
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
            look_for_keys=False, allow_agent=False,
        )
        return True
    except paramiko.AuthenticationException:
        return False
    except (paramiko.SSHException, socket.error) as e:
        print(f"    [!] Connection issue: {e}")
        return False
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(
        description="Educational SSH credential tester (private/loopback targets only)"
    )
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", required=True)
    parser.add_argument("--wordlist", required=True, help="Path to a newline-delimited password list")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds to wait between attempts")
    parser.add_argument("--max-attempts", type=int, default=50,
                         help="Hard cap on attempts, to mirror real lockout/rate-limit thinking")
    args = parser.parse_args()

    if not is_allowed_target(args.host):
        print(f"[-] Refusing to run: '{args.host}' is not a private or loopback address.")
        print("    This tool is restricted to lab/own-infrastructure targets by design.")
        print("    See README.md / SECURITY.md for why, and for legitimate use cases.")
        sys.exit(1)

    with open(args.wordlist, encoding="utf-8", errors="ignore") as f:
        passwords = [line.strip() for line in f if line.strip()]

    print(f"[*] Target: {args.user}@{args.host}:{args.port}")
    print(f"[*] Loaded {len(passwords)} candidate passwords (testing up to {args.max_attempts})")

    attempts = 0
    for password in passwords:
        if attempts >= args.max_attempts:
            print(f"[-] Reached max-attempts ({args.max_attempts}) without success. Stopping "
                  f"(a real server with fail2ban/rate limiting would likely have blocked you already).")
            break
        attempts += 1
        print(f"[{attempts}/{min(len(passwords), args.max_attempts)}] Trying password: {password!r}")
        if try_login(args.host, args.port, args.user, password):
            print(f"\n[+] SUCCESS: {args.user}:{password}")
            print("[!] This account has a weak password. Rotate it and consider disabling")
            print("    password auth in favor of SSH keys.")
            sys.exit(0)
        time.sleep(args.delay)
    else:
        print("[-] No valid password found in wordlist.")


if __name__ == "__main__":
    main()
