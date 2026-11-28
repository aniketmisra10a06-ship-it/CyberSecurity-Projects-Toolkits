#!/usr/bin/env python3
"""
run_recon.py - Thin wrapper that drives Recon-ng non-interactively against a
domain you specify, using a small set of passive OSINT modules, and reminds
you of the authorization requirement before doing anything.

This script does not reimplement Recon-ng; it shells out to the real
`recon-ng` CLI (which you must install separately - see README.md) and feeds
it commands, which is the officially supported way to automate Recon-ng.

Usage:
    python3 src/run_recon.py --domain example.com --i-have-permission
"""
import argparse
import shutil
import subprocess
import sys
import tempfile

RECON_COMMANDS_TEMPLATE = """
workspaces create {workspace}
workspaces select {workspace}
modules load recon/domains-hosts/hackertarget
options set SOURCE {domain}
run
modules load recon/domains-contacts/whois_pocs
options set SOURCE {domain}
run
modules load reporting/csv
options set FILENAME ./output/{workspace}_report.csv
run
exit
"""


def main():
    parser = argparse.ArgumentParser(description="Run passive OSINT recon with Recon-ng against a domain")
    parser.add_argument("--domain", required=True, help="Domain you own or are authorized to research")
    parser.add_argument("--workspace", default="auto_recon")
    parser.add_argument("--i-have-permission", action="store_true",
                         help="Confirm you have authorization to research this domain")
    args = parser.parse_args()

    if not args.i_have_permission:
        print("[-] Refusing to run without --i-have-permission.")
        print("    Only point this at a domain you own or have explicit authorization to research.")
        sys.exit(1)

    if shutil.which("recon-ng") is None:
        print("[!] recon-ng is not installed or not on PATH.")
        print("    Install it from https://github.com/lanmaster53/recon-ng and retry.")
        sys.exit(1)

    commands = RECON_COMMANDS_TEMPLATE.format(workspace=args.workspace, domain=args.domain)
    with tempfile.NamedTemporaryFile("w", suffix=".rc", delete=False) as f:
        f.write(commands)
        rc_path = f.name

    print(f"[*] Generated resource script: {rc_path}")
    print(f"[*] Running: recon-ng -r {rc_path}")
    subprocess.run(["recon-ng", "-r", rc_path])
    print(f"[*] Report (if the modules succeeded) should be at ./output/{args.workspace}_report.csv")


if __name__ == "__main__":
    main()
