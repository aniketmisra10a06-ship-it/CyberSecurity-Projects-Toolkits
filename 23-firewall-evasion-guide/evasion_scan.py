#!/usr/bin/env python3
"""
evasion_scan.py
================

Educational CLI wrapper around the system `nmap` binary that exposes a
small set of *named presets* mapping onto nmap's own, publicly documented
firewall/IDS evasion flags.

This script does NOT implement any new scanning or evasion technique. It
shells out to the real `nmap` tool and simply builds the command line for
you, so that students can see -- and optionally run -- the standard flags
taught in every introductory pentesting course:

    - packet fragmentation      (-f / --mtu)
    - decoy scanning            (-D)
    - timing templates          (-T0 .. -T5)
    - source port manipulation  (-g / --source-port)

See README.md in this project for a full conceptual explanation of each
technique, legal/ethical requirements, and recommended safe practice
targets (scanme.nmap.org).

IMPORTANT: This tool refuses to run a real (non-dry-run) scan unless you
pass --i-have-authorization, confirming you have explicit permission to
scan the target. Running port scans / evasion techniques against systems
you do not own or do not have written authorization to test may violate
computer misuse laws in your jurisdiction.
"""

import argparse
import shlex
import shutil
import subprocess
import sys

# ---------------------------------------------------------------------------
# Technique presets
# ---------------------------------------------------------------------------
# Each preset maps a friendly --technique name to the literal nmap
# command-line flags it expands to. These are exactly the flags documented
# in `man nmap` / the official Nmap Reference Guide -- nothing custom.
#
# Using a list of tokens (not a single string) avoids any shell quoting
# ambiguity when we eventually hand the command to subprocess.
TECHNIQUES = {
    "fragment": {
        "flags": ["-f"],
        "description": (
            "Fragment packets (-f). Splits the TCP header across multiple "
            "IP fragments so simple packet-filtering firewalls and some "
            "IDS/IPS signature matchers that do not reassemble fragments "
            "may fail to recognize the scan."
        ),
    },
    "fragment-heavy": {
        "flags": ["-ff"],
        "description": (
            "Double fragmentation (-ff). Uses smaller fragments than -f "
            "(8 bytes per fragment instead of 16), for devices that need "
            "even more fragmentation to be fooled or whose filters only "
            "inspect the first fragment."
        ),
    },
    "mtu": {
        "flags": ["--mtu", "24"],
        "description": (
            "Custom MTU (--mtu 24). An explicit alternative to -f/-ff that "
            "lets you set your own fragment size (must be a multiple of "
            "8). Achieves the same fragmentation-evasion goal with finer "
            "control."
        ),
    },
    "decoy": {
        "flags": ["-D", "RND:10"],
        "description": (
            "Decoy scan (-D RND:10). Generates 10 random decoy source "
            "IP addresses in addition to your real one, so the target's "
            "logs show scans appearing to come from many hosts at once, "
            "making it harder for a defender to tell which source is the "
            "real attacker (or to triage every alert)."
        ),
    },
    "slow": {
        "flags": ["-T1"],
        "description": (
            "Paranoid/sneaky timing (-T1). Nmap's timing templates run "
            "from -T0 (paranoid, extremely slow, one probe at a time with "
            "long waits) to -T5 (insane, very fast). Slow timing spreads "
            "probes out over time to stay below the per-minute/per-hour "
            "thresholds that trigger IDS/IPS rate-based alerting."
        ),
    },
    "paranoid": {
        "flags": ["-T0"],
        "description": (
            "Paranoid timing (-T0). The slowest built-in template -- "
            "serializes all probes with large delays between them. Mostly "
            "useful against very sensitive IDS, and mainly for teaching; "
            "in practice it can make scans take hours or days."
        ),
    },
    "source-port": {
        "flags": ["-g", "53"],
        "description": (
            "Source port manipulation (-g 53 / --source-port 53). Many "
            "older or misconfigured firewalls trust traffic that appears "
            "to originate from a well-known service port (53/DNS, 80/HTTP, "
            "20/FTP-data) and allow it through without full inspection. "
            "This sets nmap's source port to exploit that misplaced trust."
        ),
    },
    "data-length": {
        "flags": ["--data-length", "24"],
        "description": (
            "Appends random data (--data-length 24) to packets so their "
            "size no longer matches simple signatures that fingerprint "
            "nmap's default, unpadded probe packets."
        ),
    },
    "combo": {
        "flags": ["-f", "-D", "RND:10", "-T1", "-g", "53"],
        "description": (
            "A combined preset: fragmentation + decoys + slow timing + "
            "source-port spoofing together, demonstrating that nmap "
            "evasion flags can be stacked (as they are in real-world "
            "pentest engagements and training labs)."
        ),
    },
}

DEFAULT_SCAN_FLAGS = ["-sS"]  # TCP SYN scan; requires raw-socket privileges.


def build_nmap_command(technique: str, target: str, nmap_path: str, extra_args):
    """Construct the full nmap argument list for the chosen technique."""
    preset = TECHNIQUES[technique]
    cmd = [nmap_path] + DEFAULT_SCAN_FLAGS + preset["flags"]
    if extra_args:
        cmd += extra_args
    cmd.append(target)
    return cmd


def find_nmap():
    """Locate the system nmap binary, or return None if not installed."""
    return shutil.which("nmap")


def main():
    parser = argparse.ArgumentParser(
        prog="evasion_scan.py",
        description=(
            "Educational wrapper around nmap's firewall/IDS evasion flags. "
            "Prints or runs the equivalent nmap command for a named "
            "evasion technique preset. See README.md for full details."
        ),
        epilog=(
            "Examples:\n"
            "  # See what command would be run, without running it:\n"
            "  python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique decoy\n\n"
            "  # Actually run it (only against systems you are authorized to test):\n"
            "  python3 evasion_scan.py --target scanme.nmap.org --technique fragment "
            "--i-have-authorization\n\n"
            "  # List all available technique presets and what they do:\n"
            "  python3 evasion_scan.py --list-techniques\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--target",
        help="Hostname or IP address to scan. Use scanme.nmap.org for safe practice.",
    )
    parser.add_argument(
        "--technique",
        choices=sorted(TECHNIQUES.keys()),
        help="Named evasion technique preset to apply (see --list-techniques).",
    )
    parser.add_argument(
        "--list-techniques",
        action="store_true",
        help="Print all available techniques with an explanation, then exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the nmap command that would be executed, but do not run it. "
        "Does NOT require --i-have-authorization.",
    )
    parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="Mandatory flag confirming you have explicit, documented authorization "
        "to scan --target. Required for any non-dry-run scan.",
    )
    parser.add_argument(
        "--nmap-path",
        default="nmap",
        help="Path to the nmap binary, if not on PATH (default: 'nmap').",
    )
    parser.add_argument(
        "--extra-nmap-arg",
        action="append",
        dest="extra_args",
        default=[],
        help="Additional raw nmap argument to append (may be given multiple times), "
        "e.g. --extra-nmap-arg -v",
    )

    args = parser.parse_args()

    if args.list_techniques:
        print("Available --technique presets:\n")
        for name, preset in TECHNIQUES.items():
            flags = " ".join(preset["flags"])
            print(f"  {name:<15} nmap flags: {flags}")
            print(f"      {preset['description']}\n")
        return 0

    # From here on we are actually trying to build/run a scan command.
    if not args.target:
        parser.error("--target is required (unless using --list-techniques)")
    if not args.technique:
        parser.error("--technique is required (unless using --list-techniques)")

    nmap_path = args.nmap_path
    # Resolve a bare 'nmap' against PATH so dry-run output and the authorization
    # check both reflect reality; a user-supplied explicit path is used as-is.
    resolved = find_nmap() if nmap_path == "nmap" else shutil.which(nmap_path) or (
        nmap_path if __import__("os").path.isfile(nmap_path) else None
    )

    cmd = build_nmap_command(args.technique, args.target, nmap_path, args.extra_args)
    printable = " ".join(shlex.quote(part) for part in cmd)

    if args.dry_run:
        print("[DRY RUN] The following nmap command would be executed:")
        print(f"  {printable}")
        print(f"\nTechnique: {args.technique}")
        print(f"  {TECHNIQUES[args.technique]['description']}")
        if resolved is None:
            print(
                "\nNote: nmap does not appear to be installed on this system, so this "
                "command could not actually be run here. See README.md for install "
                "instructions."
            )
        return 0

    # ---- Non-dry-run (live) path: enforce the authorization gate ----
    if not args.i_have_authorization:
        print(
            "ERROR: Refusing to run a live scan without --i-have-authorization.\n"
            "You must explicitly confirm you have permission to scan the target.\n"
            "Add --i-have-authorization to proceed, or use --dry-run to only print "
            "the nmap command without executing it.\n\n"
            "Only scan systems you own, scanme.nmap.org (nmap's official public "
            "test target), or systems you have explicit written authorization to "
            "test. See the 'Legal & Ethical Use' section of README.md.",
            file=sys.stderr,
        )
        return 2

    if resolved is None:
        print(
            "ERROR: 'nmap' was not found on this system.\n\n"
            "Install it first:\n"
            "  Debian/Ubuntu : sudo apt-get install nmap\n"
            "  Fedora/RHEL   : sudo dnf install nmap\n"
            "  macOS (brew)  : brew install nmap\n"
            "  Windows       : https://nmap.org/download.html\n\n"
            "Then re-run this command, or use --nmap-path to point at the binary "
            "directly.",
            file=sys.stderr,
        )
        return 127

    print("Running:")
    print(f"  {printable}\n")
    try:
        result = subprocess.run(cmd)
    except PermissionError:
        print(
            "ERROR: Permission denied running nmap. Many scan types (e.g. -sS) "
            "require raw-socket privileges; try running with sudo, or use a scan "
            "type that does not require elevated privileges.",
            file=sys.stderr,
        )
        return 126
    except FileNotFoundError:
        print(f"ERROR: Could not execute '{nmap_path}'.", file=sys.stderr)
        return 127

    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
