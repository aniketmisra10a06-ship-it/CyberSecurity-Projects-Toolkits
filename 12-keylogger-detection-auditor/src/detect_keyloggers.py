#!/usr/bin/env python3
"""
detect_keyloggers.py - A defensive auditing tool that scans running
processes on YOUR OWN machine for indicators commonly associated with
keylogging/input-monitoring malware, using psutil.

NOTE ON SCOPE: This project replaces "Building a Simple Keylogger" from the
original project list. A working keystroke-capture tool is input-surveillance
malware/spyware with essentially no legitimate educational use that requires
a functioning version - understanding the *concept* doesn't require shipping
a working capture tool, and building one real risks real misuse. This project
covers the same subject area (how input monitoring works, at the OS/process
level) from the defensive side: how do you detect something trying to do
this on a system you administer?

What it checks (heuristic, not definitive):
    - Processes with suspicious names/paths (common keylogger naming patterns)
    - Processes that have accessibility/input-related libraries loaded
      (Linux: /dev/input/* file handles open; best-effort only)
    - Unusually-named autostart entries (Linux XDG autostart / systemd user
      services) that could persist input-monitoring software across reboots

This is a learning/triage aid, not a certified anti-malware product.

Usage:
    python3 src/detect_keyloggers.py
"""
import os
import re
from pathlib import Path

import psutil

SUSPICIOUS_NAME_PATTERNS = [
    r"keylog", r"keycap", r"klog", r"kblog", r"spyk", r"keystroke",
]
AUTOSTART_DIRS = [
    Path.home() / ".config" / "autostart",
    Path("/etc/xdg/autostart"),
]


def check_process_names():
    print("=== Scanning running processes for suspicious names ===")
    hits = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = proc.info
            haystack = " ".join(filter(None, [
                info.get("name") or "",
                info.get("exe") or "",
                " ".join(info.get("cmdline") or []),
            ])).lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        for pattern in SUSPICIOUS_NAME_PATTERNS:
            if re.search(pattern, haystack):
                hits.append((info["pid"], info.get("name"), info.get("exe")))
                break
    if hits:
        for pid, name, exe in hits:
            print(f"  [!] PID {pid}: {name} ({exe})")
    else:
        print("  No processes matched known suspicious-name patterns.")
    return hits


def check_open_input_devices():
    print("\n=== Scanning for processes with /dev/input/* open (Linux only) ===")
    if not os.path.exists("/dev/input"):
        print("  /dev/input not present on this platform - skipping.")
        return []
    hits = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            for f in proc.open_files():
                if f.path.startswith("/dev/input"):
                    hits.append((proc.info["pid"], proc.info["name"], f.path))
        except (psutil.NoSuchProcess, psutil.AccessDenied, FileNotFoundError):
            continue
    if hits:
        for pid, name, path in hits:
            print(f"  [!] PID {pid} ({name}) has {path} open - review if this is expected "
                  f"(e.g., a legitimate input driver or your own accessibility tool).")
    else:
        print("  No non-kernel processes found with raw /dev/input handles open "
              "(or insufficient permission to check - try running as root for a fuller scan).")
    return hits


def check_autostart_entries():
    print("\n=== Scanning autostart entries for suspicious names ===")
    hits = []
    for directory in AUTOSTART_DIRS:
        if not directory.exists():
            continue
        for entry in directory.glob("*.desktop"):
            text = entry.read_text(errors="ignore").lower()
            for pattern in SUSPICIOUS_NAME_PATTERNS:
                if re.search(pattern, text) or re.search(pattern, entry.name.lower()):
                    hits.append(str(entry))
                    break
    if hits:
        for path in hits:
            print(f"  [!] {path}")
    else:
        print("  No autostart entries matched known suspicious-name patterns.")
    return hits


def main():
    print("Keylogger / Input-Monitoring Indicator Scan (heuristic, local machine only)")
    print("=" * 75)
    name_hits = check_process_names()
    device_hits = check_open_input_devices()
    autostart_hits = check_autostart_entries()

    total = len(name_hits) + len(device_hits) + len(autostart_hits)
    print("\n" + "=" * 75)
    if total == 0:
        print("No indicators found. This is NOT a guarantee the system is clean - "
              "sophisticated keyloggers can evade naming/heuristic checks. Consider "
              "a full anti-malware scan and reviewing unfamiliar processes manually.")
    else:
        print(f"{total} indicator(s) found. Review each one manually - these are "
              "heuristics, not proof of malware. A text editor's spellcheck helper "
              "or a legitimate accessibility tool can also match input-related patterns.")


if __name__ == "__main__":
    main()
