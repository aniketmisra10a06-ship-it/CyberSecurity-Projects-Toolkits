# 12 · Keylogger Detection & Process Auditor

A defensive, Linux-focused tool that scans **your own running system** for
heuristic indicators of keylogging/input-monitoring software: suspiciously
named processes, processes holding raw `/dev/input/*` handles open, and
autostart entries that could persist such software across reboots.

## ⚠️ A note on why this project replaces "Building a Simple Keylogger"

The original list included "Building a Simple Keylogger." A working
keystroke-capture tool is input-surveillance software (spyware) — understanding
*how input monitoring works* doesn't require shipping a functioning capture
tool, and a working one carries real potential for misuse against people who
haven't consented, regardless of the stated intent. This project covers the
same underlying subject (how software can observe user input at the OS level,
and what that implies for defenders) from the side that's actually useful to
build hands-on: **detection**.

## What this project is about

- How keylogging software typically persists and hides (naming tricks,
  autostart entries)
- How to use `psutil` to inspect running processes and their open file handles
- Why detecting input-monitoring software is inherently heuristic — there's
  no single, certain signal — and why this is only ever a triage aid, not a
  guarantee of safety

## How it works

`src/detect_keyloggers.py` runs three independent checks:
1. **Process name/command-line matching** against patterns commonly seen in
   keylogger tool names (e.g., "keylog", "klog").
2. **Open `/dev/input/*` handles** (Linux) — processes that have a raw input
   device file open, which legitimate input-monitoring malware (and some
   legitimate tools, like certain accessibility software) would need.
3. **Autostart entry scanning** — looks at `~/.config/autostart` and
   `/etc/xdg/autostart` `.desktop` files for suspicious names/content that
   could be used to relaunch monitoring software on login.

Each check prints what it found so you can manually review — this tool makes
no automatic "malicious/clean" determination.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 src/detect_keyloggers.py

# For a fuller scan of open file handles (may need elevated permissions
# to see other users' processes):
sudo python3 src/detect_keyloggers.py
```

Example output:
```
=== Scanning running processes for suspicious names ===
  No processes matched known suspicious-name patterns.

=== Scanning for processes with /dev/input/* open (Linux only) ===
  No non-kernel processes found with raw /dev/input handles open...

=== Scanning autostart entries for suspicious names ===
  No autostart entries matched known suspicious-name patterns.

No indicators found. This is NOT a guarantee the system is clean...
```

## Project structure

```
12-keylogger-detection-auditor/
├── src/detect_keyloggers.py
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## If you suspect a real keylogger on your machine

- Run a reputable, up-to-date anti-malware scan in addition to this tool
- Review all autostart/startup entries and unfamiliar running processes
  manually
- On a work machine, follow your organization's incident-response process
  and involve IT/security rather than only self-triaging
- Change passwords for sensitive accounts from a **different, trusted**
  device, since a compromised machine shouldn't be used to reset credentials
  for itself

## Learning extensions

- Add Windows support (registry `Run` keys, `Startup` folder)
- Add a check for suspicious kernel modules (`lsmod`) on Linux
- Cross-reference findings against VirusTotal hash lookups (for a file you
  already suspect, using your own API key)

## License
MIT — see `LICENSE`.
