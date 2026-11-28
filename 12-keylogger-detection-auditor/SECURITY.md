# Security Policy

## Purpose and intended use

This tool performs **read-only, local** inspection of processes, open file
handles, and autostart entries on the machine it runs on, to help you
manually triage possible input-monitoring software. It does not capture
keystrokes, does not modify or kill any process, and does not transmit data
anywhere.

## Scope note

This project intentionally does **not** include a working keylogger, even for
"educational comparison" purposes — a functioning keystroke-capture tool is
spyware regardless of framing, and building one isn't necessary to teach
detection techniques. If you're looking for hands-on input-handling code to
study, consider legitimate, consent-based input logging for your own app
(e.g., a game's own key-binding capture, which operates only within that
app's own window and with the user's knowledge) rather than system-wide,
covert capture.

## ⚠️ Use responsibly

- Only run this against systems you own or administer.
- Treat all output as **heuristic leads**, not confirmed findings — both
  false positives (legitimate software matching a naming pattern) and false
  negatives (real malware evading these specific checks) are expected and
  likely.
- Do not use this tool's output as the sole basis for accusing another person
  of running monitoring software — verify through proper channels (IT/
  security team, anti-malware vendor analysis) first.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: keylogger-detection-auditor`.

## Known limitations

- Detection is based on simple name/pattern heuristics and will miss
  renamed, obfuscated, or otherwise evasive software entirely.
- `/dev/input` handle checking is Linux-specific and best-effort; it requires
  sufficient permissions to see other users' open file handles, and will
  silently under-report without them (run with `sudo` for a fuller picture,
  understanding the tradeoffs of running security tools as root).
- Autostart scanning only covers XDG `.desktop` autostart entries, not
  systemd user services, shell profile hooks, or other Linux persistence
  mechanisms, nor Windows/macOS equivalents (see README "Learning extensions").
