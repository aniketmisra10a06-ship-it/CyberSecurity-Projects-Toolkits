# Security Policy

## Supported Versions

This is an **educational project** (lesson #18 of a beginner ethical-hacking
curriculum), not a maintained production security product. There is a single
current version of the code in this repository; there are no older
"supported versions" to track.

| Version | Supported |
| ------- | --------- |
| main / latest | :white_check_mark: (educational use only) |

---

## Reporting a Vulnerability

If you find a bug in this tool itself (e.g., the `--i-have-authorization`
gate can be bypassed, `--dry-run` unexpectedly sends real packets, or the
restore-on-exit handler fails to run) please report it so it can be fixed —
these are exactly the kinds of issues that matter most in a project whose
entire purpose is teaching *safe* exploration of an offensive technique.

- **Placeholder contact**: open an issue in this repository's issue tracker,
  or email `security@example.com` (placeholder — replace with a real
  maintainer contact before any public distribution of this project).
- Please include: the command you ran, expected vs. actual behavior, your
  OS/Python/Scapy versions, and whether you were in `--dry-run` or live mode.
- There is no bug bounty associated with this educational project.

---

## Scope

In scope for security reports:

- The CLI tool `arp_spoof_lab.py` itself and its safety mechanisms
  (`--dry-run`, `--i-have-authorization`, auto-restore-on-exit).
- Documentation (`README.md`, this file) that could mislead a user about
  the legality, risk, or safe operation of this tool.

Out of scope:

- The general concept of ARP spoofing / the ARP protocol's lack of
  authentication (that's the entire point of the lesson, not a bug).
- Misuse of this tool against networks/devices the user does not own or
  is not authorized to test — that is a user responsibility and policy
  matter, covered under "Responsible Use" below, not a code
  vulnerability.
- Any functionality explicitly out of this project's stated scope
  (traffic sniffing, credential capture, packet content manipulation) —
  these are intentionally absent and will not be added.

---

## Responsible Use / Dual-Use Tool Disclosure

**This is a dual-use offensive security tool.** The same technique that
makes it valuable for teaching defenders how ARP spoofing/MITM attacks
work is the technique a malicious actor could use to attack a real
network. This project is intended **exclusively** for:

- Hands-on learning in an isolated lab environment you control (e.g., a
  VirtualBox/VMware host-only or internal virtual network — see
  README.md's "How to set up a safe lab" section), or
- Authorized penetration testing / red-team engagements where you hold
  explicit, documented, written permission to test the target network.

**Do not** use this tool against any network or device you do not own
and do not have explicit written authorization to test. Doing so is
likely illegal in your jurisdiction (see README.md's "Legal & Ethical
Use" section for examples of applicable laws) and may cause real
disruption to real people's network connectivity.

### Built-in safety mechanisms (and why they matter)

| Mechanism | What it does | Why it's a mitigation |
|---|---|---|
| `--dry-run` | Only prints the ARP packets that *would* be sent; never opens a raw socket or sends anything | Lets anyone read/study/test the tool's logic with zero risk to any real network, and without needing root |
| `--i-have-authorization` | Required flag to run in any live (non-dry-run) mode; the tool refuses to run and prints a legal warning if it's missing | Prevents accidental live execution; forces an explicit, affirmative, logged assertion of authorization before any packet is sent |
| Auto-restore on exit (`SIGINT`/`SIGTERM` handler) | Installed before any live poisoning begins; Ctrl+C or a kill signal triggers sending correct ARP replies to undo the poisoning before the process exits | Reduces the chance that an interrupted or aborted session leaves a victim's ARP cache permanently corrupted, minimizing unintended collateral disruption |
| `--restore` mode | Lets you explicitly re-run just the cleanup step at any time | Gives you a manual recovery path if something went wrong or a previous run didn't clean up (e.g., a hard crash) |
| Narrow scope (no sniffing/MITM content tooling) | The tool only poisons/restores ARP caches; it does not capture or alter victim traffic | Limits the "blast radius" of what the tool can do even if misused, and keeps the lesson focused on the ARP-poisoning mechanism itself |

These mechanisms are **safety defaults, not guarantees**. They are
deliberately simple checks (a CLI flag, a signal handler) and can be
bypassed by anyone willing to modify the source. They exist to prevent
*accidental* misuse and to make *intentional* misuse an unambiguous,
deliberate choice by the user — not to make malicious use impossible.
Ultimate responsibility for lawful, authorized use rests with the
person running this tool.
