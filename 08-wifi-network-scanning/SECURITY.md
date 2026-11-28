# Security Policy

## Purpose and intended use

This tool passively lists Wi-Fi networks your own wireless adapter can see,
using standard OS scanning commands. It does not capture handshakes, inject
packets, use monitor mode, or attempt to access any network it lists.

## ⚠️ Legal and ethical notice

- Scanning for nearby networks (seeing SSIDs/signal/channel) is the same
  passive behavior every phone and laptop performs constantly to show you
  available Wi-Fi — it is not, by itself, unauthorized access to anything.
- This tool does **not** attempt to join, deauthenticate, or crack any
  network's password. Doing so against a network you don't own or don't have
  permission to test would be illegal in most jurisdictions and is out of
  scope for this project.
- Be mindful of local regulations on wireless scanning tools, which can vary.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

This tool shells out to `nmcli`/`iwlist` with a user-supplied `--interface`
value.

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: wifi-network-scanning`.

Of particular interest: any way `--interface` could be used for command
injection (arguments are currently passed as a list, not through a shell, but
please report any bypass).

## Known limitations

- Linux-only in this version (see README "Learning extensions" for macOS/
  Windows notes).
- The `iwlist` fallback requires `sudo` and parses human-readable text output,
  which can vary slightly between driver versions — treat parsing as
  best-effort.
- Signal strength/channel values come directly from the OS tool and are not
  independently verified by this script.
