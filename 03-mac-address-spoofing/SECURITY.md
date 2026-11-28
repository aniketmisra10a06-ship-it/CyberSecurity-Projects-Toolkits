# Security Policy

## Purpose and intended use

This tool changes the MAC address of a network interface **on the local
machine it runs on**. It is intended for privacy testing, learning, and
auditing access controls on networks/devices you own or administer.

## ⚠️ Legal and ethical notice

- Using a spoofed MAC address to evade legitimate access controls, impersonate
  another specific device to gain unauthorized network access, or commit
  fraud (e.g., bypassing a paid Wi-Fi hotspot's device limits) may violate
  terms of service, acceptable-use policies, or local law. You are
  responsible for how you use this on networks you don't own/administer.
- Changing your MAC on your **own** device/network for privacy or testing is
  routine and is what this tool is designed for.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

This script runs privileged (`ip link`) commands via `subprocess`. Potential
concerns:
- Command/argument injection if `iface` or `mac` values are not validated
  before being passed to `subprocess.run()`.

The current implementation validates MAC format with a regex and passes
arguments as a list (not through a shell), which avoids shell injection, but
please still report any bypass you find:

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: mac-address-spoofing`.

## Known limitations

- Linux-only; relies on `ip link` and root privileges to apply changes.
- The "original MAC" backup is a plain file in `/tmp`; it is not
  tamper-protected and will not survive a reboot that clears `/tmp`. For
  anything important, note your hardware MAC manually (often printed on the
  device or visible via `ethtool -P <iface>`).
- Does not validate that a chosen MAC doesn't collide with another device
  already on your LAN (which would cause connectivity problems for both).
