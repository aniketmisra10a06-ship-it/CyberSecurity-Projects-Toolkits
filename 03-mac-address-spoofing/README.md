# 03 · MAC Address Spoofing (Changing Your Own Interface's MAC)

A small CLI tool for viewing, randomizing, setting, and restoring the MAC
(hardware) address of a network interface **on the machine you run it on**,
using Linux's `ip link` command.

> This only configures interfaces on your own computer. It has no network or
> remote capability — it cannot change another device's MAC address.

## What this project is about

Every network interface has a Layer 2 MAC address. Most drivers let you
override the burned-in address in software ("MAC spoofing/randomization").
Legitimate reasons to do this include:
- **Privacy**: many OSes now randomize MACs when scanning for Wi-Fi networks
  specifically to prevent long-term tracking by access points.
- **Testing MAC-based access control** you administer (e.g., does your
  router's MAC allow-list actually work?).
- **Learning** how Layer 2 addressing, ARP, and NIC drivers interact.

## How it works

`src/mac_tool.py` wraps the standard `ip link` command:
1. `show <iface>` — parses `ip link show <iface>` to print the current MAC.
2. `randomize <iface>` — generates a random, valid, **locally administered**
   unicast MAC (so it won't collide with a real vendor's assigned range) and
   applies it by bringing the interface down, setting the new address, and
   bringing it back up.
3. `set <iface> <mac>` — same, but with a MAC address you specify.
4. `restore <iface>` — before the first change, the tool saves the original
   hardware MAC to `/tmp/mac_tool_original_<iface>.txt`; `restore` reads it
   back and re-applies it.

## Setup

Linux only (uses `ip link`, part of `iproute2`, pre-installed on virtually all
distros).

```bash
# No pip dependencies - standard library only
python3 --version   # 3.9+
```

## Usage

```bash
# View current MAC (no root needed)
python3 src/mac_tool.py show eth0

# Randomize (requires root to actually change the interface)
sudo python3 src/mac_tool.py randomize eth0

# Set a specific MAC
sudo python3 src/mac_tool.py set eth0 02:11:22:33:44:55

# Restore the original hardware MAC
sudo python3 src/mac_tool.py restore eth0
```

Replace `eth0` with your interface name (`ip link show` to list them — common
names are `eth0`, `wlan0`, `enp3s0`).

## Project structure

```
03-mac-address-spoofing/
├── src/mac_tool.py
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add macOS support (`ifconfig`/`networksetup`)
- Add a `--vendor <OUI>` flag to pick a MAC prefix from a known vendor
- Persist the change across reboots via a systemd-networkd/NetworkManager hook

## License
MIT — see `LICENSE`.
