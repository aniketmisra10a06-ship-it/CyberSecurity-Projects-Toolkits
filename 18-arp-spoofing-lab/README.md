# 18 — Simple ARP Spoofing Attack (Educational Lab)

A Scapy-based Python CLI tool for learning how **ARP spoofing / ARP cache
poisoning** works on a local area network (LAN), and why it matters from a
defensive standpoint. This is project #18 in a beginner "ethical hacking"
curriculum, and is functionally equivalent in spirit (though deliberately
smaller in scope) to the well-known `arpspoof` tool bundled in `dsniff` on
Kali Linux.

---

## Legal & Ethical Use

> **ARP spoofing other people's devices or networks without explicit
> written authorization is ILLEGAL in most jurisdictions.** It is
> analogous to unauthorized computer access and wiretapping laws — for
> example the U.S. Computer Fraud and Abuse Act (CFAA), the UK Computer
> Misuse Act, the EU's Directive on Attacks against Information Systems,
> and comparable statutes elsewhere. It can also violate your ISP's or
> employer's terms of service and expose you to civil liability.
>
> **Only use this tool on a lab network that you own (e.g. an isolated
> VirtualBox/VMware host-only network, or your own home LAN where every
> device is yours), or on a network for which you have explicit,
> documented, written authorization to perform security testing** (such
> as a signed penetration-testing engagement letter / rules of
> engagement).
>
> This tool deliberately requires you to pass `--i-have-authorization`
> before it will send a single real packet, and defaults to a safe
> `--dry-run` mode. These are speed bumps, not a substitute for your own
> judgment and legal responsibility.

### How to set up a safe lab

The safest way to practice is on a network with **no real devices on
it at all**:

1. Install a hypervisor (VirtualBox or VMware Workstation/Fusion).
2. Create an **isolated "host-only" or "internal" virtual network**
   (e.g. VirtualBox's "Host-only Adapter", or an "Internal Network" with
   no uplink to your real LAN). This guarantees nothing you do can reach
   anyone else's device.
3. Create (at least) two VMs attached to that isolated network:
   - **VM-A ("target")** — any lightweight Linux distro (e.g. Debian,
     Ubuntu Server, Alpine) or an old Windows VM.
   - **VM-B ("gateway")** — can be another small Linux VM acting as a
     stand-in router, or simply the VirtualBox/VMware virtual router for
     that network.
4. Run this tool from a third machine, **VM-C ("attacker")**, also
   attached to the same isolated network — or from your host if your
   hypervisor bridges it into the isolated segment.
5. Confirm with `ip addr` / `ifconfig` on each VM that they only have
   interfaces on the isolated network (no bridged/NAT adapter that could
   leak onto your real home/office LAN).
6. Only after confirming full isolation, run this tool with
   `--i-have-authorization` against VM-A/VM-B's IPs.

Alternatively, if you only have a single home LAN, you may use this tool
**only against devices you personally own** on that LAN (e.g., your own
laptop as the "target" and your own router as the "gateway"), with the
understanding that other devices on a shared home/office network are not
"yours" to test even if you live with their owners — get everyone's
explicit agreement first, or stick to the isolated-VM lab above.

---

## What is ARP Spoofing?

**ARP (Address Resolution Protocol)** resolves an IPv4 address to the
MAC (hardware) address of the device that owns it, within a local
Ethernet/Wi-Fi segment. When device A wants to send an IP packet to
device B on the same LAN, it needs B's MAC address to build the
Ethernet frame, so it:

1. Broadcasts an **ARP request**: "Who has IP `B`? Tell `A`."
2. The device that owns `B` replies with an **ARP reply** ("is-at"):
   "`B` is at MAC `bb:bb:bb:bb:bb:bb`."
3. Device A caches that IP→MAC mapping in its **ARP cache/table** so it
   doesn't have to ask again for a while.

**The protocol has no authentication.** Any device on the LAN can send
an ARP reply — even an unsolicited ("gratuitous") one that nobody asked
for — and most operating systems will accept it and overwrite their ARP
cache. This is the vulnerability ARP spoofing exploits.

### How ARP cache poisoning creates a Man-in-the-Middle (MITM) position

Consider a target machine `T` that normally talks to the LAN's gateway
`G`:

```
Before attack:
  T's ARP cache:  G's IP -> G's real MAC
  G's ARP cache:  T's IP -> T's real MAC

  T <-----------------------------> G      (direct traffic)
```

An attacker `A` sends T a forged ARP reply claiming "`G`'s IP is at
`A`'s MAC", and (optionally) sends G a forged ARP reply claiming "`T`'s
IP is at `A`'s MAC":

```
After attack:
  T's ARP cache:  G's IP -> A's MAC   (poisoned!)
  G's ARP cache:  T's IP -> A's MAC   (poisoned!, if bidirectional)

        attacker is now "in the middle" at Layer 2:
  T <------> A <------> G
```

Now, any Ethernet frame T addresses to G's IP is actually delivered to
A's network interface first (because T's cache says G's IP lives at A's
MAC), and likewise for G→T traffic if the gateway was poisoned too.
This is the ARP-spoofing/MITM technique taught in this lab.

**What an attacker could do next** (traffic interception, modification,
sniffing credentials, etc.) is **out of scope for this tool** — see
"Scope" below. This project teaches and demonstrates only the ARP
poisoning/positioning mechanism, and how to reverse it.

### Why it's called "spoofing" and "poisoning"

- **Spoofing**: the attacker's ARP replies lie about which MAC address
  an IP belongs to.
- **Poisoning**: those lies corrupt ("poison") the victim's ARP cache so
  it holds incorrect data until it naturally expires or is corrected.

---

## Scope

This tool performs **only**:

- Sending spoofed ARP "is-at" replies to poison a target's (and
  optionally a gateway's) ARP cache.
- Sending truthful ARP "is-at" replies to **restore** the correct
  mappings afterward.
- A `--dry-run` mode that prints the packets that would be sent.

This tool **deliberately does not**:

- Sniff, capture, log, or display any victim network traffic.
- Enable IP forwarding on the attacker machine for you.
- Intercept, modify, inject into, or relay any victim traffic content.
- Harvest credentials or perform any post-MITM action whatsoever.

Those topics belong to separate, clearly-labeled lessons elsewhere in
the curriculum. Keeping this project narrowly scoped to the ARP
poisoning mechanism itself makes it easier to study, audit, and reason
about safely.

---

## Features

- **CLI interface** (`argparse`) with full `--help` text.
- **`--dry-run` mode**: constructs and prints every ARP packet that
  would be sent — no packets touch the network, no root required. Good
  for reading/testing the tool's logic safely.
- **`--i-have-authorization` gate**: live (non-dry-run) mode refuses to
  run at all unless this flag is explicitly passed, printing a clear
  legal warning otherwise.
- **One-way or `--bidirectional` poisoning**: poison only the target's
  cache, or both the target's and the gateway's.
- **`--restore` mode**: sends correct ARP replies to undo poisoning on
  demand.
- **Automatic restore on exit**: a `SIGINT`/`SIGTERM` handler is
  installed before any live poisoning begins, so pressing Ctrl+C (or
  the process being killed) always attempts to restore the target's
  (and gateway's) ARP cache before the process exits. The same restore
  also runs in the `finally` block if the poisoning loop ends on its
  own (e.g., via `--count`).
- **`--count` / `--interval`**: control how many poisoning rounds to
  send and how far apart, instead of running forever.

---

## Prerequisites

- Linux, macOS, or Windows (with Npcap) — Scapy's ARP send/receive
  needs raw-socket style access.
- **Root/Administrator privileges** for any *live* (non-dry-run) packet
  send — `sudo` on Linux/macOS, an elevated shell on Windows.
- Python 3.8+
- [Scapy](https://scapy.net/) (installed via `requirements.txt`)
- A lab network you control: an isolated VirtualBox/VMware host-only
  network (recommended), or your own home LAN testing only your own
  devices. See "How to set up a safe lab" above.

`--dry-run` mode needs **none** of the root/network prerequisites above
— it only needs Python 3 and Scapy installed, so you can read and test
the tool's logic on any machine.

---

## Setup

```bash
# 1. Clone/copy this project, then enter it
cd 18-arp-spoofing-lab

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Confirm the tool loads and shows help (no root needed for this)
python3 arp_spoof_lab.py --help
```

---

## Usage Examples

### 1. Dry run first (always do this first!)

No root, no live network needed — just prints what would be sent:

```bash
python3 arp_spoof_lab.py --dry-run \
    --target 192.168.56.10 \
    --gateway 192.168.56.1 \
    --iface eth1
```

### 2. Live run, on your isolated lab network, with authorization

Requires root and the explicit authorization flag:

```bash
sudo python3 arp_spoof_lab.py \
    --target 192.168.56.10 \
    --gateway 192.168.56.1 \
    --iface eth1 \
    --i-have-authorization
```

Press `Ctrl+C` at any time — the tool will automatically send restoring
ARP replies before it exits.

### 3. Live run, bidirectional (poison both target and gateway)

```bash
sudo python3 arp_spoof_lab.py \
    --target 192.168.56.10 \
    --gateway 192.168.56.1 \
    --iface eth1 \
    --i-have-authorization \
    --bidirectional
```

### 4. Manually restore ARP caches

Useful if a previous run crashed before it could clean up, or you want
to restore without poisoning first:

```bash
sudo python3 arp_spoof_lab.py \
    --target 192.168.56.10 \
    --gateway 192.168.56.1 \
    --iface eth1 \
    --i-have-authorization \
    --restore
```

### 5. What happens if you forget `--i-have-authorization`?

```bash
python3 arp_spoof_lab.py --target 192.168.56.10 --gateway 192.168.56.1 --iface eth1
```

The tool prints the legal warning and refuses to run (exit code 2) —
it never attempts to send a live packet.

---

## Project Structure

```
18-arp-spoofing-lab/
├── arp_spoof_lab.py     # Main CLI tool (Scapy-based ARP poisoning/restoration)
├── requirements.txt     # Python dependencies (scapy)
├── README.md            # This file
├── SECURITY.md          # Responsible-use / dual-use disclosure, reporting
├── LICENSE              # MIT License
└── .gitignore           # Python-focused ignore rules
```

---

## Security Considerations

### How this attack is detected and defended against in the real world

Because ARP has no authentication, defenses generally work by adding
trust/verification on top of it, or by bypassing it where possible:

- **Dynamic ARP Inspection (DAI)**: a switch feature (e.g., on Cisco
  switches) that validates ARP packets against a trusted binding table
  (usually built from DHCP snooping) and drops ARP packets that don't
  match a known, legitimate IP-to-MAC-to-port binding. This is the
  industry-standard defense on managed switched networks.
- **Static ARP entries**: manually configuring a permanent, unchangeable
  IP→MAC mapping for critical hosts (e.g., the gateway) on sensitive
  machines, so a spoofed ARP reply is simply ignored. Doesn't scale well
  but is useful for a handful of high-value hosts.
- **802.1X port-based network access control**: requires devices to
  authenticate before they're allowed to send traffic on a switch port
  at all, reducing the pool of devices that could ever inject spoofed
  ARP traffic.
  **(Note: 802.1X is about *admission to the network*, not ARP
  validation itself, but it meaningfully narrows who can attempt this
  attack in the first place.)**
- **`arpwatch` / ARP monitoring tools**: passively monitor ARP traffic
  on a segment and alert administrators when an IP's MAC binding
  changes unexpectedly ("flip-flopping"), which is a strong signal of
  ARP spoofing in progress.
- **Encrypted, authenticated protocols (TLS/HTTPS, SSH, VPNs)**: ARP
  spoofing only gives an attacker a position to see/intercept Layer-2
  traffic; it does **not** break encryption. Using TLS everywhere means
  that even a successful MITM position yields only encrypted traffic the
  attacker cannot read or tamper with undetected (certificate
  validation will fail for a tampered connection).
- **VLAN segmentation**: smaller broadcast domains limit how many hosts
  are even reachable for ARP poisoning from a given access point.
- **Port security / 1-MAC-per-port policies**: can reduce an attacker's
  ability to spoof multiple MAC addresses from one switch port.

### Notes on this tool's own safety mechanisms

- Everything that can send a live packet is gated behind
  `--i-have-authorization`.
- `--dry-run` lets you fully read/exercise the code path with zero risk.
- The restore-on-exit signal handler means an interrupted lab session
  shouldn't leave victim machines with a corrupted ARP cache.
- Still, ARP caches on real operating systems may also hold a TTL-based
  expiry independent of this tool — always verify (e.g., `arp -a`) that
  a target's cache is correct after you finish a lab session.

---

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE)
for details.
