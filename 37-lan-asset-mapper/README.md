# LAN Network Discovery / Asset Mapper

A Python CLI that discovers devices on **your own local network segment**
via ARP requests (using [Scapy](https://scapy.net/)), enriches them with
best-effort vendor and hostname information, and tracks an inventory
over time — flagging new devices that join the network and devices that
disappear. A practical, low-impact asset-management tool for a home
network, small office, or lab.

> ARP requests are the same broadcast mechanism every device on a LAN
> already uses to find its neighbors — this is not an intrusive scan.
> Still, only run this on networks you own or administer. See
> [SECURITY.md](SECURITY.md).

## What this project is about

"What's actually on my network right now?" is a basic asset-management
question that's surprisingly easy to lose track of — guest devices,
forgotten IoT gadgets, an unexpected device someone plugged in. This
tool answers it by:

1. Sending ARP "who-has" requests across the IP range you specify.
2. Recording the IP/MAC of everything that answers.
3. Looking up each MAC's vendor (via Scapy's bundled OUI database, with
   a small built-in fallback table) and attempting reverse DNS for a
   hostname.
4. Comparing against a local inventory file from previous runs, so it
   can tell you: **what's new**, **what's missing**, and **what changed
   IP**.

## How it works

```
lanmapper/
├── discovery.py    # arp_scan(): sends ARP requests via Scapy, collects responses
├── vendor.py        # Best-effort MAC OUI -> vendor name lookup
├── hostnames.py      # Best-effort reverse DNS lookup
├── inventory.py      # Builds/merges/diffs a persistent JSON inventory
├── report.py         # Console / JSON / HTML rendering
└── cli.py            # argparse CLI, authorization gate, orchestration
```

- `discovery.arp_scan()` builds a single `Ether()/ARP(pdst=cidr)` Scapy
  packet (Scapy expands a CIDR range into one request per address
  internally) and sends it with `srp()`, which requires raw-socket
  privileges (run as root, or grant `CAP_NET_RAW`/`CAP_NET_ADMIN` on
  Linux).
- `vendor.lookup_vendor()` first tries Scapy's own bundled manufacturer
  database, then a small fallback table, and specifically detects
  **locally administered** MAC addresses (common for VMs, containers,
  and privacy-randomized MACs on modern phones/laptops) which will
  never match a real vendor.
- `inventory.py` keeps a `first_seen`/`last_seen` timestamp per MAC
  address in a local JSON file, written atomically. `diff_inventory()`
  is pure logic (no I/O), so it's fully unit tested without a real
  network.
- `cli.py` requires an explicit, typed authorization confirmation before
  scanning (consistent with the other tools in this set), since even a
  low-impact ARP sweep should only ever run on networks you control.

## Setup

```bash
git clone <this-repo-url>
cd lan-asset-mapper
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**ARP scanning requires raw-socket privileges.** On Linux/macOS, run
with `sudo`:

```bash
sudo .venv/bin/python -m lanmapper.cli 192.168.1.0/24
```

(Using `sudo <venv>/bin/python` rather than `sudo python3` ensures the
virtualenv's installed `scapy` is used.)

## Usage

```bash
# Scan your home/office subnet:
sudo python3 -m lanmapper.cli 192.168.1.0/24

# Specify the network interface explicitly (useful on multi-homed hosts):
sudo python3 -m lanmapper.cli 192.168.1.0/24 --iface eth0

# Skip DNS lookups for a faster scan, write JSON + HTML reports:
sudo python3 -m lanmapper.cli 192.168.1.0/24 --no-dns \
  --json out/inventory.json --html out/inventory.html

# Use a custom inventory file location (e.g. for monitoring multiple VLANs separately):
sudo python3 -m lanmapper.cli 10.0.5.0/24 --inventory-file inventories/vlan5.json

# Skip the interactive confirmation for scheduled/cron use:
sudo python3 -m lanmapper.cli 192.168.1.0/24 --yes-i-own-this
```

### Full option list

```
usage: lan-mapper [-h] [-i IFACE] [-t TIMEOUT] [--retry RETRY] [--no-dns]
                   [--inventory-file INVENTORY_FILE] [--json PATH] [--html PATH]
                   [--yes-i-own-this]
                   cidr
```

### Running it on a schedule

```cron
# Check the office LAN every hour and keep a running inventory
0 * * * * cd /path/to/lan-asset-mapper && sudo .venv/bin/python -m lanmapper.cli \
  192.168.1.0/24 --no-dns --inventory-file office_lan.json --yes-i-own-this >> lan_mapper.log 2>&1
```

Pipe the console output (which clearly marks "NEW device(s)") to your
own alerting, or parse the JSON report for integration with a SIEM/
asset-management system.

## Running the tests

```bash
pip install -r requirements.txt
pytest -v
```

Tests cover vendor lookup, inventory build/merge/diff logic (all pure,
no network needed), and a sanity check that `arp_scan()` runs cleanly
end-to-end. The suite does not assume any particular network topology —
it only checks that scanning a tiny loopback-adjacent range doesn't
raise, which works in CI without special privileges or an exception for
"not root" since Scapy only raises on an actual permission failure.

## Legal / ethical use — read this

**Only run this against networks you own or administer.** ARP requests
don't cross routers, so this tool can only ever see devices on the same
local network segment you're already connected to — it cannot be used
to scan a remote or third-party network over the internet. Still, follow
your organization's policy before scanning a shared office network. See
[SECURITY.md](SECURITY.md).

## Extending it

- Add a lightweight TCP port probe (reusing the approach from the
  "Vulnerability Scanner" project in this set) to guess device *type*
  (printer, NAS, IoT camera) in addition to vendor.
- Add mDNS/Bonjour (`zeroconf` library) lookups for friendlier names on
  networks with Apple/smart-home devices.
- Export the inventory to a CMDB or asset-management tool via its API.
- Add a `--notify-webhook` option (see the "Shodan Asset Exposure
  Monitor" project in this set for a ready-made pattern) to alert on new
  devices automatically.

## License

MIT — see [LICENSE](LICENSE).
