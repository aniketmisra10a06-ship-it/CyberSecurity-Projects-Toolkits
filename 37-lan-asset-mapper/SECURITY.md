# Security Policy

## Purpose and scope of this tool

**LAN Network Discovery / Asset Mapper** sends ARP requests across a
network range you specify and records which devices respond. It is
intended for:

- Home users and small-office/lab administrators wanting a simple
  inventory of what's connected to their own network.
- Security/IT teams tracking asset changes (new devices, missing
  devices) on networks they administer.

ARP is a fundamental, non-intrusive part of how any LAN already
functions — every device performs ARP lookups constantly just to talk to
its neighbors. This tool automates sending those same requests across a
range and recording the replies; it does not exploit anything, does not
send malformed packets, and does not perform ARP spoofing/poisoning
(redirecting other devices' traffic) in any way.

## Authorized use policy

By using this tool you agree to only scan network segments that are:

1. Your own home or personal network, **or**
2. A network you administer in a professional capacity, **or**
3. A network for which you have explicit authorization to perform asset
   discovery.

**Technical limitation that also acts as a safety boundary**: ARP
requests do not cross routers/layer-3 boundaries. This tool can
therefore only ever discover devices on the same local network segment
the scanning machine is already connected to — it is architecturally
incapable of scanning a remote network over the internet. This is a
genuine limitation of ARP, not a feature added for safety, but it does
mean misuse is naturally bounded to networks you already have physical/
logical access to.

Even so, on a shared network (e.g. a corporate LAN, a coworking space,
a shared Wi-Fi network you don't administer), scanning without
permission from the network's actual administrator can violate
acceptable-use policies or, depending on jurisdiction and intent, laws
such as the U.S. CFAA or UK Computer Misuse Act. When in doubt, ask the
network administrator first.

## Built-in safeguards

- Requires an interactive, typed authorization confirmation before
  every scan, unless `--yes-i-own-this` is passed for scheduled use.
- Warns (but does not block) when not running as root, since ARP
  scanning requires raw-socket privileges and a clear error is better
  than a silent failure.
- Writes the inventory file atomically to avoid corruption on an
  interrupted run.
- Performs read-only reconnaissance only: no spoofing, no traffic
  interception, no packet injection beyond the standard ARP request
  itself.

## Data handled by this tool

The local inventory file (`lan_inventory.json` by default) accumulates a
history of every MAC/IP/vendor/hostname seen on your network, which is
effectively a map of your network's device population over time. Treat
it with the same sensitivity as a network diagram or asset list — don't
commit it to a public repository, especially if hostnames reveal
personal information (e.g. a device named after a person).

## Reporting a security issue in this project's code

If you find a bug in this tool itself (e.g. a malformed MAC/vendor
string could cause unexpected behavior in report rendering, or the
inventory file handling has a path-traversal issue), please report it
privately via GitHub's "Report a vulnerability" feature on this
repository rather than a public issue.

## Responsible use of discovered information

If this tool reveals a device on your network you don't recognize:

1. Verify it physically/logically before taking action (check your
   router's own DHCP client list, physically inspect your premises).
2. If it's genuinely unauthorized, disconnect/block it through your
   router or switch's own management interface, and consider rotating
   your Wi-Fi password if applicable.
3. This tool is for detection only — it includes no capability to block,
   disconnect, or otherwise act on discovered devices.

## No warranty

This software is provided "as is", without warranty of any kind. See
[LICENSE](LICENSE).
