# 26 - Understanding VPNs and Proxychains

An educational, beginner-friendly project (#26 in an ethical hacking
curriculum) that explains and demonstrates two pieces of standard
pentest/CTF infrastructure:

1. **VPNs (via OpenVPN)** -- used to reach isolated lab networks, such as
   those run by Hack The Box (HTB) and TryHackMe (THM).
2. **Proxychains** -- used to route a tool's network traffic through one
   or more SOCKS/HTTP proxies (including Tor), typically to reach
   otherwise-unroutable hosts through a pivot, or to route traffic
   through an approved egress path during an **authorized** engagement.

This repository contains sample (non-functional, placeholder) configs and
a small Python helper script -- it does not contain, and is not, a working
VPN or proxy service of any kind.

---

## Table of Contents

- [What VPNs and Proxychains are used for](#what-vpns-and-proxychains-are-used-for)
- [Features](#features)
- [How it works](#how-it-works)
- [Prerequisites](#prerequisites)
- [Setup / Install](#setup--install)
- [Usage Walkthrough](#usage-walkthrough)
- [Project Structure](#project-structure)
- [Legal & Ethical Use](#legal--ethical-use)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## What VPNs and Proxychains are used for

### VPNs in pentesting / CTF contexts

Platforms like **Hack The Box** and **TryHackMe** host their vulnerable
practice machines on private, isolated networks that are not reachable
from the public internet. To reach them, you download a per-user or
per-lab **OpenVPN client configuration** (a `.ovpn` file) and use it to
establish an encrypted tunnel from your machine into that lab network.
Once the tunnel is up, your machine gets a new virtual network interface
(`tun0`) with an IP address inside the lab's address range, and tools like
`nmap`, `curl`, or a browser can reach lab hosts directly, as if you were
on that private network yourself.

This is the same basic technology (OpenVPN) that organizations use to
give employees or authorized testers access to internal/isolated
environments for legitimate remote access or a scoped penetration test.

### Proxychains in authorized engagement contexts

`proxychains` (and its actively maintained fork, `proxychains-ng`) forces
a program's outgoing TCP connections through a chain of one or more
SOCKS4/SOCKS5/HTTP proxies instead of connecting directly. Typical
legitimate uses during an **authorized** security engagement include:

- **Pivoting**: routing a tool's traffic through a SOCKS proxy set up on
  a compromised/accessible host (e.g. via an SSH dynamic port forward or
  a Meterpreter SOCKS proxy) so that tools which don't natively support
  proxying can still reach an internal network segment you've gained a
  foothold in.
- **Routing through an approved egress point**: a client's rules of
  engagement (RoE) may require all testing traffic to originate from a
  specific, pre-authorized IP address or proxy, so the client's
  monitoring/SOC team can distinguish your authorized test traffic from
  unrelated traffic.
- **Anonymizing traffic for legitimate privacy reasons**, e.g. routing
  OSINT reconnaissance traffic through Tor so that a target organization
  cannot trivially fingerprint and block the tester's own IP mid-engagement,
  when this is explicitly permitted by the engagement's scope/RoE.

> **This project is not about, and does not condone, using proxy chains
> or VPNs to evade law enforcement or to anonymize illegal activity.**
> See [Legal & Ethical Use](#legal--ethical-use) below.

---

## Features

- A well-commented **sample OpenVPN client config**
  (`examples/sample-client.ovpn`) showing the typical structure of a
  lab-provider `.ovpn` file (client/dev/proto/remote directives, inline
  CA/cert/key blocks, TLS verification and cipher settings) -- fully fake,
  no real credentials.
- A well-commented **sample `proxychains.conf`**
  (`examples/proxychains.conf`) explaining the three chain types
  (`dynamic_chain`, `strict_chain`, `random_chain`), timeout tuning, the
  `proxy_dns` DNS-leak-prevention option, and the `[ProxyList]` entry
  format, with example entries for a local Tor SOCKS5 proxy and a
  placeholder remote SOCKS5 proxy.
- **`check_proxy_setup.py`**: a small, dependency-light Python script
  that:
  - Checks whether a given `host:port` (e.g. `127.0.0.1:9050`, Tor's
    default local SOCKS5 port) is reachable/listening, via a plain TCP
    connect check.
  - Optionally performs a "what's my IP" HTTP GET both directly and
    through a proxy (using `requests`'s built-in proxy support), so you
    can see your apparent public IP change when your traffic is actually
    being proxied.
  - Has a complete `--help` with examples.
  - Fails gracefully (clear messages, non-zero exit code, no stack
    traces) when a port isn't listening or the network/proxy is
    unreachable.

---

## How it works

### OpenVPN tunnel concept (simplified)

1. You run `openvpn --config your-client.ovpn`.
2. OpenVPN reads the config: the server address (`remote`), and the
   certificate/key material that proves your identity to the server (and
   the server's certificate, which proves its identity to you).
3. A TLS handshake negotiates a secure control channel; the server then
   pushes routing information (what network(s) you should be able to
   reach) and encryption parameters for the data channel down to your
   client.
4. OpenVPN creates a virtual network interface (`tun0`) on your machine
   and installs routes so that traffic destined for the lab's network
   range goes into the tunnel instead of your normal default route.
5. From that point on, any packet your OS sends to a lab IP gets
   encrypted and wrapped by OpenVPN, sent over UDP/TCP to the VPN server,
   which decrypts it and forwards it onto the real lab network -- and
   the reverse happens for return traffic. To every tool on your machine,
   it just looks like a normal, directly-reachable network.

### Proxychains / `LD_PRELOAD` interception concept (simplified)

1. Dynamically-linked programs on Linux resolve functions like
   `connect()`, `socket()`, and `getaddrinfo()` from the C standard
   library (`libc`) at runtime.
2. `proxychains` ships a small shared library (`libproxychains4.so` or
   similar). The Linux dynamic loader supports an environment variable,
   `LD_PRELOAD`, that lets you tell it: "load *this* shared library
   first, before the normal ones, and let its functions take priority."
3. When you run `proxychains <command>`, proxychains sets `LD_PRELOAD` to
   point at its own library before executing `<command>`. The result is
   that when `<command>` calls `connect()`, it actually calls
   proxychains' *replacement* `connect()` function instead of glibc's
   real one.
4. Proxychains' replacement function doesn't connect directly to the
   requested destination. Instead, it connects to the first proxy in
   your configured chain, performs the SOCKS/HTTP proxy handshake asking
   that proxy to relay the connection onward to the real destination (or
   to the next proxy in the chain), and only then hands the resulting
   relayed connection back to the calling program -- which never knows
   the difference.
5. This is why proxychains needs **no cooperation from the target
   program at all**: it works by substituting the underlying network
   call itself, which is also why it generally only intercepts
   stream-oriented (`connect()`-based) TCP traffic, and not raw
   ICMP/UDP-based techniques like `nmap -sS` SYN scans or ping sweeps.

---

## Prerequisites

- A Linux system (or macOS, with some adjustments) for `openvpn` and
  `proxychains-ng`.
- `python3` (3.8+) for `check_proxy_setup.py`.
- Optionally, a local Tor installation if you want to try proxying
  through Tor's SOCKS5 listener as shown in the examples.

### Debian/Ubuntu (apt)

```bash
sudo apt update
sudo apt install -y openvpn proxychains-ng tor
```

> Note: on Debian/Ubuntu the proxychains-ng binary and config are
> typically installed as `proxychains4` and `/etc/proxychains4.conf`
> (some distros alias `proxychains` to it too).

### macOS (Homebrew)

```bash
brew install openvpn proxychains-ng tor
```

> OpenVPN and Tor can also be run as background services via
> `brew services start tor`, if preferred over foreground invocation.

---

## Setup / Install

Clone or copy this project, then install the Python script's one
dependency:

```bash
cd 26-vpn-proxychains-guide
python3 -m venv .venv          # optional but recommended
source .venv/bin/activate      # optional
pip install -r requirements.txt
```

Verify the script runs and shows help:

```bash
python3 check_proxy_setup.py --help
```

---

## Usage Walkthrough

### 1. Connecting to a lab VPN (conceptual -- requires a REAL `.ovpn`)

The sample file in this repo, `examples/sample-client.ovpn`, is a fake
placeholder and **will not connect to anything**. With a real `.ovpn`
downloaded from a lab provider (HTB, THM, etc.), the command is:

```bash
sudo openvpn --config real-client.ovpn
```

Leave that running in a terminal (or run it with `--daemon` to
background it) while you work in the lab; watch its log output for a
line like `Initialization Sequence Completed`, which confirms the tunnel
is fully up. You can confirm the new interface with:

```bash
ip addr show tun0
```

### 2. Running a tool through proxychains

With a real `proxychains.conf` in place (copy/adapt
`examples/proxychains.conf`) and at least one proxy in your chain
actually reachable (e.g. Tor running locally on `127.0.0.1:9050`):

```bash
# Start Tor first, if using the Tor example entry:
sudo systemctl start tor          # or: tor   (foreground)

# Route an nmap TCP-connect scan through the configured proxy chain:
proxychains -f examples/proxychains.conf nmap -sT -Pn -p 80,443 10.10.10.10
```

You'll see proxychains print a line per connection showing the chain it
used and whether it succeeded, e.g.:

```
|S-chain|-<>-127.0.0.1:9050-<><>-10.10.10.10:80-<><>-OK
```

### 3. Verifying proxy reachability and IP change with `check_proxy_setup.py`

Just check whether Tor's local SOCKS5 port is up:

```bash
python3 check_proxy_setup.py --host 127.0.0.1 --port 9050
```

Also compare your apparent public IP with and without the proxy (needs
outbound internet access, and Tor actually running):

```bash
python3 check_proxy_setup.py --host 127.0.0.1 --port 9050 \
    --check-ip --proxy socks5h://127.0.0.1:9050
```

Expected healthy output ends with something like:

```
 TCP 127.0.0.1:9050 reachable : True
 Direct apparent IP          : 203.0.113.45
 Proxied apparent IP          : 51.15.xx.xx

[+] Apparent IP CHANGED when proxied -- traffic does appear to be routed through the proxy.
```

If Tor/the proxy isn't running, or outbound internet access is blocked
(e.g. inside a restricted sandbox/CI environment), the script reports the
specific failure clearly and exits non-zero instead of crashing.

---

## Project Structure

```
26-vpn-proxychains-guide/
├── README.md                     # This file
├── SECURITY.md                   # Vulnerability reporting & responsible-use notes
├── LICENSE                       # MIT License
├── requirements.txt              # Python deps (requests[socks])
├── .gitignore                    # Python + VPN/proxy credential ignores
├── check_proxy_setup.py          # TCP reachability + IP-check helper script
└── examples/
    ├── sample-client.ovpn        # Fake/placeholder OpenVPN client config, heavily commented
    └── proxychains.conf          # Sample proxychains config, heavily commented
```

---

## Legal & Ethical Use

This project is for **learning** how VPN lab access and proxy-chaining
infrastructure work. The anonymization/routing techniques it documents
must only be used:

- To access lab/practice environments you are **authorized** to use
  (e.g. your own HTB/THM account's VPN access).
- Within the explicit **scope of an authorized security engagement**,
  following that engagement's signed rules of engagement (RoE) /
  statement of work, and only against systems the client has given you
  written permission to test.
- For legitimate personal privacy purposes that do not involve
  unauthorized access to any system.

**Do not** use VPNs, Tor, or proxy chains to anonymize unauthorized
access to, or attacks against, systems you do not have explicit
permission to test. This is illegal in most jurisdictions **regardless
of whether you are caught** -- many legal systems evaluate computer
crime based on *intent plus action* (i.e., whether you intentionally
accessed or attempted to access a system without authorization), not on
whether the activity was later traced back to you. Routing traffic
through Tor or a proxy chain does not change the legality of the
underlying action; it only changes how hard it may be to attribute.

If you are ever unsure whether an activity is within scope, stop and get
explicit, written clarification from the engagement owner/client before
proceeding.

---

## Security Considerations

- **Proxy chain reliability**: a chain is only as strong as its weakest
  /slowest hop. `dynamic_chain` silently skips dead proxies, which keeps
  things working but can silently change your egress path mid-engagement
  without you noticing -- prefer `strict_chain` when the exact path
  matters and you want a hard failure instead of a silent change.
- **DNS leaks**: without `proxy_dns` enabled in `proxychains.conf` (or
  without using a `socks5h://` proxy URL, which resolves DNS through the
  proxy, as opposed to plain `socks5://`), hostname lookups can go out
  over your normal, unproxied network connection even while the actual
  TCP payload is proxied -- leaking the hostnames you're targeting to
  your local ISP/resolver. Always confirm DNS is also routed through the
  proxy for anything sensitive.
- **Don't trust free/public SOCKS proxies with sensitive engagement
  data**: a free or public proxy you don't control can log, inspect, or
  modify unencrypted traffic passing through it. Never route sensitive
  engagement data, credentials, or findings through a proxy you do not
  trust or that was not explicitly provided/approved for the engagement.
  Prefer HTTPS/TLS end-to-end so even a malicious proxy can only see
  encrypted traffic and destination hostnames/IPs, not content.
- **VPN kill-switch concept**: a "kill switch" is a firewall rule set (or
  built-in client feature) that blocks all non-VPN-tunnel traffic if the
  VPN tunnel drops unexpectedly, preventing your machine from silently
  falling back to sending traffic directly/unprotected. This matters
  during an engagement where all traffic is supposed to originate from
  an approved VPN/proxy path -- without a kill switch, a dropped tunnel
  could cause test traffic to suddenly appear to come from your real,
  unapproved IP address instead.
- **Credential hygiene**: real `.ovpn` files embed certificates and keys
  that function as login credentials. Never commit them to version
  control (see `.gitignore` in this repo) and rotate/revoke them if ever
  exposed.

---

## License

Released under the [MIT License](LICENSE).
