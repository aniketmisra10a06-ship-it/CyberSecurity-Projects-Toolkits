# 23 — Basic Firewall Evasion Techniques

Project #23 in a beginner "ethical hacking" / pentesting curriculum.

A documentation-and-wrapper-script project that teaches the **standard,
publicly documented** firewall/IDS evasion techniques built into `nmap` —
packet fragmentation, decoy scanning, timing templates, source-port
manipulation, and MTU tuning. It does **not** introduce any new evasion
technique: it wraps the real `nmap` binary with a small helper script
(`evasion_scan.py`) and explains, in plain language, how and why each
built-in nmap flag works, so students can reason about evasion instead of
copy-pasting commands blindly.

---

## 1. What is firewall/IDS evasion, and why is it taught?

During the **reconnaissance / scanning phase** of a penetration test, a
tester needs to enumerate open ports and running services on in-scope
targets. Firewalls, Intrusion Detection Systems (IDS) and Intrusion
Prevention Systems (IPS) are specifically designed to detect and block
this kind of scanning activity — by pattern-matching known scanner
fingerprints, by rate-limiting unusual traffic, or by dropping malformed
packets outright.

"Evasion" in this context means adjusting *how* a scan is performed so
that it is less likely to be:

1. **Blocked** by a packet filter before it reaches the target, or
2. **Detected / alerted on** by an IDS/IPS or SOC analyst, or
3. **Attributed** cleanly back to a single real source.

This is taught in essentially every entry-level pentesting course because:

- It teaches how firewalls and IDS/IPS actually inspect traffic (packet
  reassembly, signature matching, rate thresholds, trust assumptions),
  which is foundational security knowledge for both attackers *and*
  defenders.
- It is **dual-use by design**: the exact same techniques are used by
  blue teams to test whether their own defenses actually catch evasive
  scans (a "purple team" exercise).
- The flags involved (`-f`, `-D`, `-T`, `-g`, `--mtu`) are first-class,
  official features of nmap, documented in its own man page and
  Reference Guide — this project does not go beyond that public,
  standard material.

---

## 2. Feature list

`evasion_scan.py` is a thin, safety-gated CLI wrapper around the system
`nmap` binary. It provides:

- **Named technique presets** (`--technique <name>`) that expand to the
  corresponding standard nmap flags (see table below).
- **`--dry-run`** mode: prints the exact nmap command that *would* run,
  without executing anything. No authorization flag required.
- **Mandatory `--i-have-authorization` gate**: any *live* (non-dry-run)
  scan is refused unless this flag is explicitly passed.
- **Graceful handling when `nmap` is not installed**: a clear error
  message with install instructions, instead of a confusing traceback.
- **`--list-techniques`**: prints every preset with an explanation.
- **`--extra-nmap-arg`**: lets you append additional raw nmap arguments
  (e.g. `-v`, `-p 80,443`) to any preset.
- Full `--help` output documenting every flag.

---

## 3. Technique presets and the underlying nmap flags

| `--technique`     | nmap flag(s)         | Category        |
|--------------------|----------------------|-----------------|
| `fragment`          | `-f`                  | Fragmentation   |
| `fragment-heavy`    | `-ff`                 | Fragmentation   |
| `mtu`               | `--mtu 24`            | Fragmentation   |
| `decoy`             | `-D RND:10`           | Decoys          |
| `slow`              | `-T1`                 | Timing          |
| `paranoid`          | `-T0`                 | Timing          |
| `source-port`       | `-g 53`               | Source-port trust |
| `data-length`       | `--data-length 24`    | Signature evasion |
| `combo`             | `-f -D RND:10 -T1 -g 53` | Combined     |

### 3.1 Packet fragmentation (`-f`, `-ff`, `--mtu`)

Normally, nmap sends a complete TCP (or other protocol) header in a
single IP packet. With `-f`, nmap splits that header across **multiple,
smaller IP fragments** before sending them. The receiving host's TCP/IP
stack reassembles the fragments transparently, so the scan still works —
but many older or simple packet filters, and some IDS/IPS signature
engines, only inspect **individual packets** rather than reassembling
the full stream first. A header split across fragments can slip past a
filter that is looking for a complete, recognizable packet pattern.

- `-f` fragments into 8-byte chunks after the first fragment (actually
  nmap documents this as splitting into 8-byte segments, i.e. quite
  small, forcing most packets into 2+ fragments).
- `-ff` uses even smaller fragments for devices that need stronger
  evasion.
- `--mtu <n>` is the generalized form: you specify your own fragment
  size directly (must be a multiple of 8), giving more control than the
  fixed `-f`/`-ff` presets.

Modern, well-configured firewalls and most consumer/enterprise IDS
systems do reassemble fragments before inspecting them, so fragmentation
alone is a comparatively weak and dated technique today — but it is
taught because it illustrates **how** stateless inspection can be
bypassed and why statelful reassembly matters.

### 3.2 Decoy scanning (`-D`)

`-D RND:10` tells nmap to generate 10 random decoy IP addresses (in
addition to your real scanning IP) and interleave scan packets that
*appear* to come from all of them. The target's logs will show the scan
"source" as many different hosts at once.

This does not hide the fact that a scan occurred, and it does not
actually make the traffic routable back to a decoy (anti-spoofing
network controls and reverse-path checks can filter or at least record
this), but it is taught because it demonstrates:

- how attribution works from a defender's point of view (source IP
  correlation),
- why **ingress/egress filtering** and route-based anti-spoofing
  matter on real networks,
- and why a SOC should treat decoy bursts as a signal in themselves
  (many "sources" scanning the same ports at once is itself suspicious).

### 3.3 Timing templates (`-T0` .. `-T5`)

Nmap's `-T<0-5>` timing templates control the overall aggressiveness of
a scan: how long it waits between probes, how many parallel probes it
sends, and how long it waits for responses before retrying/timing out.

- `-T0` ("paranoid") and `-T1` ("sneaky") deliberately slow a scan down
  enormously — sometimes to one probe every several seconds or more —
  specifically to stay under the **rate thresholds** that many IDS/IPS
  rules use to flag "too many connection attempts from one source in a
  short window."
- `-T5` ("insane") is the opposite: fast and loud, good for labs, bad
  for staying covert.

This technique is really about defeating rate-based/anomaly-based
detection rather than signature-based detection, and it comes at a real
cost: a `-T0` scan of even a handful of ports can take hours.

### 3.4 Source port manipulation (`-g` / `--source-port`)

Some firewalls (especially older or poorly configured ones) are
configured with overly trusting rules like "allow any inbound traffic
whose **source port** is 53 (DNS) or 80 (HTTP)", on the mistaken
assumption that only a legitimate DNS/HTTP server would ever send
traffic from that port. `-g 53` (or `--source-port 53`) tells nmap to
send all its probe packets *from* source port 53, exploiting that
misplaced trust so the probes sail through a filter that would
otherwise block a scan from a random high port.

This is a good teaching example of why **firewall rules should never
trust traffic based on source port alone** — source ports are trivially
attacker-controlled and provide no real authentication.

### 3.5 Data length padding (`--data-length`)

`--data-length <n>` appends `n` bytes of random data to sent packets.
Nmap's default probe packets have a very recognizable, minimal size and
structure; some naive IDS signatures fingerprint "nmap-shaped" packets
directly. Padding packets with extra bytes changes their size/shape
just enough to dodge some of those crude signatures, at the cost of
extra bandwidth.

---

## 4. Prerequisites

- **Python 3.7+** (standard library only — no pip packages required).
- **nmap** installed and on your `PATH` (only required for *live* scans;
  `--dry-run` works without it and will tell you if it's missing).

### Installing nmap

```bash
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y nmap

# Fedora / RHEL / CentOS
sudo dnf install -y nmap

# Arch
sudo pacman -S nmap

# macOS (Homebrew)
brew install nmap

# Windows
# Download the installer from https://nmap.org/download.html
```

Verify installation:

```bash
nmap --version
```

---

## 5. Setup

```bash
cd ~/projects/23-firewall-evasion-guide
python3 -m venv venv          # optional, no third-party deps are required
chmod +x evasion_scan.py
```

No `pip install` step is required (see `requirements.txt`).

---

## 6. Usage examples

Always start with `--dry-run` to see the exact command before ever
running anything live.

### 6.1 Dry run (safe, no network traffic, no authorization flag needed)

```bash
python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique fragment
python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique decoy
python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique slow
python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique source-port
python3 evasion_scan.py --dry-run --target scanme.nmap.org --technique combo
```

List every technique and its explanation:

```bash
python3 evasion_scan.py --list-techniques
```

### 6.2 Live scan (requires explicit authorization confirmation)

```bash
python3 evasion_scan.py \
  --target scanme.nmap.org \
  --technique fragment \
  --i-have-authorization
```

Without `--i-have-authorization`, the live path refuses to run:

```bash
$ python3 evasion_scan.py --target scanme.nmap.org --technique decoy
ERROR: Refusing to run a live scan without --i-have-authorization.
...
```

### 6.3 Example resulting nmap commands

| Command run | Resulting nmap invocation |
|---|---|
| `--technique fragment` | `nmap -sS -f scanme.nmap.org` |
| `--technique decoy` | `nmap -sS -D RND:10 scanme.nmap.org` |
| `--technique slow` | `nmap -sS -T1 scanme.nmap.org` |
| `--technique source-port` | `nmap -sS -g 53 scanme.nmap.org` |
| `--technique mtu` | `nmap -sS --mtu 24 scanme.nmap.org` |
| `--technique combo` | `nmap -sS -f -D RND:10 -T1 -g 53 scanme.nmap.org` |

---

## 7. Recommended safe practice target: scanme.nmap.org

[`scanme.nmap.org`](https://nmap.org/book/testing.html) is a host run by
the Nmap Project **specifically so people can legally practice scanning**
without needing their own lab. The Nmap project explicitly permits
*light* scanning of this host for learning and testing nmap's features.

Guidance when practicing against it:

- Keep scans light and infrequent — it is a shared, public resource.
- Do not run heavy, repeated, or disruptive scans (e.g. extremely
  aggressive timing, large host discovery sweeps) against it.
- Prefer your own local lab VM(s) for anything beyond light, occasional
  technique practice.
- Never point *any* evasion technique at a third party's systems without
  that party's documented, written authorization.

---

## 8. Project structure

```
23-firewall-evasion-guide/
├── evasion_scan.py     # CLI wrapper around nmap's evasion flags
├── README.md           # this file
├── SECURITY.md         # scope, responsible use, reporting
├── LICENSE             # MIT license
├── .gitignore          # Python ignores
└── requirements.txt    # stdlib only; documents nmap as external dependency
```

---

## 9. Legal & Ethical Use

**Read this before using this tool against anything.**

- Port scanning, and especially *actively evading* firewalls/IDS/IPS,
  against systems you do not own and do not have explicit, documented
  authorization to test can violate computer misuse / unauthorized
  access laws in your country or state (e.g. the U.S. Computer Fraud and
  Abuse Act, the UK Computer Misuse Act, and equivalents elsewhere) —
  even if no damage occurs and even if the scan "fails."
- Evasion techniques specifically aim to bypass security controls and
  avoid detection. Doing this against a target that has not authorized
  it removes the target's ability to consent to, monitor, or respond to
  your activity, which is precisely what these laws are designed to
  prohibit.
- **Only use this tool against:**
  1. `scanme.nmap.org` (per the Nmap Project's own stated policy, used
     lightly and responsibly), **or**
  2. Systems and networks **you personally own**, **or**
  3. Systems you are testing under a **signed, written penetration
     testing authorization / rules-of-engagement document** that
     explicitly covers the techniques you intend to use.
- `--i-have-authorization` is a confirmation flag, not a permission
  system — it does not grant you authorization, it only asks you to
  affirm, honestly, that you already have it. Passing it when you do
  not have real authorization is on you, not the tool.
- This project is for **educational purposes** within a structured
  "ethical hacking" curriculum. It is provided "as is," with no
  warranty, and the authors/maintainers accept no liability for misuse.

---

## 10. Security Considerations — detection & mitigation (blue-team view)

Every technique above has a well-known defensive counter. This section
exists so students see both sides.

| Technique | How defenders detect it | Mitigation |
|---|---|---|
| Fragmentation (`-f`, `-ff`, `--mtu`) | Firewalls/IPS that perform **stateful packet reassembly** before inspection will see the full header regardless of fragmentation; unusually small/overlapping fragments are themselves a signature. | Enable reassembly on your firewall/IPS (most modern NGFWs do this by default); drop or flag anomalously small/overlapping fragments; log fragmented traffic rates. |
| Decoys (`-D`) | A burst of near-simultaneous scan traffic to the same ports from many distinct source IPs is itself a strong anomaly signal; egress/ingress filtering (BCP38) at the network edge can drop packets with spoofed source addresses before they are routed. | Correlate multi-source scan bursts in your SIEM; implement anti-spoofing (uRPF / BCP38) on routers/ISPs; rate-limit and alert on simultaneous connection attempts across many sources to the same destination ports. |
| Timing (`-T0`/`-T1`) | Long-window correlation (hours/days) in a SIEM, rather than short-window rate limiting alone, can catch "low and slow" scans. | Tune IDS/IPS to use both short- and long-window thresholds; retain logs long enough to spot slow reconnaissance; consider deception (honeypots/honeytokens) that alert on any touch, regardless of speed. |
| Source port (`-g`) | Any firewall rule that trusts a *source port* without additional context (sequence/state validation) is itself the vulnerability. | Never write firewall rules that allow traffic based solely on source port; use stateful inspection that tracks real connection state, not header fields an attacker fully controls. |
| Data length padding | Signature engines that key on exact packet size/shape are brittle; behavioral/statistical detection (timing + ports touched + volume) is more robust. | Prefer behavior-based IDS/IPS detection over single-packet signature matching; keep signature sets updated; use protocol/behavior anomaly detection in addition to signatures. |

General blue-team practices this project reinforces:

- Centralized logging + a SIEM with both short- and long-window
  correlation rules.
- Regular purple-team exercises: run these same evasion presets against
  your *own* monitored lab to verify your detections actually fire.
- Keep firewall/IDS/IPS firmware and signature sets current — many of
  these evasions are less effective against modern, properly configured
  stateful devices.

---

## 11. License

MIT License — see `LICENSE`.
