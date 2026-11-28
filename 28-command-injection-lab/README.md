# 28 — Command Injection Lab

A small, local, intentionally-vulnerable Flask web application for learning
about **OS Command Injection** — part of a beginner "ethical hacking"
training curriculum (project #28). It follows the classic DVWA-style
"ping tool" exercise: a web form that pings a host you type in, built two
ways — one naive and exploitable, one properly secured.

> **This is a training lab. See [Legal & Ethical Use](#legal--ethical-use)
> and [`SECURITY.md`](SECURITY.md) before running anything here.**

---

## What Is OS Command Injection?

OS Command Injection is a vulnerability class in which an application
passes untrusted, user-controlled input into a system shell or command
interpreter without proper validation or escaping. If an attacker can
inject shell metacharacters (`;`, `&&`, `||`, `|`, `` ` ``, `$()`, newlines,
etc.) into that input, the underlying shell will interpret them, letting
the attacker chain **arbitrary additional operating system commands**
onto the one the developer intended to run.

### Why It's So Severe

Command injection is widely regarded as one of the **most severe classes
of web application vulnerability**, because successful exploitation
typically grants the attacker **full Remote Code Execution (RCE)** with
the privileges of the vulnerable process — not just data disclosure, but
the ability to:

- Read, modify, or delete arbitrary files the process can access.
- Pivot to other systems on the internal network.
- Install backdoors, malware, or cryptominers.
- Exfiltrate credentials, source code, or customer data.
- Potentially take over the entire host.

Because of this blast radius, command injection is consistently placed at
or near the top of industry severity rankings (e.g., it maps to CWE-78,
and sits alongside SQL Injection in the OWASP Top 10 "Injection" category,
often scored Critical / CVSS 9.0+). Over the years, numerous high-profile
vulnerabilities in widely used network appliances, routers, VPN gateways,
and enterprise software have been attributed, at the root-cause level, to
unsanitized input reaching a shell command (ping/traceroute/diagnostic
utilities being a very common culprit, as in this lab's own example). This
project does not reproduce or walk through any specific real-world CVE's
exploit code — it teaches the *underlying mechanism* that such
vulnerabilities share, in a safe, local sandbox.

---

## Features

- **`vulnerable_app.py`** — a Flask "ping tool" that:
  - Takes a `host` parameter from a web form or query string.
  - Builds a shell command via naive **string concatenation**.
  - Executes it with `subprocess.check_output(cmd, shell=True, ...)`.
  - Is trivially exploitable to run arbitrary extra commands.
- **`fixed_app.py`** — the same tool, hardened:
  - Validates `host` against the Python `ipaddress` module **or** a strict
    hostname-allowlist regex, rejecting anything else with HTTP 400.
  - Executes `ping` via `subprocess.run([...], shell=False)` — a list of
    arguments, no shell involved at all.
- **`secret_demo.txt`** — a harmless, obviously-fake "flag" file planted in
  the app's own directory, used as the safe target for the injection demo
  (`; cat secret_demo.txt`) instead of any real system file.
- Runs entirely on `127.0.0.1`, no external network calls, no real secrets.

---

## How It Works

### Architecture

Both apps are single-file Flask servers exposing:

- `GET /` — renders an HTML form asking for a host/IP.
- `POST` (and `GET`, for easy `curl` testing) `/ping` — takes the `host`
  value and attempts to ping it, returning the command output (or, in the
  fixed app, a rejection message) in the HTML response.

`vulnerable_app.py` listens on port **5000**; `fixed_app.py` listens on
port **5001**, so you can run both simultaneously and compare them
side-by-side.

### The Vulnerable Code, Explained

```python
cmd = "ping " + count_flag + " 1 " + host      # naive string concatenation
output = subprocess.check_output(cmd, shell=True, ...)
```

Two separate design mistakes combine here:

1. **String concatenation of untrusted input into a command string.**
   Whatever the user types for `host` becomes part of the literal command
   text. There is no boundary between "the hostname argument" and "the
   rest of the command" — it's all just one string.
2. **`shell=True`.** This tells `subprocess` to hand the whole string to
   `/bin/sh -c "..."` (or `cmd.exe` on Windows). The shell then parses
   that string for its own special syntax: `;` and `&&`/`||` to chain
   commands, `|` to pipe output, `` ` `` /`$()` for command substitution,
   `>`/`<` for redirection, and more.

Combine the two, and anything the attacker types after the expected
hostname is executed as **additional, independent shell commands** —
with whatever privileges the Flask process has.

### The Fixed Code, Explained

```python
if not is_allowed_host(host):
    return ..., 400          # reject BEFORE building any command

argv = ["ping", count_flag, "1", host]
result = subprocess.run(argv, shell=False, ...)
```

Two independent layers of defense:

1. **Allowlist input validation.** `is_allowed_host()` accepts the value
   only if `ipaddress.ip_address()` can parse it as a valid IPv4/IPv6
   address, **or** it matches a strict hostname regex (letters, digits,
   hyphens, dots only — no spaces, no `;`, no `|`, no backticks, nothing
   else). Anything else — including every injection payload below — is
   rejected immediately, with an HTTP 400 response, before any subprocess
   is created.
2. **No shell, argument list.** Even if a crafted string somehow passed
   validation, `subprocess.run()` is called with `shell=False` (the
   default — shown explicitly here for clarity) and a **list** of
   arguments (`["ping", "-c", "1", host]`). With no shell in the loop,
   there is no metacharacter interpretation at all: the entire `host`
   value is passed to `ping` as a single, literal argument. `ping` itself
   will simply fail to resolve a garbage "hostname" like
   `127.0.0.1; cat secret_demo.txt` — it cannot be split into multiple
   commands, because no shell ever sees it.

This is the standard, recommended defense-in-depth pattern: **validate
with an allowlist, and never let untrusted input reach a shell.**

---

## Prerequisites

- Python 3.8+
- `pip`
- A `ping` binary available on your system (present by default on
  Linux/macOS/Windows)
- Basic familiarity with the command line and `curl`

---

## Setup / Install

```bash
cd 28-command-injection-lab

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## Usage Walkthrough

### 1. Run the vulnerable app

```bash
python vulnerable_app.py
# Flask will start on http://127.0.0.1:5000
```

**Normal, non-malicious use** (just pings the loopback address):

```bash
curl -s "http://127.0.0.1:5000/ping" --data-urlencode "host=127.0.0.1"
```

You should see normal `ping` output embedded in the HTML response.

**Command injection payload** — reads the local training "flag" file by
chaining an extra command onto the ping:

```bash
curl -s "http://127.0.0.1:5000/ping" --data-urlencode "host=127.0.0.1; cat secret_demo.txt"
```

or, using `&&` instead of `;`:

```bash
curl -s "http://127.0.0.1:5000/ping" --data-urlencode "host=127.0.0.1 && cat secret_demo.txt"
```

The HTML response will contain the contents of `secret_demo.txt`
(`FAKE_FLAG{this_is_a_harmless_local_demo_file_for_command_injection_training}`)
directly in the output, proving arbitrary command execution — because the
shell interpreted `;`/`&&` as a command separator.

### 2. Run the fixed app

```bash
python fixed_app.py
# Flask will start on http://127.0.0.1:5001
```

**Normal use still works:**

```bash
curl -s "http://127.0.0.1:5001/ping" --data-urlencode "host=127.0.0.1"
```

**The identical injection payload is now rejected:**

```bash
curl -s -o /dev/null -w "%{http_code}\n" \
  "http://127.0.0.1:5001/ping" --data-urlencode "host=127.0.0.1; cat secret_demo.txt"
# -> 400
```

```bash
curl -s "http://127.0.0.1:5001/ping" --data-urlencode "host=127.0.0.1; cat secret_demo.txt"
```

The response body explains that the host was rejected as invalid — **no
command is ever executed**, and `secret_demo.txt`'s content never appears
anywhere in the response.

---

## Project Structure

```
28-command-injection-lab/
├── vulnerable_app.py     # Intentionally vulnerable Flask ping tool
├── fixed_app.py          # Secure version (allowlist + shell=False)
├── secret_demo.txt        # Harmless fake "flag" file, the injection target
├── requirements.txt       # Python dependencies (Flask)
├── README.md              # This file
├── SECURITY.md             # Responsible-use notes, reporting policy
├── LICENSE                 # MIT License
└── .gitignore
```

---

## Legal & Ethical Use

**This project exists for personal, local, educational use only.**

- Only ever run these apps on `127.0.0.1` on a machine (or disposable
  VM/container) that belongs to you.
- Only ever target `secret_demo.txt` in this repository with the demo
  payloads above. Do not point either app's techniques at any other file,
  host, network, or system.
- **Never** run `vulnerable_app.py` against, or expose it to, any system,
  network, or application you do not own and do not have explicit,
  documented, written authorization to test.
- Command Injection is a **critical-severity** vulnerability class.
  Exploiting it against systems you are not authorized to test is illegal
  in most jurisdictions (e.g., under computer fraud/misuse statutes) and
  can constitute a serious felony, independent of whether you intended
  harm or caused any actual damage.
- Authorized penetration testing requires a clear, written scope of
  engagement agreed to in advance by the system's owner. When in doubt,
  don't — practice only in labs like this one, or on platforms explicitly
  built for legal practice (e.g., your own DVWA/OWASP Juice Shop/HackTheBox
  style instances).

The author(s) of this project take no responsibility for misuse of the
concepts or code demonstrated here.

---

## Security Considerations

If you're building real software that needs to run external commands
based on user input, apply **all** of the following, not just one:

1. **Avoid `shell=True` entirely.** Prefer `subprocess.run()`/`Popen()`
   with a list of arguments and `shell=False` (the default). This removes
   an entire class of injection by construction — there's no shell to
   interpret metacharacters.
2. **Allowlist, don't denylist, your input validation.** Define exactly
   what a valid value looks like (e.g., "a syntactically valid IP address
   or hostname") using a trusted library (`ipaddress`) or a strict,
   anchored regex, and reject everything that doesn't match. Trying to
   blocklist "dangerous characters" is fragile and routinely bypassed.
3. **Avoid invoking external commands for user input at all, where
   possible.** Prefer a native library (e.g., resolving a hostname with
   `socket.getaddrinfo()` instead of shelling out to `ping`) whenever one
   exists, eliminating the risk entirely.
4. **Principle of least privilege.** Any process that must execute
   external commands based on user input should run as a dedicated,
   unprivileged account with the minimum filesystem/network access it
   needs — never as root/Administrator — so that even a successful
   injection has limited blast radius.
5. **Sandboxing / containers as defense-in-depth.** Run such components
   inside a container or sandbox (seccomp, AppArmor/SELinux profiles, a
   read-only filesystem, no outbound network, dropped Linux capabilities)
   so that even if injection succeeds, the attacker is contained and
   cannot pivot further.
6. **Logging and monitoring.** Log the exact commands executed (safely,
   without re-introducing injection into your logging!) so that anomalous
   command patterns can be detected and investigated.

None of these is a silver bullet on its own — layer them together.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Project
Author.
