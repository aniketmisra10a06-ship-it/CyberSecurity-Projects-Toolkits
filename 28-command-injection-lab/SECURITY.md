# Security Policy

## Scope

This repository is **project #28 of an educational "ethical hacking"
curriculum**. It contains two small Flask applications:

- `vulnerable_app.py` — **intentionally vulnerable** to OS Command
  Injection. This is by design, for training purposes, and is not a bug
  to be "fixed" in that file.
- `fixed_app.py` — a secure rewrite of the same tool, demonstrating the
  correct mitigations.

There is no production deployment of this code anywhere. It exists solely
to be run on `127.0.0.1` on a machine you control, for learning.

## Supported Versions (Educational)

| File               | Status                              | Supported |
| ------------------ | ------------------------------------ | --------- |
| `vulnerable_app.py` | Intentionally insecure, for training | N/A (by design) |
| `fixed_app.py`      | Reference-secure implementation      | Yes |

There are no version releases; "supported" here simply distinguishes the
file you should study for mitigations (`fixed_app.py`) from the file you
should never deploy outside a lab (`vulnerable_app.py`).

## Responsible Use — Read Before Running

- **Never deploy `vulnerable_app.py` on a non-isolated, shared, or public
  network.** It contains a true, exploitable Remote Code Execution (RCE)
  vulnerability by design. Anyone who can reach the port can execute
  arbitrary operating system commands with the privileges of the process
  running it.
- Run both apps **only** bound to `127.0.0.1` (localhost), on an isolated
  machine or VM/container you control, disconnected from any network you
  don't fully trust.
- Do not run `vulnerable_app.py` as `root`/Administrator or any other
  privileged account. Use a throwaway, low-privilege user or an
  ephemeral container.
- Do not port-forward, tunnel (e.g. ngrok), or otherwise expose either
  app's port to the internet or to any shared network.
- Treat `secret_demo.txt` as the only acceptable target for the injection
  demo in this lab. Do not repurpose this app to target real files,
  other hosts, or production systems.

## Reporting a Vulnerability

This is a self-contained educational project with no live deployment and
no user data. If you believe you've found an issue in how this project is
*packaged or documented* (as opposed to the intentional vulnerability in
`vulnerable_app.py`, which is expected), please open an issue in this
repository describing the problem.

There is no bug bounty, SLA, or CVE process associated with this
educational repository — this placeholder section exists to model what a
real project's `SECURITY.md` reporting process looks like.

## Legal Reminder

Using the techniques demonstrated here against any system, network, or
application you do not own and do not have explicit written authorization
to test is illegal in most jurisdictions and may constitute a serious
crime. See the "Legal & Ethical Use" section of `README.md` for details.
