# Security Policy

This repository is an **educational lab**. It intentionally contains a
vulnerable application (`vulnerable_app.py`). This document explains
scope, supported versions, and how to responsibly report issues.

## Supported Versions (Educational)

| Component          | Status                                      |
|---------------------|---------------------------------------------|
| `vulnerable_app.py` | Intentionally insecure - **not a product**, no fixes will be made that remove the vulnerability (that would defeat its teaching purpose). |
| `fixed_app.py`      | Maintained reference implementation of the mitigations. Bug reports about it (e.g. a bypass of its allowlist/containment checks) are welcome. |
| Documentation       | Maintained; corrections welcome.             |

There is no "latest stable release" in the traditional sense - this is
a single-version teaching project, not a shipped product with a
support lifecycle.

## Scope

This policy covers only the code in this repository
(`25-file-inclusion-lab`). It does not cover:

- Any production system you might build using ideas from this repo.
- Third-party software (Flask, Python, your OS) - report issues in
  those projects to their own maintainers.
- Any target you point `fixed_app.py` or `vulnerable_app.py` at other
  than the lab's own local files.

## Reporting a Vulnerability (Placeholder)

This is a personal/training project without a dedicated security
team. If you find a genuine flaw in the **fixed** app's mitigations
(i.e. a way to read files outside `pages/` despite the allowlist and
containment checks), or a problem with the documentation that could
mislead a learner into writing insecure code, please open an issue in
the project's issue tracker, or contact:

    security@example.invalid   (placeholder address - replace with a
                                 real contact if you fork/host this
                                 project yourself)

Please do **not** publicly disclose a bypass of `fixed_app.py` before
giving the maintainer a reasonable chance to respond, even though this
is a low-stakes training project - it is good practice to build the
habit.

There is intentionally no reporting process for "the vulnerable app is
vulnerable" - that is the entire point of `vulnerable_app.py`.

## Responsible Use Notes

- **Never deploy `vulnerable_app.py` on a non-isolated or public
  network.** It binds to `127.0.0.1` by default; do not change this
  to `0.0.0.0` or forward a port to it from the internet, and do not
  run it on shared/multi-tenant infrastructure.
- Use this lab only against itself (localhost) or systems you are
  explicitly authorized to test. See the "Legal & Ethical Use" section
  of `README.md` for the full policy.
- Treat `secret_demo.txt` as fake training data only - it contains no
  real secrets, but the pattern of "a file outside the webroot that
  shouldn't be reachable" is realistic and is the point of the demo.
- If you adapt this code for a CTF, classroom, or workshop, keep it on
  an isolated VM, container, or air-gapped network segment.
