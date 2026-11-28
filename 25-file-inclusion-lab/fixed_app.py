#!/usr/bin/env python3
"""
fixed_app.py
------------

SAFE counterpart to vulnerable_app.py, for the same training lab
(Project #25 - "Exploring File Inclusion Vulnerabilities").

It exposes the exact same URL shape (`/page?file=about.html`) so you
can run identical requests against both apps and compare the results,
but it fixes the Local File Inclusion bug using a defense-in-depth
combination of standard mitigations:

  1. Allowlist of known-good filenames - the only acceptable values
     for `file` are ones explicitly listed in ALLOWED_PAGES. Anything
     else is rejected outright, before any filesystem access happens.
  2. os.path.basename() - strips any directory components an attacker
     might sneak in (defense in depth; the allowlist already blocks
     this, but basename() protects other code paths that might reuse
     this helper without the allowlist check).
  3. Canonicalization + containment check - the resolved absolute
     path is compared against the resolved PAGES_DIR using
     os.path.realpath(), and the request is rejected unless the
     resolved file is still inside PAGES_DIR. This defeats symlink
     tricks and any traversal sequence that might survive step 2.
  4. flask.send_from_directory() - Flask's own helper, which itself
     also guards against path traversal/absolute paths as a second,
     independent layer, so even a coding mistake in our own checks
     above would likely still be caught.

Run it with:
    python3 fixed_app.py

Then see README.md for example requests proving the same attack that
works against vulnerable_app.py is blocked here.
"""

import os

from flask import Flask, Response, abort, request, send_from_directory

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PAGES_DIR = os.path.realpath(os.path.join(BASE_DIR, "pages"))

# Mitigation #1: explicit allowlist of filenames the app is willing to
# serve. This is the strongest and simplest fix - if it's not on this
# list, it is never read, full stop.
ALLOWED_PAGES = {
    "about.html",
    "contact.html",
}

INDEX_HTML = """
<!DOCTYPE html>
<html>
<head><title>File Inclusion Lab (FIXED)</title></head>
<body>
  <h1>File Inclusion Lab - Fixed Version</h1>
  <p>Try the normal links below, or see README.md for attack examples
     that are blocked here but succeed against vulnerable_app.py.</p>
  <ul>
    <li><a href="/page?file=about.html">/page?file=about.html</a></li>
    <li><a href="/page?file=contact.html">/page?file=contact.html</a></li>
  </ul>
</body>
</html>
"""


@app.route("/")
def index():
    return INDEX_HTML


@app.route("/page")
def page():
    requested = request.args.get("file", "about.html")

    # Mitigation #2: strip any directory components. "../secret.txt"
    # becomes "secret.txt", "a/b/c.html" becomes "c.html", etc.
    safe_name = os.path.basename(requested)

    # Mitigation #1 (the main fix): reject anything not explicitly
    # allowed, BEFORE touching the filesystem at all.
    if safe_name not in ALLOWED_PAGES:
        return Response(
            f"Error: '{requested}' is not an allowed page name.",
            status=403,
        )

    # Mitigation #3: canonicalize and verify containment inside
    # PAGES_DIR. Belt-and-suspenders - with the allowlist above this
    # can never actually trigger for a legitimate request, but it
    # protects any future code path that forgets the allowlist check.
    candidate = os.path.realpath(os.path.join(PAGES_DIR, safe_name))
    if os.path.commonpath([candidate, PAGES_DIR]) != PAGES_DIR:
        abort(403, "Path escapes the allowed directory.")

    # Mitigation #4: let Flask's own hardened helper do the actual
    # file serving, rather than a raw open(). send_from_directory()
    # independently rejects absolute paths and ".." traversal too.
    try:
        return send_from_directory(PAGES_DIR, safe_name)
    except FileNotFoundError:
        return Response(f"Error: file not found: {safe_name}", status=404)


@app.route("/rfi-info")
def rfi_info():
    return Response(
        "See README.md for a conceptual explanation of Remote File "
        "Inclusion (RFI) and why it is not practically reproduced as "
        "an exploit in this Flask demo.",
        mimetype="text/plain",
    )


if __name__ == "__main__":
    print("=" * 70)
    print(" FIXED file-inclusion demo app (allowlist + path containment)")
    print(" Binding to 127.0.0.1 ONLY.")
    print(" Try:  curl 'http://127.0.0.1:5001/page?file=about.html'")
    print(" Try:  curl 'http://127.0.0.1:5001/page?file=../secret_demo.txt'")
    print(" The second request should be BLOCKED (403), unlike the")
    print(" vulnerable app on port 5000.")
    print("=" * 70)
    app.run(host="127.0.0.1", port=5001, debug=False)
