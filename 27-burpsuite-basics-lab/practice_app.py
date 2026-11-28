#!/usr/bin/env python3
"""
practice_app.py -- Burp Suite Basics practice target
======================================================

A tiny, deliberately simple Flask application built to be poked at WITH the
real Burp Suite Community Edition (https://portswigger.net/burp/communitydownload).
This script does NOT reimplement Burp Suite in any way -- it is just a small
local web app with a few "practice surfaces" that map directly onto Burp's
core beginner tools:

  1. /login            -> intercept & inspect a login POST          (Proxy)
  2. /login (role=...)  -> tamper a hidden form field                (Repeater)
  3. /encode  /decode  -> base64 encode/decode a value               (Decoder)
  4. /pin/check        -> a tiny 4-digit PIN check (0000-9999)       (Intruder)

IMPORTANT / SCOPE:
  - This app is for LOCAL, LOOPBACK-ONLY practice. Never deploy it to a public
    host or bind it to 0.0.0.0 on a shared network -- see SECURITY.md.
  - The "PIN brute force" endpoint exists ONLY to give beginners a tiny, safe,
    fully-known keyspace (10,000 possibilities) to run through Burp Intruder.
    It is NOT a statement about how real-world PIN/OTP systems are built or
    attacked; real systems should (and often do) have lockouts, rate limits,
    and much larger keyspaces. See the "Security Considerations" section of
    README.md for the lesson this is meant to teach.
  - The "role" hidden field is a classic, intentionally-insecure
    "trust the client" demo: the server trusts a value the browser sent
    instead of deriving the user's role from server-side session state.
    This is a simplified illustration of parameter tampering / insecure
    trust boundaries, not a specific CVE or real product's design.

Run:
    python3 practice_app.py
Then point your browser (or curl) at http://127.0.0.1:5000/ while Burp Suite's
proxy listener (127.0.0.1:8080) sits in between.
"""

import base64
import binascii
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# ---------------------------------------------------------------------------
# "Hardcoded demo creds" -- obviously not how you'd do auth in a real app.
# These exist purely so a student has something known to type into the
# login form and then watch/replay in Burp.
# ---------------------------------------------------------------------------
DEMO_USERNAME = "student"
DEMO_PASSWORD = "burpdemo123"

# The one "valid" PIN for the Intruder brute-force exercise. Keep this a
# 4-digit, zero-padded string so the whole keyspace is exactly 0000-9999.
VALID_PIN = "4217"

# ---------------------------------------------------------------------------
# Home page: plain links to each practice surface, plus the login form that
# contains the hidden `role` field Repeater students will target.
# ---------------------------------------------------------------------------
HOME_PAGE = """
<!doctype html>
<html>
<head><title>Burp Suite Basics - Practice App</title></head>
<body style="font-family: sans-serif; max-width: 700px; margin: 2em auto;">
  <h1>Burp Suite Basics - Practice App</h1>
  <p>This is a local-only practice target for the Burp Suite Basics lab.
     See README.md in the project for the full guided walkthrough.</p>

  <h2>1. Login form (Proxy / Repeater target)</h2>
  <p>Demo credentials: <code>student</code> / <code>burpdemo123</code></p>
  <form method="POST" action="/login">
    <!--
      Hidden "role" field. This is sent by the browser on every submit.
      The server (insecurely!) trusts whatever value arrives here instead
      of looking up the user's real role server-side. Try intercepting
      this request in Burp Proxy, sending it to Repeater, and changing
      role=user to role=admin.
    -->
    <input type="hidden" name="role" value="user">
    Username: <input type="text" name="username"><br>
    Password: <input type="password" name="password"><br>
    <input type="submit" value="Log in">
  </form>

  <h2>2. Decoder practice</h2>
  <p>GET <code>/encode?value=hello</code> to see a base64-encoded value you can
     paste into Burp's Decoder tool, or GET <code>/decode?value=BASE64</code>
     to have the server decode it back for you to check your work.</p>

  <h2>3. Intruder practice (4-digit PIN)</h2>
  <p>POST <code>/pin/check</code> with JSON or form field <code>pin</code>
     (a 4-digit string, e.g. "0000"-"9999"). Small, fully-enumerable keyspace
     on purpose -- see README.md for why.</p>
</body>
</html>
"""


@app.route("/")
def home():
    return render_template_string(HOME_PAGE)


# ---------------------------------------------------------------------------
# 1 & 2) /login -- demo credential check + insecure "role" parameter trust.
# ---------------------------------------------------------------------------
@app.route("/login", methods=["POST"])
def login():
    # Flask's request.form handles both standard HTML form submission and
    # curl's -d/--data-urlencode / --form-string style POSTs.
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # THE TAMPERING TARGET: the server blindly trusts the client-supplied
    # "role" field instead of deriving it from a server-side session/user
    # record. Defaults to "user" if missing, so a naive submit behaves
    # normally -- but an attacker (or student!) can set role=admin.
    role = request.form.get("role", "user")

    if username != DEMO_USERNAME or password != DEMO_PASSWORD:
        return jsonify({
            "status": "error",
            "message": "invalid username or password",
        }), 401

    if role == "admin":
        return jsonify({
            "status": "success",
            "role": "admin",
            "message": (
                "Welcome, ADMIN student! This response is only reachable "
                "because the server trusted the client-supplied 'role' "
                "field. In a real app this would be a privilege-escalation "
                "bug (insecure/parameter-based trust -- the server must "
                "derive role from its own session/user store, never from "
                "client input)."
            ),
            "secret_admin_panel": "/admin/super-secret-dashboard (demo only, not a real route)",
        })

    return jsonify({
        "status": "success",
        "role": "user",
        "message": "Welcome, student! You logged in with the standard 'user' role.",
    })


# ---------------------------------------------------------------------------
# 3) /encode and /decode -- Burp Decoder practice.
# ---------------------------------------------------------------------------
@app.route("/encode", methods=["GET"])
def encode():
    value = request.args.get("value", "")
    encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return jsonify({
        "input": value,
        "base64": encoded,
        "hint": "Paste this base64 string into Burp's Decoder tab and decode "
                "it there (Decode as... -> Base64) to confirm it matches the "
                "original input.",
    })


@app.route("/decode", methods=["GET"])
def decode():
    value = request.args.get("value", "")
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        return jsonify({
            "input": value,
            "error": f"could not base64-decode input: {exc}",
        }), 400
    return jsonify({
        "input": value,
        "decoded": decoded,
    })


# ---------------------------------------------------------------------------
# 4) /pin/check -- tiny, intentionally small keyspace for Intruder practice.
# ---------------------------------------------------------------------------
@app.route("/pin/check", methods=["POST"])
def pin_check():
    # Accept either JSON body {"pin": "1234"} or a regular form field "pin",
    # so it works equally well from curl -d, an HTML form, or Burp Intruder
    # sending application/x-www-form-urlencoded bodies.
    pin = None
    if request.is_json:
        data = request.get_json(silent=True) or {}
        pin = data.get("pin")
    if pin is None:
        pin = request.form.get("pin")
    if pin is None:
        pin = request.args.get("pin")

    if pin is None:
        return jsonify({"status": "error", "message": "missing 'pin' field"}), 400

    # Normalize to a 4-character zero-padded string so "7" and "0007" behave
    # the same way for a student fuzzing with Intruder's numeric payloads.
    pin = str(pin).strip()
    if not pin.isdigit() or len(pin) > 4:
        return jsonify({
            "status": "error",
            "message": "pin must be numeric and at most 4 digits",
        }), 400
    pin = pin.zfill(4)

    if pin == VALID_PIN:
        # Deliberately distinct status code + body + response length so a
        # student can configure Burp Intruder's "Grep - Match" or simply
        # watch the response length/status column to spot the one correct
        # guess among 10,000 attempts.
        return jsonify({
            "status": "success",
            "message": "Correct PIN! Access granted (practice lab only).",
        }), 200

    return jsonify({
        "status": "denied",
        "message": "Incorrect PIN.",
    }), 403


if __name__ == "__main__":
    # Bind to 127.0.0.1 ONLY -- this app must never be reachable from other
    # hosts on the network. See SECURITY.md.
    print("Burp Suite Basics practice app starting on http://127.0.0.1:5000")
    print("Configure your browser/Burp proxy to 127.0.0.1:8080 and browse via it.")
    app.run(host="127.0.0.1", port=5000, debug=False)
