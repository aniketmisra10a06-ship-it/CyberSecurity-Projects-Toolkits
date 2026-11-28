#!/usr/bin/env python3
"""
Byte Harbor CTF - a small, original, self-hosted web CTF challenge.

Three steps, tying together ideas taught earlier in the curriculum:
  Step 1 - Basic recon: a hint is hidden in an HTTP response header and in
           an HTML comment on the home page.
  Step 2 - Cookie / session manipulation: the app stores a base64-encoded
           JSON "session" cookie like {"is_admin": false}. The player must
           decode it, flip is_admin to true, re-encode it, and send it back
           to unlock the harbor control room.
  Step 3 - Encoding awareness: once "admin", the control room exposes a
           small JS file / API response containing a ROT13-then-base64
           encoded flag that the player must decode and submit.

Nothing here relies on brute forcing or guessing - every step is reachable
purely by following the hints that are deliberately left in responses.
"""
import base64
import codecs
import json
import os

from flask import Flask, request, jsonify, make_response, render_template, redirect, url_for

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Challenge configuration
# ---------------------------------------------------------------------------

# The final flag for this challenge. Players never see this in plaintext
# anywhere in the source they can reach over HTTP - it only ever appears
# ROT13'd and then base64-encoded inside /static/console.js and the
# /api/console/status JSON response.
FINAL_FLAG = "flag{c00ki3s_lie_but_s3rv3rs_sh0uldnt_tru5t_th3m}"

# Step 1 "hint" flag fragment - proves recon was done, not required for
# /submit but mentioned in SOLUTION.md as a checkpoint.
STEP1_HINT = "look for X-Harbor-Hint and the HTML comment near the pier"

# The cookie name used for the (deliberately insecure, for teaching purposes)
# client-trusted session.
COOKIE_NAME = "harbor_session"


def encode_session(data: dict) -> str:
    """Base64-encode a JSON dict into the cookie's wire format."""
    raw = json.dumps(data).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_session(cookie_value: str):
    """Best-effort decode of the cookie value back into a dict.

    Returns a default, non-admin session if the cookie is missing or
    malformed - this is intentionally forgiving so players can experiment.
    """
    if not cookie_value:
        return {"is_admin": False, "user": "guest"}
    try:
        raw = base64.b64decode(cookie_value.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("not a dict")
        data.setdefault("is_admin", False)
        data.setdefault("user", "guest")
        return data
    except Exception:
        return {"is_admin": False, "user": "guest"}


def rot13_b64_encode(text: str) -> str:
    """ROT13 the text, then base64-encode it (the obfuscation used for the
    Step 3 flag drop)."""
    rotated = codecs.encode(text, "rot_13")
    return base64.b64encode(rotated.encode("utf-8")).decode("ascii")


ENCODED_FLAG = rot13_b64_encode(FINAL_FLAG)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.after_request
def add_hint_header(response):
    # Step 1: a hint lives right here in a response header on EVERY response.
    response.headers["X-Harbor-Hint"] = (
        "Every voyage starts with a cookie. Check what harbor_session says about you."
    )
    return response


@app.route("/")
def index():
    cookie_value = request.cookies.get(COOKIE_NAME)
    session_data = decode_session(cookie_value)

    resp = make_response(render_template(
        "index.html",
        is_admin=session_data.get("is_admin", False),
        user=session_data.get("user", "guest"),
    ))

    # Make sure every visitor has a harbor_session cookie to inspect/edit.
    if not cookie_value:
        resp.set_cookie(COOKIE_NAME, encode_session({"is_admin": False, "user": "guest"}),
                         httponly=False, samesite="Lax")
    return resp


@app.route("/control-room")
def control_room():
    cookie_value = request.cookies.get(COOKIE_NAME)
    session_data = decode_session(cookie_value)

    if not session_data.get("is_admin"):
        return render_template("denied.html"), 403

    return render_template("control_room.html")


@app.route("/api/console/status")
def console_status():
    """Step 3 drop: only meaningful once the player is 'admin', but the
    endpoint itself does not hard-block non-admins over the network layer -
    it is linked from the control room. The encoded flag is the same
    regardless, exactly like a real JS file an attacker could fetch
    directly; the lesson is that hiding it client-side isn't security."""
    cookie_value = request.cookies.get(COOKIE_NAME)
    session_data = decode_session(cookie_value)
    return jsonify({
        "status": "online" if session_data.get("is_admin") else "locked",
        "operator": session_data.get("user", "guest"),
        "diagnostics_b64_rot13": ENCODED_FLAG,
        "note": "diagnostics are rot13'd then base64-encoded before transit",
    })


@app.route("/submit", methods=["GET", "POST"])
def submit():
    if request.method == "GET":
        return render_template("submit.html")

    data = request.get_json(silent=True) or request.form
    candidate = (data.get("flag") or "").strip()

    if candidate == FINAL_FLAG:
        return jsonify({"success": True, "message": "Correct! You docked the ship. Challenge complete."})
    return jsonify({"success": False, "message": "Not quite - keep exploring the harbor."}), 400


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
