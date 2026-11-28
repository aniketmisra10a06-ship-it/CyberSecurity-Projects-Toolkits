"""
20 - Cookies & Sessions Demo
----------------------------
A small, self-contained Flask application for TEACHING how HTTP cookies
and server-side sessions work, including common security pitfalls.

THIS IS A LOCAL TEACHING TOOL. It intentionally contains an "insecure mode"
that sets cookies WITHOUT security flags, and uses a predictable/sequential
session id generator, purely so students can see the difference in their
browser's dev tools / via curl. DO NOT deploy this app (especially the
insecure-mode routes) on the public internet or any shared/production server.
See SECURITY.md for details.

Run:
    python -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    flask --app app run --debug
"""

import itertools
import secrets
from datetime import datetime, timedelta, timezone

from flask import Flask, make_response, redirect, render_template, request, session, url_for

app = Flask(__name__)

# Secret key used by Flask to cryptographically SIGN the secure session
# cookie contents. In a real app, load this from an environment variable
# or secrets manager -- never hardcode it in shipped source code.
app.config["SECRET_KEY"] = secrets.token_hex(32)

# Secure-by-default session cookie settings for Flask's *built-in* session
# (used by the "secure mode" demo below). These are applied globally to
# app.session_cookie_name ("session").
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript (document.cookie) cannot read it
    SESSION_COOKIE_SAMESITE="Lax",     # Mitigates many CSRF scenarios
    SESSION_COOKIE_SECURE=False,       # Would be True in production behind HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# ---------------------------------------------------------------------------
# DEMO ONLY: hardcoded "user database". Never do this in a real application.
# Passwords should always be hashed (e.g. with werkzeug.security or bcrypt)
# and stored in a real database, never as plaintext in source code.
# ---------------------------------------------------------------------------
DEMO_USERS = {
    "alice": "wonderland123",
    "bob": "builder456",
}

# ---------------------------------------------------------------------------
# "Insecure mode" bits, for illustration only.
#
# A real attacker-visible weakness this demonstrates: a SEQUENTIAL / PREDICTABLE
# session id. If an attacker can guess or enumerate other users' session ids,
# they can hijack those sessions (this is why real frameworks use large
# cryptographically random session ids, e.g. via `secrets.token_urlsafe`).
# ---------------------------------------------------------------------------
_insecure_session_counter = itertools.count(1000)
# In-memory "session store" for the insecure demo: {insecure_session_id: username}
INSECURE_SESSIONS = {}


def next_predictable_session_id() -> str:
    """VULNERABLE: predictable, sequential session id. For teaching only."""
    return f"demo-session-{next(_insecure_session_counter)}"


def next_secure_session_id() -> str:
    """SAFE: cryptographically random, unguessable session id."""
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html", user=session.get("username"))


@app.route("/explain")
def explain():
    return render_template("explain.html")


@app.route("/inspector")
def inspector():
    """Shows exactly what cookies the browser sent on this request, plus
    an explanation of each Set-Cookie attribute, and live details about
    the attributes this app currently sets on its own cookies."""
    cookies = request.cookies.to_dict()
    return render_template(
        "inspector.html",
        cookies=cookies,
        has_secure_session="session" in cookies,
        has_insecure_session="insecure_session_id" in cookies,
    )


# ---------------- Secure-mode login/logout (Flask signed sessions) --------

@app.route("/login/secure", methods=["GET", "POST"])
def login_secure():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if DEMO_USERS.get(username) == password:
            # --- Session fixation fix: regenerate the session on login ---
            # Flask's `session` is a dict backed by a signed cookie; calling
            # session.clear() before re-populating it ensures any session
            # data (and, under the hood, Flask's internal session identity)
            # established *before* authentication is discarded, so an
            # attacker who fixed a pre-login session cannot reuse it after
            # the victim logs in. See /explain#session-fixation.
            session.clear()
            session["username"] = username
            session.permanent = True
            return redirect(url_for("dashboard_secure"))
        error = "Invalid username or password."
    return render_template("login.html", mode="secure", error=error)


@app.route("/dashboard/secure")
def dashboard_secure():
    if "username" not in session:
        return redirect(url_for("login_secure"))
    return render_template(
        "dashboard.html",
        mode="secure",
        username=session["username"],
    )


@app.route("/logout/secure")
def logout_secure():
    session.clear()
    return redirect(url_for("index"))


# ---------------- Insecure-mode login/logout (hand-rolled, vulnerable) ----

@app.route("/login/insecure", methods=["GET", "POST"])
def login_insecure():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if DEMO_USERS.get(username) == password:
            # VULNERABLE PATTERN (commented): if we reused a session id that
            # already existed before login (e.g. one handed out on first
            # page visit) without regenerating it, that would be a textbook
            # *session fixation* bug -- see /explain#session-fixation.
            #
            #   sid = request.cookies.get("insecure_session_id")  # reuse old id -- BAD
            #
            # Instead (still insecure in other ways, but not fixation-prone
            # here since we always mint a fresh, if predictable, id):
            sid = next_predictable_session_id()
            INSECURE_SESSIONS[sid] = username

            resp = make_response(redirect(url_for("dashboard_insecure")))
            # VULNERABLE cookie: no HttpOnly -> readable by JavaScript.
            # No Secure -> will be sent over plain HTTP too.
            # No SameSite -> sent cross-site, weaker CSRF posture.
            # Predictable id -> guessable/enumerable by an attacker.
            resp.set_cookie(
                "insecure_session_id",
                sid,
                httponly=False,
                secure=False,
                samesite=None,
                max_age=60 * 30,
            )
            return resp
        error = "Invalid username or password."
    return render_template("login.html", mode="insecure", error=error)


@app.route("/dashboard/insecure")
def dashboard_insecure():
    sid = request.cookies.get("insecure_session_id")
    username = INSECURE_SESSIONS.get(sid)
    if not username:
        return redirect(url_for("login_insecure"))
    return render_template("dashboard.html", mode="insecure", username=username, sid=sid)


@app.route("/logout/insecure")
def logout_insecure():
    sid = request.cookies.get("insecure_session_id")
    INSECURE_SESSIONS.pop(sid, None)
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("insecure_session_id")
    return resp


# ---------------- Session fixation mini-demo (illustrative only) ----------

@app.route("/fixation-demo")
def fixation_demo():
    """Issues a throwaway pre-auth 'visitor' cookie so students can see, in
    dev tools, that a cookie value set BEFORE login is different from the
    session key set AFTER logging in via the secure flow (because
    session.clear() + re-set discards the old identity)."""
    resp = make_response(render_template("fixation.html"))
    if "visitor_id" not in request.cookies:
        resp.set_cookie(
            "visitor_id",
            secrets.token_hex(8),
            httponly=True,
            samesite="Lax",
            max_age=300,
        )
    return resp


if __name__ == "__main__":
    app.run(debug=True)
