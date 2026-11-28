#!/usr/bin/env python3
"""
vulnerable_app.py
-----------------
INTENTIONALLY VULNERABLE Flask + SQLite training target for practicing
sqlmap, for project 22 of a beginner ethical-hacking curriculum.

DO NOT deploy this anywhere reachable from a network you do not fully
control. It binds to 127.0.0.1 by default for exactly this reason.
See README.md "Legal & Ethical Use" before running sqlmap against anything.

Vulnerability
-------------
Both the /search and /login endpoints build SQL query strings by directly
concatenating/formatting user-supplied input into the query text, instead
of using parameterized queries (placeholders). This is the classic root
cause of SQL injection: user input is interpreted as part of the SQL
*code*, not just as *data*.

Compare this file line-by-line with fixed_app.py to see the one-line fix
(parameter binding with "?") that closes the hole.
"""

import os
import sqlite3

from flask import Flask, g, request, jsonify

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.db")

app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.route("/")
def index():
    return (
        "<h1>SQLi Lab (VULNERABLE)</h1>"
        "<p>Try: <code>/search?q=alice</code> or POST to <code>/login</code>.</p>"
        "<p>See README.md for sqlmap walkthrough.</p>"
    )


@app.route("/search")
def search():
    """
    Search users by display_name.

    VULNERABLE: the 'q' parameter is formatted directly into the SQL
    string. An attacker can close the quoted string and inject arbitrary
    SQL, e.g.:

        /search?q=x' UNION SELECT 1,username,password,email,role FROM users--

    This is exactly the kind of parameter sqlmap is designed to find and
    exploit automatically.
    """
    q = request.args.get("q", "")

    # --- VULNERABLE: naive string formatting into SQL ---
    query = "SELECT id, display_name, username, email, role FROM users WHERE display_name LIKE '%" + q + "%'"
    # ------------------------------------------------------

    db = get_db()
    try:
        cur = db.execute(query)
        rows = cur.fetchall()
        results = [dict(row) for row in rows]
        return jsonify({"query_executed": query, "count": len(results), "results": results})
    except sqlite3.Error as e:
        # Deliberately verbose error message: real-world vulnerable apps
        # often leak SQL errors like this, which is also what makes
        # error-based SQLi (and sqlmap's error-based technique) possible.
        return jsonify({"query_executed": query, "error": str(e)}), 500


@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Classic SQLi login bypass endpoint.

    VULNERABLE: username/password are formatted directly into the SQL
    string. Classic bypass payload:

        username = admin' --
        password = anything

    or via sqlmap's -u / --data against this POST endpoint.
    """
    if request.method == "GET":
        return (
            "<form method='POST'>"
            "Username: <input name='username'><br>"
            "Password: <input name='password' type='password'><br>"
            "<input type='submit'>"
            "</form>"
        )

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # --- VULNERABLE: naive string formatting into SQL ---
    query = (
        "SELECT id, display_name, username, role FROM users "
        "WHERE username = '" + username + "' AND password = '" + password + "'"
    )
    # ------------------------------------------------------

    db = get_db()
    try:
        cur = db.execute(query)
        row = cur.fetchone()
    except sqlite3.Error as e:
        return jsonify({"query_executed": query, "error": str(e)}), 500

    if row:
        return jsonify({"query_executed": query, "authenticated": True, "user": dict(row)})
    return jsonify({"query_executed": query, "authenticated": False}), 401


if __name__ == "__main__":
    if not os.path.exists(DB_FILE):
        print("[!] lab.db not found. Run 'python setup_db.py' first.")

    print("[*] Starting VULNERABLE lab app on http://127.0.0.1:5000")
    print("[*] This app is intentionally insecure. Localhost only, for sqlmap practice.")
    # host='127.0.0.1' intentionally: never expose this app beyond localhost.
    app.run(host="127.0.0.1", port=5000, debug=True)
