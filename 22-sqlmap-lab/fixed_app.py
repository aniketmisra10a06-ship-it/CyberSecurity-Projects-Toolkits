#!/usr/bin/env python3
"""
fixed_app.py
------------
SAFE version of the same lab app, rewritten to use parameterized
(placeholder-based) SQL queries. Same routes, same demo data, same
response shape as vulnerable_app.py, so you can run sqlmap against this
file after testing vulnerable_app.py and confirm it reports "not injectable".

Runs on port 5001 (vulnerable_app.py uses 5000) so you can run both at
the same time for side-by-side comparison.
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
        "<h1>SQLi Lab (FIXED)</h1>"
        "<p>Try: <code>/search?q=alice</code> or POST to <code>/login</code>.</p>"
        "<p>This version uses parameterized queries and should resist sqlmap.</p>"
    )


@app.route("/search")
def search():
    """
    Same search feature as vulnerable_app.py, but SAFE: the user input is
    passed as a bound parameter ('?') instead of being glued into the SQL
    text. The database driver keeps code and data strictly separate, so
    no input value -- no matter what quotes or SQL keywords it contains --
    can change the structure of the query.
    """
    q = request.args.get("q", "")

    # --- FIXED: parameterized query, user input is only ever data ---
    query = "SELECT id, display_name, username, email, role FROM users WHERE display_name LIKE ?"
    param = "%" + q + "%"
    # ------------------------------------------------------------------

    db = get_db()
    try:
        cur = db.execute(query, (param,))
        rows = cur.fetchall()
        results = [dict(row) for row in rows]
        return jsonify({"query_template": query, "count": len(results), "results": results})
    except sqlite3.Error as e:
        return jsonify({"query_template": query, "error": str(e)}), 500


@app.route("/login", methods=["GET", "POST"])
def login():
    """Same login feature as vulnerable_app.py, but SAFE via parameter binding."""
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

    # --- FIXED: parameterized query ---
    query = (
        "SELECT id, display_name, username, role FROM users "
        "WHERE username = ? AND password = ?"
    )
    # -----------------------------------

    db = get_db()
    try:
        cur = db.execute(query, (username, password))
        row = cur.fetchone()
    except sqlite3.Error as e:
        return jsonify({"query_template": query, "error": str(e)}), 500

    if row:
        return jsonify({"query_template": query, "authenticated": True, "user": dict(row)})
    return jsonify({"query_template": query, "authenticated": False}), 401


if __name__ == "__main__":
    if not os.path.exists(DB_FILE):
        print("[!] lab.db not found. Run 'python setup_db.py' first.")

    print("[*] Starting FIXED lab app on http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=True)
