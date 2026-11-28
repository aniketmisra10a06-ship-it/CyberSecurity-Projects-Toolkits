#!/usr/bin/env python3
"""
app.py - A local-only Flask app demonstrating SQL injection, side-by-side
with the fixed version, using a throwaway in-memory SQLite database.

Run locally and visit http://127.0.0.1:5000/ - this app is for learning only,
binds to localhost, and seeds its own fake, non-sensitive demo data.

Endpoints:
    GET  /                         - links / instructions
    GET  /vulnerable/login?username=&password=   - VULNERABLE (string-built SQL)
    GET  /safe/login?username=&password=         - SAFE (parameterized query)
    GET  /reset                                    - reseed the demo DB
"""
import sqlite3

from flask import Flask, request, g, render_template_string

app = Flask(__name__)
DB_PATH = ":memory:"
_connection_holder = {}


def get_db():
    # Use a single shared in-memory connection so data persists across requests
    # in this demo process (sqlite3 :memory: is per-connection).
    if "conn" not in _connection_holder:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _connection_holder["conn"] = conn
        seed(conn)
    return _connection_holder["conn"]


def seed(conn):
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    conn.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
        [
            ("alice", "alicepw123", "user"),
            ("bob", "bobpw456", "user"),
            ("admin", "SuperSecretAdminPW!", "admin"),
        ],
    )
    conn.commit()


INDEX_HTML = """
<h1>SQL Injection Basics (local demo)</h1>
<p>Seeded users: alice/alicepw123, bob/bobpw456, admin/SuperSecretAdminPW!</p>
<h2>Vulnerable login</h2>
<p>Try normal login: <a href="/vulnerable/login?username=alice&password=alicepw123">normal</a></p>
<p>Try the injection (bypasses password check entirely):
<a href="/vulnerable/login?username=admin'--&password=anything">
/vulnerable/login?username=admin'--&password=anything</a></p>
<h2>Safe login (parameterized query)</h2>
<p>Try the same payload against the safe version:
<a href="/safe/login?username=admin'--&password=anything">
/safe/login?username=admin'--&password=anything</a> (it correctly fails)</p>
<p><a href="/reset">Reset demo database</a></p>
"""


@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


@app.route("/reset")
def reset():
    seed(get_db())
    return "Database reseeded. <a href='/'>Back</a>"


@app.route("/vulnerable/login")
def vulnerable_login():
    """
    VULNERABLE ON PURPOSE: builds a SQL query via raw string formatting.
    This lets an attacker inject SQL through the username/password fields.

    Classic payload: username = admin'--  (comments out the rest of the query,
    including the password check)
    """
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    db = get_db()

    query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        cursor = db.execute(query)
        row = cursor.fetchone()
    except sqlite3.OperationalError as e:
        return f"<p>SQL error: {e}</p><p>Query was: <code>{query}</code></p>"

    result = f"<p>Query executed: <code>{query}</code></p>"
    if row:
        result += f"<p><b>Logged in</b> as id={row[0]}, username={row[1]}, role={row[2]}</p>"
    else:
        result += "<p><b>Login failed.</b></p>"
    return result


@app.route("/safe/login")
def safe_login():
    """
    SAFE: uses a parameterized query. The DB driver sends the SQL and the
    user-supplied values separately, so injected SQL syntax is treated as
    inert data, not as part of the query structure.
    """
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    db = get_db()

    query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
    cursor = db.execute(query, (username, password))
    row = cursor.fetchone()

    result = f"<p>Query executed (parameterized): <code>{query}</code> with params {(username, password)}</p>"
    if row:
        result += f"<p><b>Logged in</b> as id={row[0]}, username={row[1]}, role={row[2]}</p>"
    else:
        result += "<p><b>Login failed.</b></p>"
    return result


if __name__ == "__main__":
    # Bind to localhost only - this app has no auth/CSRF protection and is
    # intentionally vulnerable in one of its two code paths.
    app.run(host="127.0.0.1", port=5000, debug=True)
