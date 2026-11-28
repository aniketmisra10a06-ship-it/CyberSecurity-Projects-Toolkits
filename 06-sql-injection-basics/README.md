# 06 · SQL Injection Basics

A tiny, **local-only** Flask app with a deliberately vulnerable login endpoint
next to its properly-fixed counterpart, so you can see exactly how SQL
injection works and why parameterized queries fix it — side by side, on a
throwaway in-memory SQLite database you seed yourself.

> Binds to `127.0.0.1` only. Not for deployment anywhere else — see `SECURITY.md`.

## What this project is about

SQL injection (SQLi) happens when user input is concatenated directly into a
SQL query string instead of being passed as a separate, typed parameter. An
attacker can then inject SQL syntax (like `' OR '1'='1` or `admin'--`) that
changes the query's logic — for example, bypassing a login check entirely.

This project demonstrates:
- The classic **authentication-bypass** SQLi payload
- Exactly how string-built queries create the vulnerability
- How parameterized queries (`?` placeholders) close it — by having the
  database driver treat user input as *data*, never as *SQL syntax*

## How it works

- `/vulnerable/login?username=&password=` builds its query with an f-string:
  `f"... WHERE username = '{username}' AND password = '{password}'"`.
  Supplying `username=admin'--` turns the query into
  `... WHERE username = 'admin'--' AND password = '...'`
  — the `--` comments out the password check, logging you in as `admin`
  without knowing the password.
- `/safe/login?username=&password=` runs the exact same logic but with
  `db.execute("... WHERE username = ? AND password = ?", (username, password))`.
  The same payload is treated as a literal (nonexistent) username, so the
  login correctly fails.
- The app seeds three fake demo users for both endpoints to query against.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 src/app.py
# Visit http://127.0.0.1:5000/ in your browser
```

Try these URLs (or click the links on the homepage):

| Scenario | URL |
|---|---|
| Normal login | `/vulnerable/login?username=alice&password=alicepw123` |
| **SQLi bypass** | `/vulnerable/login?username=admin'--&password=x` |
| Same payload, safe endpoint | `/safe/login?username=admin'--&password=x` (correctly fails) |

Each response shows you the exact SQL that was executed, so you can see the
injection take effect in real time.

## Project structure

```
06-sql-injection-basics/
├── src/app.py
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Defensive takeaways

- **Always** use parameterized queries / prepared statements (or an ORM that
  does this for you), never string-format user input into SQL
- Apply least-privilege DB accounts (the app's DB user shouldn't be able to
  read tables it doesn't need)
- Add input validation as defense-in-depth, but don't rely on it alone
- Use a web application firewall (WAF) and query logging/alerting in production

## License
MIT — see `LICENSE`.
