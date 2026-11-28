#!/usr/bin/env python3
"""
setup_db.py
-----------
Initializes the SQLite demo database used by both vulnerable_app.py and
fixed_app.py. All data here is 100% fictional, generated for training
purposes -- no real people, emails, or credentials.

Run this once (or any time you want to reset the lab back to a clean
state) before starting either Flask app:

    python setup_db.py
"""

import os
import sqlite3

DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.db")

# Fake demo users. None of this corresponds to any real person.
# Passwords are deliberately simple/plaintext ONLY because this is a
# training sandbox about SQL injection, not about password storage.
# Never do this in a real application -- see README "Security Considerations".
DEMO_USERS = [
    ("admin", "admin", "S3cr3tAdm1nPass!", "admin@lab.local", "admin"),
    ("alice", "alice_w", "alicepw123", "alice@lab.local", "user"),
    ("bob", "bobby_t", "bobspassword", "bob@lab.local", "user"),
    ("carol", "carol_d", "letmein2024", "carol@lab.local", "user"),
    ("dave", "dave_k", "dragonball99", "dave@lab.local", "user"),
    ("eve", "eve_m", "p@ssw0rd!", "eve@lab.local", "user"),
    ("frank", "frank_n", "correcthorse", "frank@lab.local", "user"),
    ("grace", "grace_h", "sunshine2024", "grace@lab.local", "user"),
]

# Fake "secrets" table to make a successful --dump feel meaningful during
# the sqlmap walkthrough (e.g. simulated internal notes / fake API keys).
DEMO_SECRETS = [
    (1, "internal_note", "Q3 payroll numbers are in the shared drive (FAKE DATA)."),
    (2, "api_key", "FAKE-API-KEY-0000-NOT-REAL-1234567890"),
    (3, "internal_note", "Remember to rotate the (fake) backup credentials monthly."),
]


def main():
    if os.path.exists(DB_FILE):
        os.remove(DB_FILE)
        print(f"[*] Removed existing database at {DB_FILE}")

    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            display_name TEXT NOT NULL,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            label TEXT NOT NULL,
            value TEXT NOT NULL
        )
        """
    )

    cur.executemany(
        "INSERT INTO users (display_name, username, password, email, role) "
        "VALUES (?, ?, ?, ?, ?)",
        DEMO_USERS,
    )

    cur.executemany(
        "INSERT INTO secrets (id, label, value) VALUES (?, ?, ?)",
        DEMO_SECRETS,
    )

    conn.commit()
    conn.close()

    print(f"[+] Created fresh demo database: {DB_FILE}")
    print(f"[+] Seeded {len(DEMO_USERS)} fake users and {len(DEMO_SECRETS)} fake secrets.")
    print("[+] Done. You can now run vulnerable_app.py or fixed_app.py.")


if __name__ == "__main__":
    main()
