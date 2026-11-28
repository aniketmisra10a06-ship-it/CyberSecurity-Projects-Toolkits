# Byte Harbor CTF

The capstone project of the "ethical hacking" curriculum: a small, original,
self-hosted web CTF (Capture The Flag) challenge that ties together ideas
taught earlier in the course — basic reconnaissance, cookie/session
manipulation, and data encoding.

## What is a CTF, and why use one to teach security?

A **Capture The Flag** challenge is a small, deliberately vulnerable system
with a hidden "flag" (a unique string) buried behind one or more security
weaknesses. The player's job is to find and exploit those weaknesses to
reach the flag, then submit it to prove they solved it.

CTFs are widely used in security education because they:

- Turn abstract vulnerability classes (e.g. "don't trust client input")
  into something you *do*, not just read about.
- Give immediate, unambiguous feedback — either you have the flag or you
  don't.
- Are safe and legal to attack: the target is a sandboxed app you run
  yourself, with no real users, data, or consequences.
- Build the habit of methodical recon before exploitation, which carries
  directly into real-world penetration testing and bug-hunting.

Byte Harbor is a **beginner-friendly, three-step** CTF built specifically
for this curriculum. It is original (not copied from an existing CTF
platform) and intentionally small enough to read the entire source in a few
minutes once you're done playing.

## What this challenge covers (no spoilers)

Byte Harbor is themed as a small shipping-port website, "Byte Harbor," with
a public pier, a locked Control Room, and a flag-submission desk. Without
giving away exact steps, the challenge touches on:

1. **Reconnaissance** — not every clue is in the page you're looking at.
   Response headers and page source can carry information a casual visitor
   never notices.
2. **Cookie / session manipulation** — the site keeps track of who you are
   using a cookie. What format is that cookie in? What happens if you
   change what it says?
3. **Encoding vs. encryption** — something in the locked area is
   "obfuscated." Obfuscation is not the same thing as protection — can you
   reverse it?

If you get stuck, or want to confirm you got the real flag, the full
walkthrough — including exact commands and the flag itself — is in
**[SOLUTION.md](SOLUTION.md)**. Try it yourself first!

## How it works (architecture)

Byte Harbor is a single small [Flask](https://flask.palletsprojects.com/)
application (`app.py`), with a handful of Jinja2 templates and one static
JS file. There is no database — all "state" lives entirely in a cookie
that the browser sends back on every request, which is itself central to
the lesson.

```
Browser  <----HTTP---->  Flask app (app.py)
                            |
                            +-- templates/ (Jinja2 HTML pages)
                            +-- static/console.js (client-side JS)
```

Routes:

| Route | Purpose |
|---|---|
| `GET /` | Home page / pier. Sets the initial `harbor_session` cookie. |
| `GET /control-room` | Locked area; requires `is_admin: true` in the cookie. |
| `GET /api/console/status` | JSON "diagnostics" endpoint, same obfuscated data as the JS file. |
| `GET/POST /submit` | Flag submission page/endpoint. |
| `GET /health` | Basic health check (used by Docker). |

The app runs as a normal Flask dev server (via `python app.py`) or inside a
container built from the included `Dockerfile` / `docker-compose.yml`.

## Prerequisites

Pick **one** of the following:

- **Docker + Docker Compose** (recommended — fully isolated, no local
  Python setup needed), or
- **Python 3.9+** with `pip`, to run it directly with Flask.

## Setup / install

### Option A: Docker Compose (recommended)

```bash
cd 30-ctf-challenge-setup
docker compose up --build
```

This builds the image from `Dockerfile` and starts the container defined
in `docker-compose.yml`, publishing the app on **port 5000** of your host
(`http://localhost:5000`).

Stop it with `Ctrl+C`, or `docker compose down` if run detached
(`docker compose up -d --build`).

### Option B: Plain Python + Flask

```bash
cd 30-ctf-challenge-setup
python3 -m venv venv
source venv/bin/activate          # on Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

By default this listens on **port 5000** as well
(`PORT` env var overrides it, e.g. `PORT=8080 python app.py`).

## Usage — how to play

1. Start the app using either option above.
2. Open `http://localhost:5000/` in a browser, or use `curl`/your favorite
   HTTP tool.
3. **Look closely.** Response headers and page source are fair game — this
   is a recon exercise before anything else. Your browser's developer
   tools (Network tab, or "View Page Source") are all you need.
4. **Inspect what the site has told your browser to remember about you.**
   Every visitor gets a cookie named `harbor_session`. What does it
   contain? What format is it in?
5. Once you understand the cookie's format, see if you can change what it
   says about you — and get the server to believe it.
6. Becoming "admin" unlocks a new area of the site. That area references a
   script and an API endpoint that both expose the same piece of encoded
   data. It's encoded twice, with two different common techniques you've
   already used elsewhere in this curriculum.
7. Decode it fully to get the flag (format: `flag{...}`).
8. Submit it either through the web form at `/submit`, or directly:

   ```bash
   curl -X POST -H "Content-Type: application/json" \
     -d '{"flag":"flag{...}"}' \
     http://localhost:5000/submit
   ```

   A correct submission returns `{"success": true, ...}`. Full exact steps
   and the real flag are in [SOLUTION.md](SOLUTION.md) if you want to check
   your work or are stuck.

## Project structure

```
30-ctf-challenge-setup/
├── app.py                   # Flask application: all challenge logic
├── requirements.txt          # Python dependencies (Flask)
├── Dockerfile                 # Container build for the app
├── docker-compose.yml         # One-command container orchestration
├── static/
│   └── console.js             # Client-side "diagnostics" script (Step 3)
├── templates/
│   ├── index.html             # Home page / pier (recon clues live here)
│   ├── control_room.html       # Locked admin-only page
│   ├── denied.html             # 403 page for non-admins
│   └── submit.html             # Flag submission form
├── README.md                  # This file
├── SOLUTION.md                 # Full step-by-step solution + flag (spoilers!)
├── SECURITY.md                 # Responsible use / reporting notes
├── LICENSE                     # MIT license
└── .gitignore
```

## Legal & Ethical Use

This challenge is provided **strictly for educational purposes** as part of
a structured, beginner ethical-hacking curriculum. Please keep the
following in mind:

- Only run and attack this application **on your own machine or an
  isolated lab environment** that you control. Never deploy it on a
  publicly reachable host or network you don't own/administer.
- The techniques demonstrated here (cookie tampering, decoding obfuscated
  data) are shown so you can learn to **defend against them**, not to use
  against systems you don't have explicit authorization to test.
- Applying these techniques against real systems without permission is
  illegal in most jurisdictions (e.g., unauthorized computer access laws)
  and a violation of the spirit of this curriculum.
- If you want to practice against real-world style targets, use
  authorized platforms designed for that purpose (vulnerable-by-design
  apps you host yourself, or CTF platforms with explicit rules of
  engagement).

By using this project you agree to use it only in contexts where you have
clear authorization to do so.

## Security Considerations

Byte Harbor is **deliberately vulnerable** — that's the point of a teaching
CTF. Below is a mapping from what's actually implemented in `app.py` to the
real-world vulnerability class it represents, and how a real application
should fix it.

### 1. Trusting client-controlled session data for authorization

**What's implemented:** `harbor_session` is a plain base64-encoded JSON
blob (`{"is_admin": false, "user": "guest"}`). The server decodes it and
directly uses the `is_admin` field to decide whether `/control-room` is
accessible — there is no signature, no encryption, and no server-side
session store to cross-check it against. Anyone can decode it, edit it,
re-encode it, and send it back, and the server will believe it.

**Real-world equivalent:** This is a textbook example of **broken access
control via client-side trust** (OWASP Top 10: *A01 Broken Access
Control*), closely related to insecure/forgeable session tokens.
Real-world incidents of this exact pattern (unsigned, client-editable
"role" or "isAdmin" cookies/JWT claims) are common in bug bounty reports.

**How to actually fix it:**
- Never store authorization-relevant data (roles, admin flags) in a
  value the client can read *and edit* without detection.
- Use Flask's signed sessions (`flask.session`, backed by `SECRET_KEY`)
  or a properly signed/encrypted token format (e.g. a JWT verified with a
  server-held secret, or an opaque session ID that maps to server-side
  state in a database/Redis).
- Always re-validate authorization server-side against a source of truth
  the client cannot modify — never "whatever the cookie claims you are."

### 2. Security through obscurity (hiding secrets in client-visible code/responses)

**What's implemented:** The flag is "protected" only by being ROT13'd and
then base64-encoded before being placed in `static/console.js` and the
`/api/console/status` JSON response. Both encodings are standard, publicly
documented, reversible transforms with no secret key — and critically,
**both are readable by anyone who requests the file or endpoint**,
independent of whether they're actually an admin.

**Real-world equivalent:** This mirrors real incidents where sensitive
values (API keys, internal URLs, "hidden" admin endpoints, feature flags)
are shipped in client-side JavaScript or "unlisted" API responses, under
the mistaken belief that because the UI doesn't link to them for normal
users, they're safe. Anything delivered to the browser can be read by the
browser's user — encoding is not encryption, and "unlinked" is not
"access-controlled."

**How to actually fix it:**
- Never ship secrets, flags, or sensitive data to the client at all unless
  the recipient has already been authenticated and authorized *server-side*
  for that specific response.
- Don't rely on base64/ROT13/hex or any reversible encoding as a security
  boundary — encoding only changes representation, not who can read it.
- If data must be client-visible after authorization, still gate the
  *endpoint* itself (not just the UI link to it) with real server-side
  auth checks, so an unauthenticated or unauthorized request is rejected
  before any data is returned.

### 3. General hardening notes (for running this, or any Flask app, beyond the classroom)

- This app uses Flask's built-in development server
  (`app.run(...)`), which is explicitly not meant for production — a real
  deployment should use a production WSGI server (gunicorn, uWSGI, etc.)
  behind a reverse proxy.
- `debug=False` is set correctly here; never run Flask with `debug=True`
  against untrusted networks, as it enables remote code execution via the
  interactive debugger.
- The cookie is intentionally set without `Secure` or `HttpOnly` flags so
  players can inspect and edit it easily via dev tools — in a real
  application, session cookies should use `Secure`, `HttpOnly`, and an
  appropriate `SameSite` policy, in addition to being signed/encrypted.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE)
for the full text.
