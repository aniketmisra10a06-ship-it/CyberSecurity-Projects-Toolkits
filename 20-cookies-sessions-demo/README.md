# 20 — Cookies & Sessions Demo

A small, self-contained Flask web app for **learning how HTTP cookies and
server-side sessions work**, including the common security pitfalls
(missing cookie flags, predictable session IDs, session fixation) and how to
fix them. Project #20 in a beginner-friendly ethical-hacking / web-security
curriculum.

## Why cookies and sessions matter for security

HTTP is stateless: by default, the server has no memory of who you are from
one request to the next. Cookies are the mechanism almost every website uses
to bridge that gap — and the session cookie that keeps you "logged in" is
one of the most security-sensitive pieces of data your browser holds. If an
attacker can read, guess, or steal that cookie, they can often impersonate
you without ever knowing your password. Understanding exactly what a cookie
is, what its security attributes do, and how a "session" is built on top of
it is foundational to understanding a huge share of real-world web
vulnerabilities: XSS-based cookie theft, session fixation, session
hijacking, and CSRF are all, at their core, about how cookies and sessions
are (mis)handled.

## Features

- **Login demo** with hardcoded demo users (`alice`, `bob`) — clearly marked
  DEMO ONLY — in both a **secure** flow (Flask's signed session) and a
  deliberately **insecure** flow (hand-rolled cookie).
- **Explain page** (`/explain`) — beginner-friendly walkthrough of cookies,
  sessions, and every major `Set-Cookie` attribute: `HttpOnly`, `Secure`,
  `SameSite`, `Max-Age`/`Expires`, `Path`, `Domain`.
- **Cookie Inspector** (`/inspector`) — shows exactly which cookies your
  browser sent with the current request, plus a live summary of which
  attributes this app's own cookies are issued with, and step-by-step
  DevTools instructions to see the flags that a server-rendered page can't
  show you directly.
- **Secure vs. insecure mode, side by side**:
  - *Secure* (`/login/secure`): Flask's built-in signed session, configured
    with `HttpOnly=True`, `SameSite=Lax`, a cryptographically random session
    identity (via `secrets`), and a 30-minute lifetime. `Secure=True` is
    noted as the production setting once served over HTTPS.
  - *Insecure* (`/login/insecure`): a hand-rolled cookie with no `HttpOnly`,
    no `Secure`, no `SameSite`, and a **predictable, sequential** session ID
    (`demo-session-1000`, `-1001`, ...) — so you can see, in dev tools and
    via `curl`, exactly what "doing it wrong" looks like.
- **Session fixation demo** (`/fixation-demo`, plus `/explain#session-fixation`)
  — explains the attack, shows a vulnerable code pattern and the fixed
  pattern (regenerating the session on login via `session.clear()`) side by
  side, and illustrates it with a harmless pre-login cookie.
- Clear, rendered, beginner-friendly explanatory text throughout the app —
  this is a teaching tool first.

## How it works (architecture)

- **`app.py`** — a single-file Flask app:
  - Configures Flask's session cookie securely by default
    (`SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`,
    `SESSION_COOKIE_SECURE`, `PERMANENT_SESSION_LIFETIME`).
  - `DEMO_USERS` — a hardcoded, in-memory "user database" (plaintext
    passwords, intentionally, for a demo — never do this for real).
  - Secure-mode routes (`/login/secure`, `/dashboard/secure`,
    `/logout/secure`) use Flask's built-in `session` object, which stores
    data in a cryptographically **signed** cookie (tamper-evident, not
    encrypted).
  - Insecure-mode routes (`/login/insecure`, `/dashboard/insecure`,
    `/logout/insecure`) manage their own cookie by hand with
    `make_response()` / `resp.set_cookie()`, omitting the security flags on
    purpose, and track sessions in a simple in-memory dict
    (`INSECURE_SESSIONS`) keyed by a predictable, sequential ID.
  - `/inspector` reads `request.cookies` and reports what's present.
  - `/fixation-demo` sets a harmless pre-login `visitor_id` cookie so you
    can observe that logging in via the secure flow starts a **new**
    session identity rather than reusing whatever existed before.
- **`templates/`** — Jinja2 templates extending a shared `base.html` layout:
  `index.html`, `explain.html`, `inspector.html`, `login.html`,
  `dashboard.html`, `fixation.html`.
- **`static/style.css`** — plain CSS, no build step, no JS frameworks.
- No database, no external services — everything runs in-process so it's
  easy to read end to end.

## Prerequisites

- Python 3.9+ (any reasonably recent Python 3 works)
- `pip`

## Setup / install

```bash
cd 20-cookies-sessions-demo
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
flask --app app run --debug
```

The app will be available at `http://127.0.0.1:5000/`.

## Usage walkthrough

1. Open `http://127.0.0.1:5000/` and read the overview, then visit
   **Explain** to read about cookies, sessions, and each `Set-Cookie`
   attribute.
2. Go to **Secure Login**, sign in as `alice` / `wonderland123` (or
   `bob` / `builder456`).
3. Open your browser's DevTools:
   - **Chrome / Edge**: DevTools → **Application** tab → **Storage** →
     **Cookies** → select the site.
   - **Firefox**: DevTools → **Storage** tab → **Cookies** → select the site.
   - Find the `session` cookie and note: `HttpOnly` ✔, `SameSite=Lax`, a
     long random-looking value.
   - Alternatively, DevTools → **Network** tab → click the login request →
     **Response Headers** → read the `Set-Cookie` line directly.
4. Log out, then go to **Insecure Login**, sign in with the same demo
   credentials.
5. Check cookies again: find `insecure_session_id` and note `HttpOnly` is
   **unchecked** (so `document.cookie` in the browser console would reveal
   it), there's no `SameSite`, and the value is a small predictable counter
   like `demo-session-1000`.
6. Visit the **Cookie Inspector** page at any point to see a live,
   plain-text summary of exactly which cookies were sent and what
   attributes this app issues them with.
7. Visit **Session Fixation** to see the pre-login vs. post-login cookie
   behavior, and read the vulnerable-vs-fixed code side by side on the
   **Explain** page.

### Inspecting with `curl`

With the dev server running:

```bash
# Secure login — note HttpOnly; SameSite=Lax in the Set-Cookie header
curl -i -X POST -d "username=alice&password=wonderland123" \
  http://127.0.0.1:5000/login/secure

# Insecure login — no HttpOnly, no SameSite, predictable id
curl -i -X POST -d "username=alice&password=wonderland123" \
  http://127.0.0.1:5000/login/insecure
```

Compare the two `Set-Cookie:` response header lines.

## Project structure

```
20-cookies-sessions-demo/
├── app.py                 # Flask app: routes, session config, demo users
├── requirements.txt
├── README.md
├── SECURITY.md
├── LICENSE
├── .gitignore
├── static/
│   └── style.css
└── templates/
    ├── base.html           # shared layout + nav
    ├── index.html          # home page
    ├── explain.html        # cookie/session concepts + Set-Cookie attributes
    ├── inspector.html       # live cookie inspector
    ├── login.html          # shared login form (secure & insecure modes)
    ├── dashboard.html       # shared post-login dashboard (secure & insecure)
    └── fixation.html        # session fixation mini-demo page
```

## Security considerations

- **Cookie flags matter.** `HttpOnly` blocks JavaScript (and therefore most
  XSS-based theft) from reading a cookie. `Secure` ensures a cookie is only
  ever sent over HTTPS, not plain HTTP. `SameSite=Lax`/`Strict` restricts
  cross-site sending of a cookie, which is a major mitigation against CSRF.
  `Max-Age`/`Expires` bound how long a stolen cookie stays useful. `Path`
  and `Domain` control the blast radius of a cookie if it leaks. This app's
  insecure mode omits all of the first three on purpose so you can see the
  difference.
- **Session fixation**: if a server accepts and keeps using a session ID
  that existed *before* a user logged in, an attacker who planted that ID
  can hijack the session the moment the victim authenticates. The fix is to
  regenerate the session identity on login (`session.clear()` before
  re-populating it, as done in `login_secure()`).
- **Session hijacking**: any time an attacker obtains a valid session
  cookie — via XSS (no `HttpOnly`), network sniffing (no `Secure`), or
  guessing (a predictable ID, as in insecure mode here) — they can
  impersonate that user without a password. Always use long, random,
  cryptographically generated session IDs (`secrets.token_urlsafe`, as the
  secure mode does), never sequential or otherwise predictable ones.
- **CSRF and `SameSite`**: `SameSite=Lax` (the default most modern browsers
  enforce for cookies that don't specify `SameSite`) and `SameSite=Strict`
  prevent a cookie from being sent along with most cross-site requests,
  which closes off a large class of CSRF attacks that rely on the victim's
  browser automatically attaching their session cookie to a forged
  cross-site request. `SameSite` is a strong, complementary defense but not
  a full replacement for CSRF tokens on state-changing actions in a real
  application.

## Legal / ethical note

This is a **local teaching application**. It intentionally implements an
insecure login flow with missing cookie protections and a predictable
session ID so learners can observe real vulnerable patterns safely, in a
sandbox they control. **Do not deploy this app — especially the
insecure-mode routes — on any public-facing, shared, or production server.**
Doing so would expose a genuine, exploitable session-hijacking
vulnerability to anyone who can reach it. Run it only on `localhost` or in
an isolated lab environment. See `SECURITY.md` for more detail.

## License

MIT License — see [`LICENSE`](LICENSE).
