# 07 · Exploring XSS Vulnerabilities

A **local-only** Flask app demonstrating reflected and stored Cross-Site
Scripting (XSS), with a properly-escaped version of each endpoint right next
to the vulnerable one.

## What this project is about

XSS happens when untrusted input is written into an HTML page without
escaping, letting an attacker inject `<script>` tags or event-handler
attributes that the victim's browser executes. This project covers the two
most common types:

- **Reflected XSS**: the payload comes from the current request (e.g., a URL
  parameter) and is immediately echoed back in the response.
- **Stored XSS**: the payload is saved server-side (e.g., in a guestbook/
  comment) and rendered to *every* visitor who later views that page — more
  dangerous because it doesn't require tricking the victim into clicking a
  crafted link.

## How it works

- `/reflected/vulnerable?name=` inserts `name` directly into the HTML via an
  f-string — a payload like `<script>alert('XSS')</script>` executes in your
  browser.
- `/reflected/safe?name=` runs the same logic through `html.escape()` first,
  so `<`, `>`, `"`, `'`, `&` become harmless HTML entities.
- `/guestbook/vulnerable` stores whatever is POSTed and renders it raw on
  every page view — post an `<img src=x onerror=alert(1)>` payload and reload
  the page to see it fire.
- `/guestbook/safe` stores and escapes the same way, so the payload shows up
  as inert text instead of executing.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 src/app.py
# Visit http://127.0.0.1:5001/ in your browser
```

Try:
1. The reflected-XSS link on the homepage (vulnerable vs. safe)
2. Posting `<img src=x onerror=alert('stored XSS')>` into each guestbook form
   and comparing what renders

## Project structure

```
07-xss-vulnerabilities/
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

- **Escape output** for the context you're writing into (HTML body, HTML
  attribute, JS string, URL, etc.) — `html.escape()` covers the HTML-body
  case shown here; use your templating engine's auto-escaping (Jinja2 does
  this by default — this demo bypasses it on purpose with `render_template_string`
  and raw f-strings to make the vulnerability visible)
- Set a strong **Content-Security-Policy** header to limit what injected
  scripts could even do if escaping is ever missed somewhere
- Mark cookies `HttpOnly` and `Secure` so XSS can't trivially steal session
  tokens via `document.cookie`
- Treat all user-supplied content (including "internal" admin-entered data)
  as untrusted when rendering it to other users

## License
MIT — see `LICENSE`.
