#!/usr/bin/env python3
"""
app.py - A local-only Flask app demonstrating reflected and stored
Cross-Site Scripting (XSS), next to properly-escaped equivalents.

Run locally and visit http://127.0.0.1:5001/ - for learning only.
"""
import html

from flask import Flask, request, render_template_string

app = Flask(__name__)

# In-memory "database" of guestbook comments (stored XSS demo)
comments_vulnerable = []
comments_safe = []

INDEX_HTML = """
<h1>XSS Vulnerabilities (local demo)</h1>

<h2>1. Reflected XSS</h2>
<p>Vulnerable (unescaped): try
<a href="/reflected/vulnerable?name=&lt;script&gt;alert('XSS')&lt;/script&gt;">
/reflected/vulnerable?name=&lt;script&gt;alert('XSS')&lt;/script&gt;</a></p>
<p>Fixed (escaped): try
<a href="/reflected/safe?name=&lt;script&gt;alert('XSS')&lt;/script&gt;">
/reflected/safe?name=&lt;script&gt;alert('XSS')&lt;/script&gt;</a></p>

<h2>2. Stored XSS (guestbook)</h2>
<form action="/guestbook/vulnerable" method="post">
  Comment (vulnerable board): <input name="comment" size="60"
    value="&lt;img src=x onerror=alert('stored XSS')&gt;">
  <button type="submit">Post</button>
</form>
<p><a href="/guestbook/vulnerable">View vulnerable guestbook</a></p>

<form action="/guestbook/safe" method="post">
  Comment (safe board): <input name="comment" size="60"
    value="&lt;img src=x onerror=alert('stored XSS')&gt;">
  <button type="submit">Post</button>
</form>
<p><a href="/guestbook/safe">View safe guestbook</a></p>
"""


@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


@app.route("/reflected/vulnerable")
def reflected_vulnerable():
    """VULNERABLE: the `name` parameter is inserted into the HTML response
    without any escaping, so HTML/JS in it is rendered by the browser."""
    name = request.args.get("name", "world")
    return f"<p>Hello, {name}!</p><p><a href='/'>Back</a></p>"


@app.route("/reflected/safe")
def reflected_safe():
    """SAFE: the same parameter is HTML-escaped before being inserted, so
    '<', '>', '"', etc. are rendered as literal text, not as markup."""
    name = request.args.get("name", "world")
    return f"<p>Hello, {html.escape(name)}!</p><p><a href='/'>Back</a></p>"


@app.route("/guestbook/vulnerable", methods=["GET", "POST"])
def guestbook_vulnerable():
    """VULNERABLE: stores the raw comment and renders it unescaped on every
    visit - a persistent/stored XSS payload here would run for every viewer."""
    if request.method == "POST":
        comments_vulnerable.append(request.form.get("comment", ""))
    rows = "".join(f"<li>{c}</li>" for c in comments_vulnerable)  # no escaping
    return f"<h3>Vulnerable guestbook</h3><ul>{rows}</ul><p><a href='/'>Back</a></p>"


@app.route("/guestbook/safe", methods=["GET", "POST"])
def guestbook_safe():
    """SAFE: escapes each comment before rendering."""
    if request.method == "POST":
        comments_safe.append(request.form.get("comment", ""))
    rows = "".join(f"<li>{html.escape(c)}</li>" for c in comments_safe)
    return f"<h3>Safe guestbook</h3><ul>{rows}</ul><p><a href='/'>Back</a></p>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)
