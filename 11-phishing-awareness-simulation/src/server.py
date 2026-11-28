#!/usr/bin/env python3
"""
server.py - A LOCALHOST-ONLY phishing-awareness simulation server.

Serves a landing page (reached via a per-recipient tracking link) that
IMMEDIATELY identifies itself as a training simulation, records that this
recipient clicked, and shows them what red flags they missed. No real
credentials are ever requested, no real brand is impersonated, and nothing
leaves localhost.

Pair this with src/send_training_email.py (sends only to your own test inbox
on localhost, via a local dev SMTP server) or simply hand out the printed
tracking links directly for a no-email, link-only exercise.

Usage:
    python3 src/server.py
    # then open the links printed by generate_links.py in a browser
"""
import json
from datetime import datetime
from pathlib import Path

from flask import Flask, request, render_template_string

app = Flask(__name__)
CLICK_LOG = Path(__file__).parent.parent / "data" / "clicks.json"
CLICK_LOG.parent.mkdir(exist_ok=True)

LANDING_HTML = """
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Training Simulation Result</title></head>
<body style="font-family: sans-serif; max-width: 600px; margin: 60px auto;">
  <div style="background:#fde8e8; border:2px solid #c0392b; padding:16px; font-weight:bold;">
    🎣 You clicked a simulated phishing link.
  </div>
  <h2>This was a security awareness exercise</h2>
  <p>No real data was collected beyond the fact that <b>{{recipient}}</b> clicked
     this link at {{timestamp}}. No password or personal information was
     requested or stored.</p>
  <h3>Red flags you can spot next time:</h3>
  <ul>
    <li>Artificial urgency ("within 24 hours")</li>
    <li>A generic, non-personalized threat ("your files will be lost")</li>
    <li>A link that doesn't clearly show where it actually goes</li>
    <li>Pressure to act immediately rather than verify through a known channel</li>
  </ul>
  <p>Questions about this exercise? Contact your security awareness team.</p>
</body></html>
"""


def log_click(recipient: str):
    entries = []
    if CLICK_LOG.exists():
        entries = json.loads(CLICK_LOG.read_text())
    entries.append({"recipient": recipient, "timestamp": datetime.now().isoformat()})
    CLICK_LOG.write_text(json.dumps(entries, indent=2))


@app.route("/training-click")
def training_click():
    recipient = request.args.get("r", "unknown")
    log_click(recipient)
    return render_template_string(
        LANDING_HTML, recipient=recipient, timestamp=datetime.now().isoformat(timespec="seconds")
    )


@app.route("/results")
def results():
    if not CLICK_LOG.exists():
        return "<p>No clicks recorded yet.</p>"
    entries = json.loads(CLICK_LOG.read_text())
    rows = "".join(f"<li>{e['recipient']} — {e['timestamp']}</li>" for e in entries)
    return f"<h3>Recorded clicks ({len(entries)})</h3><ul>{rows}</ul>"


if __name__ == "__main__":
    print("[*] Training simulation server starting on http://127.0.0.1:5050")
    print("[*] This server only runs on localhost. Do not port-forward or deploy it.")
    app.run(host="127.0.0.1", port=5050, debug=False)
