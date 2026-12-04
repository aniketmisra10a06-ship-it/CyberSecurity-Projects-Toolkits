"""
alerting.py
-----------
Renders detected Changes to the console and, optionally, posts a
summary to a generic incoming webhook URL (compatible with Slack/Discord/
Microsoft Teams-style "post a JSON payload with a 'text' field" webhooks).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

import requests

from .diff import Change

SEVERITY_ICON = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}


def print_console(changes: list[Change]) -> None:
    if not changes:
        print("No changes detected since the last check.")
        return
    print(f"\n=== {len(changes)} change(s) detected ===")
    for c in changes:
        icon = SEVERITY_ICON.get(c.severity, "")
        print(f"{icon} [{c.severity.upper()}] {c.summary}")


def write_json(changes: list[Change], path: str) -> None:
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "change_count": len(changes),
        "changes": [c.__dict__ for c in changes],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def send_webhook(webhook_url: str, changes: list[Change], min_severity: str = "warning") -> bool:
    """
    POST a plain-text summary to a generic webhook URL. Only sends if
    there's at least one change at or above `min_severity`
    ("info" < "warning" < "critical"). Returns True if a request was
    sent and got a 2xx response, False otherwise (including "nothing to
    send").
    """
    order = {"info": 0, "warning": 1, "critical": 2}
    threshold = order.get(min_severity, 1)
    relevant = [c for c in changes if order.get(c.severity, 0) >= threshold]
    if not relevant:
        return False

    lines = [f"Asset exposure monitor detected {len(relevant)} change(s):"]
    for c in relevant[:20]:
        lines.append(f"{SEVERITY_ICON.get(c.severity, '')} {c.summary}")
    if len(relevant) > 20:
        lines.append(f"... and {len(relevant) - 20} more.")

    payload = {"text": "\n".join(lines)}
    resp = requests.post(webhook_url, json=payload, timeout=10)
    return resp.ok
