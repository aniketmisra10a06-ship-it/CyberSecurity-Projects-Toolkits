import json

import responses

from shodanmonitor.alerting import send_webhook, write_json
from shodanmonitor.diff import Change


def test_write_json_contains_all_changes(tmp_path):
    changes = [Change(kind="new_port", severity="warning", summary="new port 3389")]
    path = str(tmp_path / "out.json")
    write_json(changes, path)
    with open(path) as f:
        data = json.load(f)
    assert data["change_count"] == 1
    assert data["changes"][0]["summary"] == "new port 3389"


@responses.activate
def test_send_webhook_sends_when_above_threshold():
    responses.add(responses.POST, "https://hooks.example.test/webhook", json={"ok": True}, status=200)
    changes = [Change(kind="new_port", severity="warning", summary="new port 3389")]
    sent = send_webhook("https://hooks.example.test/webhook", changes, min_severity="warning")
    assert sent is True


@responses.activate
def test_send_webhook_skips_when_below_threshold():
    changes = [Change(kind="new_target", severity="info", summary="first time monitoring")]
    sent = send_webhook("https://hooks.example.test/webhook", changes, min_severity="warning")
    assert sent is False
    assert len(responses.calls) == 0
