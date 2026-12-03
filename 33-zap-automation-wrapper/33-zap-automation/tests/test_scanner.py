from unittest.mock import MagicMock

from zapautomate.scanner import run_baseline, run_full_scan


def _mock_client(alerts=None, summary=None):
    client = MagicMock()
    client.start_spider.return_value = "1"
    client.spider_status.return_value = 100
    client.passive_scan_records_to_scan.return_value = 0
    client.start_active_scan.return_value = "2"
    client.active_scan_status.return_value = 100
    client.alerts.return_value = alerts or []
    client.alerts_summary.return_value = summary or {}
    return client


def test_run_baseline_returns_outcome():
    client = _mock_client(alerts=[{"risk": "Medium", "name": "Missing header"}])
    outcome = run_baseline(client, "http://example.test", verbose=False)
    assert outcome.mode == "baseline"
    assert outcome.target == "http://example.test"
    assert len(outcome.alerts) == 1
    client.start_spider.assert_called_once_with("http://example.test")
    client.start_active_scan.assert_not_called()


def test_run_full_scan_calls_active_scan():
    client = _mock_client(alerts=[{"risk": "High", "name": "SQLi"}])
    outcome = run_full_scan(client, "http://example.test", verbose=False)
    assert outcome.mode == "full"
    client.start_active_scan.assert_called_once_with("http://example.test")
    assert len(outcome.alerts) == 1
