import responses

from zapautomate.zap_client import ZapClient, ZapConfig


@responses.activate
def test_version():
    responses.add(
        responses.GET,
        "http://127.0.0.1:8080/JSON/core/view/version/",
        json={"version": "2.14.0"},
        status=200,
    )
    client = ZapClient(ZapConfig())
    assert client.version() == "2.14.0"


@responses.activate
def test_ping_true():
    responses.add(
        responses.GET,
        "http://127.0.0.1:8080/JSON/core/view/version/",
        json={"version": "2.14.0"},
        status=200,
    )
    client = ZapClient(ZapConfig())
    assert client.ping() is True


@responses.activate
def test_start_spider_returns_scan_id():
    responses.add(
        responses.GET,
        "http://127.0.0.1:8080/JSON/spider/action/scan/",
        json={"scan": "1"},
        status=200,
    )
    client = ZapClient(ZapConfig())
    scan_id = client.start_spider("http://example.test")
    assert scan_id == "1"


@responses.activate
def test_spider_status_parses_int():
    responses.add(
        responses.GET,
        "http://127.0.0.1:8080/JSON/spider/view/status/",
        json={"status": "100"},
        status=200,
    )
    client = ZapClient(ZapConfig())
    assert client.spider_status("1") == 100


@responses.activate
def test_alerts_returns_list():
    responses.add(
        responses.GET,
        "http://127.0.0.1:8080/JSON/core/view/alerts/",
        json={"alerts": [{"risk": "High", "name": "SQL Injection"}]},
        status=200,
    )
    client = ZapClient(ZapConfig())
    alerts = client.alerts(base_url="http://example.test")
    assert len(alerts) == 1
    assert alerts[0]["risk"] == "High"
