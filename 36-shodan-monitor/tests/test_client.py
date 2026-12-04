import pytest
import responses

from shodanmonitor.client import (
    ShodanApiError,
    ShodanClient,
    ShodanConfig,
    resolve_target,
    snapshot_from_shodan_response,
)

SAMPLE_HOST_RESPONSE = {
    "ip_str": "203.0.113.10",
    "ports": [22, 80],
    "hostnames": ["example.test"],
    "org": "Example Org",
    "last_update": "2023-10-10T12:00:00",
    "vulns": {"CVE-2021-1234": {}},
    "data": [
        {"port": 22, "product": "OpenSSH"},
        {"port": 80, "product": "nginx"},
    ],
}


@responses.activate
def test_host_info_success():
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/203.0.113.10",
        json=SAMPLE_HOST_RESPONSE,
        status=200,
    )
    client = ShodanClient(ShodanConfig(api_key="testkey"))
    data = client.host_info("203.0.113.10")
    assert data["ports"] == [22, 80]


@responses.activate
def test_host_info_404_raises():
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/203.0.113.99",
        json={"error": "No information available"},
        status=404,
    )
    client = ShodanClient(ShodanConfig(api_key="testkey"))
    with pytest.raises(ShodanApiError):
        client.host_info("203.0.113.99")


def test_resolve_target_passes_through_ip():
    assert resolve_target("192.168.1.1") == "192.168.1.1"


def test_snapshot_from_shodan_response_extracts_products():
    snap = snapshot_from_shodan_response("example.test", "203.0.113.10", SAMPLE_HOST_RESPONSE)
    assert snap.ports == [22, 80]
    assert snap.products[22] == "OpenSSH"
    assert snap.products[80] == "nginx"
    assert "CVE-2021-1234" in snap.vulns
    assert snap.org == "Example Org"
