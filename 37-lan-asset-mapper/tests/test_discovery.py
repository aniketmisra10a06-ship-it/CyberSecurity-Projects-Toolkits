from lanmapper.discovery import arp_scan


def test_arp_scan_against_loopback_runs_without_error():
    """
    Doesn't assert specific devices are found (that depends on the host's
    real network and privileges) - just confirms arp_scan() runs cleanly
    end-to-end against a tiny, safe range without raising, which is the
    part we can reliably test in any environment with scapy installed.
    """
    devices = arp_scan("127.0.0.1/32", timeout=0.5, retry=0)
    assert isinstance(devices, list)
