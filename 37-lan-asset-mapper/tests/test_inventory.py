import os
from datetime import datetime, timezone
from unittest.mock import patch

from lanmapper.discovery import DiscoveredDevice
from lanmapper.inventory import (
    build_inventory,
    diff_inventory,
    load_inventory,
    merge_inventory,
    save_inventory,
)


def test_build_inventory_skips_dns_when_disabled():
    devices = [DiscoveredDevice(ip="192.168.1.10", mac="B8:27:EB:11:22:33")]
    inv = build_inventory(devices, resolve_dns=False)
    assert "B8:27:EB:11:22:33" in inv
    entry = inv["B8:27:EB:11:22:33"]
    assert entry.ip == "192.168.1.10"
    assert entry.hostname is None
    assert entry.first_seen == entry.last_seen


@patch("lanmapper.inventory.resolve_hostname", return_value="myhost.local")
def test_build_inventory_includes_dns_when_enabled(mock_resolve):
    devices = [DiscoveredDevice(ip="192.168.1.10", mac="B8:27:EB:11:22:33")]
    inv = build_inventory(devices, resolve_dns=True)
    assert inv["B8:27:EB:11:22:33"].hostname == "myhost.local"


def test_save_and_load_inventory_roundtrip(tmp_path):
    devices = [DiscoveredDevice(ip="192.168.1.10", mac="B8:27:EB:11:22:33")]
    inv = build_inventory(devices, resolve_dns=False)
    path = str(tmp_path / "inv.json")
    save_inventory(path, inv)

    loaded = load_inventory(path)
    assert "B8:27:EB:11:22:33" in loaded
    assert loaded["B8:27:EB:11:22:33"].ip == "192.168.1.10"


def test_load_inventory_missing_file_returns_empty():
    assert load_inventory("/nonexistent/path/inv.json") == {}


def test_diff_inventory_detects_new_device():
    now = datetime.now(timezone.utc)
    previous = build_inventory([], resolve_dns=False, now=now)
    current = build_inventory(
        [DiscoveredDevice(ip="192.168.1.20", mac="AA:BB:CC:DD:EE:FF")],
        resolve_dns=False, now=now,
    )
    diff = diff_inventory(previous, current)
    assert len(diff.new_devices) == 1
    assert diff.new_devices[0].mac == "AA:BB:CC:DD:EE:FF"


def test_diff_inventory_detects_missing_device():
    now = datetime.now(timezone.utc)
    previous = build_inventory(
        [DiscoveredDevice(ip="192.168.1.20", mac="AA:BB:CC:DD:EE:FF")],
        resolve_dns=False, now=now,
    )
    current = build_inventory([], resolve_dns=False, now=now)
    diff = diff_inventory(previous, current)
    assert len(diff.missing_devices) == 1


def test_diff_inventory_detects_ip_change():
    now = datetime.now(timezone.utc)
    previous = build_inventory(
        [DiscoveredDevice(ip="192.168.1.20", mac="AA:BB:CC:DD:EE:FF")],
        resolve_dns=False, now=now,
    )
    current = build_inventory(
        [DiscoveredDevice(ip="192.168.1.99", mac="AA:BB:CC:DD:EE:FF")],
        resolve_dns=False, now=now,
    )
    diff = diff_inventory(previous, current)
    assert len(diff.ip_changed) == 1
    entry, old_ip = diff.ip_changed[0]
    assert old_ip == "192.168.1.20"
    assert entry.ip == "192.168.1.99"


def test_merge_inventory_preserves_first_seen():
    from lanmapper.inventory import InventoryEntry
    previous = {"AA:BB:CC:DD:EE:FF": InventoryEntry(
        mac="AA:BB:CC:DD:EE:FF", ip="192.168.1.20", vendor="Test",
        first_seen="2023-01-01T00:00:00+00:00", last_seen="2023-01-01T00:00:00+00:00",
    )}
    current = build_inventory(
        [DiscoveredDevice(ip="192.168.1.20", mac="AA:BB:CC:DD:EE:FF")],
        resolve_dns=False,
    )
    merged = merge_inventory(previous, current)
    assert merged["AA:BB:CC:DD:EE:FF"].first_seen == "2023-01-01T00:00:00+00:00"
    assert merged["AA:BB:CC:DD:EE:FF"].last_seen != "2023-01-01T00:00:00+00:00"
