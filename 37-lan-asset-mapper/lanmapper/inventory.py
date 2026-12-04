"""
inventory.py
------------
Builds an enriched inventory (device + vendor + hostname) from a raw
ARP scan, and persists it to a local JSON file across runs so you can
track "new device joined the network" and "known device disappeared"
over time - useful for basic unauthorized-device detection on a home
or small office LAN.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .discovery import DiscoveredDevice
from .hostnames import resolve_hostname
from .vendor import lookup_vendor


@dataclass
class InventoryEntry:
    mac: str
    ip: str
    vendor: str = "Unknown vendor"
    hostname: Optional[str] = None
    first_seen: str = ""
    last_seen: str = ""


@dataclass
class InventoryDiff:
    new_devices: list[InventoryEntry] = field(default_factory=list)
    missing_devices: list[InventoryEntry] = field(default_factory=list)
    ip_changed: list[tuple[InventoryEntry, str]] = field(default_factory=list)  # (entry, old_ip)


def build_inventory(devices: list[DiscoveredDevice], resolve_dns: bool = True,
                     now: Optional[datetime] = None) -> dict[str, InventoryEntry]:
    """Enrich raw ARP results with vendor + hostname info, keyed by MAC."""
    now = now or datetime.now(timezone.utc)
    now_iso = now.isoformat()
    inventory: dict[str, InventoryEntry] = {}
    for device in devices:
        hostname = resolve_hostname(device.ip) if resolve_dns else None
        inventory[device.mac] = InventoryEntry(
            mac=device.mac,
            ip=device.ip,
            vendor=lookup_vendor(device.mac),
            hostname=hostname,
            first_seen=now_iso,
            last_seen=now_iso,
        )
    return inventory


def load_inventory(path: str) -> dict[str, InventoryEntry]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return {mac: InventoryEntry(**data) for mac, data in raw.items()}


def save_inventory(path: str, inventory: dict[str, InventoryEntry]) -> None:
    raw = {mac: asdict(entry) for mac, entry in inventory.items()}
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(raw, f, indent=2, sort_keys=True)
    os.replace(tmp_path, path)


def merge_inventory(previous: dict[str, InventoryEntry], current: dict[str, InventoryEntry]) -> dict[str, InventoryEntry]:
    """Merge a fresh scan into the historical inventory: devices seen
    again get their last_seen updated and keep their original
    first_seen; brand-new devices are added as-is; devices not seen
    this scan are kept (with their old last_seen) so merge_inventory +
    diff_inventory can report them as 'missing'."""
    merged = dict(previous)
    for mac, entry in current.items():
        if mac in merged:
            merged[mac].ip = entry.ip
            merged[mac].vendor = entry.vendor
            merged[mac].hostname = entry.hostname or merged[mac].hostname
            merged[mac].last_seen = entry.last_seen
        else:
            merged[mac] = entry
    return merged


def diff_inventory(previous: dict[str, InventoryEntry], current: dict[str, InventoryEntry]) -> InventoryDiff:
    diff = InventoryDiff()
    prev_macs = set(previous.keys())
    curr_macs = set(current.keys())

    for mac in curr_macs - prev_macs:
        diff.new_devices.append(current[mac])

    for mac in prev_macs - curr_macs:
        diff.missing_devices.append(previous[mac])

    for mac in prev_macs & curr_macs:
        if previous[mac].ip != current[mac].ip:
            diff.ip_changed.append((current[mac], previous[mac].ip))

    return diff
