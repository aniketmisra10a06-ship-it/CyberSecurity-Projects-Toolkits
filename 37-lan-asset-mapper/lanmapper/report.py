"""
report.py
---------
Renders the inventory and any diff from the previous scan as console
output, JSON, or a styled HTML report.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from .inventory import InventoryDiff, InventoryEntry


def to_report_dict(inventory: dict[str, InventoryEntry], diff: InventoryDiff) -> dict[str, Any]:
    return {
        "tool": "lan-asset-mapper",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "device_count": len(inventory),
        "new_device_count": len(diff.new_devices),
        "missing_device_count": len(diff.missing_devices),
        "devices": sorted(
            [vars(e) for e in inventory.values()],
            key=lambda d: tuple(int(o) for o in d["ip"].split(".")),
        ),
        "new_devices": [vars(e) for e in diff.new_devices],
        "missing_devices": [vars(e) for e in diff.missing_devices],
        "ip_changes": [
            {"mac": entry.mac, "new_ip": entry.ip, "old_ip": old_ip}
            for entry, old_ip in diff.ip_changed
        ],
    }


def print_console(inventory: dict[str, InventoryEntry], diff: InventoryDiff) -> None:
    print(f"\n=== LAN Asset Inventory ===")
    print(f"{len(inventory)} device(s) currently on the network:\n")
    for entry in sorted(inventory.values(), key=lambda e: tuple(int(o) for o in e.ip.split("."))):
        host = entry.hostname or "-"
        print(f"  {entry.ip:<15}  {entry.mac}  {entry.vendor:<35}  {host}")

    if diff.new_devices:
        print(f"\n⚠️  {len(diff.new_devices)} NEW device(s) since last scan:")
        for e in diff.new_devices:
            print(f"    {e.ip:<15}  {e.mac}  {e.vendor}")

    if diff.missing_devices:
        print(f"\nℹ️  {len(diff.missing_devices)} device(s) seen before but not in this scan:")
        for e in diff.missing_devices:
            print(f"    {e.ip:<15}  {e.mac}  {e.vendor} (last seen {e.last_seen})")

    if diff.ip_changed:
        print(f"\nℹ️  {len(diff.ip_changed)} device(s) changed IP address:")
        for e, old_ip in diff.ip_changed:
            print(f"    {e.mac}  {old_ip} -> {e.ip}")


def write_json(inventory: dict[str, InventoryEntry], diff: InventoryDiff, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_report_dict(inventory, diff), f, indent=2)


def write_html(inventory: dict[str, InventoryEntry], diff: InventoryDiff, path: str) -> None:
    data = to_report_dict(inventory, diff)
    new_macs = {e.mac for e in diff.new_devices}
    rows = []
    for d in data["devices"]:
        is_new = d["mac"] in new_macs
        row_style = ' style="outline: 2px solid #d29922;"' if is_new else ""
        badge = '<span class="badge">NEW</span>' if is_new else ""
        rows.append(f"""
        <tr{row_style}>
          <td>{html.escape(d['ip'])}</td>
          <td><code>{html.escape(d['mac'])}</code></td>
          <td>{html.escape(d['vendor'])}</td>
          <td>{html.escape(d['hostname'] or '-')}</td>
          <td>{badge}</td>
        </tr>""")

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>LAN Asset Inventory</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background:#0b0f14; color:#e6edf3; }}
  h1 {{ font-size: 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border: 1px solid #30363d; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #161b22; }}
  tr:nth-child(even) {{ background: #10151c; }}
  .badge {{ background:#d29922; color:#0b0f14; font-weight:600; padding:0.1rem 0.4rem; border-radius:4px; font-size:0.8rem; }}
  code {{ color: #79c0ff; }}
</style>
</head>
<body>
  <h1>LAN Asset Inventory</h1>
  <p><strong>Generated:</strong> {html.escape(data['generated_at'])}<br>
     <strong>Devices:</strong> {data['device_count']}<br>
     <strong>New since last scan:</strong> {data['new_device_count']}<br>
     <strong>Missing since last scan:</strong> {data['missing_device_count']}</p>
  <table>
    <thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th></th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="5">No devices found.</td></tr>'}</tbody>
  </table>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
