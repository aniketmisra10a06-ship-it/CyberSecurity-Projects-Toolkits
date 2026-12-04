"""
diff.py
-------
Compares a previous HostSnapshot (from local state) against a current
one (freshly fetched from Shodan) and produces a list of human-readable
Change records: newly opened ports, closed ports, new/changed detected
products, and new CVEs Shodan associates with the host.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .client import HostSnapshot


@dataclass
class Change:
    kind: str       # "new_port" | "closed_port" | "product_change" | "new_vuln" | "new_target"
    severity: str   # "info" | "warning" | "critical"
    summary: str


def diff_snapshots(previous: Optional[HostSnapshot], current: HostSnapshot) -> list[Change]:
    changes: list[Change] = []

    if previous is None:
        changes.append(Change(
            kind="new_target", severity="info",
            summary=f"First time monitoring {current.target} ({current.ip}): "
                     f"{len(current.ports)} open port(s), {len(current.vulns)} known CVE(s).",
        ))
        return changes

    prev_ports = set(previous.ports)
    curr_ports = set(current.ports)

    for port in sorted(curr_ports - prev_ports):
        product = current.products.get(port, "unknown service")
        changes.append(Change(
            kind="new_port", severity="warning",
            summary=f"{current.target} ({current.ip}): NEW open port {port}/tcp ({product})",
        ))

    for port in sorted(prev_ports - curr_ports):
        changes.append(Change(
            kind="closed_port", severity="info",
            summary=f"{current.target} ({current.ip}): port {port} is no longer open (was previously detected)",
        ))

    for port in sorted(prev_ports & curr_ports):
        prev_product = previous.products.get(port)
        curr_product = current.products.get(port)
        if prev_product and curr_product and prev_product != curr_product:
            changes.append(Change(
                kind="product_change", severity="info",
                summary=f"{current.target} ({current.ip}): service on port {port} changed "
                         f"from '{prev_product}' to '{curr_product}'",
            ))

    new_vulns = set(current.vulns) - set(previous.vulns)
    for cve in sorted(new_vulns):
        changes.append(Change(
            kind="new_vuln", severity="critical",
            summary=f"{current.target} ({current.ip}): Shodan now associates {cve} with this host",
        ))

    return changes
