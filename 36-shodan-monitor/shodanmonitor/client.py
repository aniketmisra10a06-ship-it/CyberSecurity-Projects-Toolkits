"""
client.py
---------
A small, dependency-light client for Shodan's REST API
(https://developer.shodan.io/api). This module only reads data Shodan
has already collected through its own internet-wide scanning - it does
not scan anything itself. It is used here to let you monitor what
Shodan currently shows as exposed for IPs/hostnames *you* specify
(intended to be your own infrastructure).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Any, Optional

import requests

SHODAN_API_BASE = "https://api.shodan.io"


class ShodanApiError(RuntimeError):
    pass


@dataclass
class ShodanConfig:
    api_key: str
    timeout: float = 15.0


class ShodanClient:
    def __init__(self, config: ShodanConfig):
        self.config = config
        self.session = requests.Session()

    def host_info(self, ip: str) -> dict[str, Any]:
        """
        Fetch Shodan's current record for a single IP via
        GET /shodan/host/{ip}. Raises ShodanApiError on a 404 (no data
        for this IP yet) or other non-2xx response.
        """
        url = f"{SHODAN_API_BASE}/shodan/host/{ip}"
        resp = self.session.get(url, params={"key": self.config.api_key}, timeout=self.config.timeout)
        if resp.status_code == 404:
            raise ShodanApiError(f"No Shodan data found for {ip} (not indexed, or not yet scanned by Shodan).")
        if not resp.ok:
            raise ShodanApiError(f"Shodan API error for {ip}: HTTP {resp.status_code} - {resp.text[:200]}")
        return resp.json()

    def api_info(self) -> dict[str, Any]:
        """Check API key validity / remaining query credits via GET /api-info."""
        url = f"{SHODAN_API_BASE}/api-info"
        resp = self.session.get(url, params={"key": self.config.api_key}, timeout=self.config.timeout)
        if not resp.ok:
            raise ShodanApiError(f"Could not validate Shodan API key: HTTP {resp.status_code} - {resp.text[:200]}")
        return resp.json()


def resolve_target(target: str) -> str:
    """Resolve a hostname to an IP address; pass through if already an IP."""
    try:
        socket.inet_aton(target)
        return target
    except OSError:
        pass
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ShodanApiError(f"Could not resolve hostname '{target}': {exc}")


@dataclass
class HostSnapshot:
    target: str
    ip: str
    ports: list[int] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    products: dict[int, str] = field(default_factory=dict)   # port -> product/service name
    vulns: list[str] = field(default_factory=list)            # CVE ids Shodan associates with this host
    org: Optional[str] = None
    last_update: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "ip": self.ip,
            "ports": sorted(self.ports),
            "hostnames": sorted(self.hostnames),
            "products": {str(k): v for k, v in self.products.items()},
            "vulns": sorted(self.vulns),
            "org": self.org,
            "last_update": self.last_update,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HostSnapshot":
        return cls(
            target=data.get("target", ""),
            ip=data.get("ip", ""),
            ports=list(data.get("ports", [])),
            hostnames=list(data.get("hostnames", [])),
            products={int(k): v for k, v in data.get("products", {}).items()},
            vulns=list(data.get("vulns", [])),
            org=data.get("org"),
            last_update=data.get("last_update"),
        )


def snapshot_from_shodan_response(target: str, ip: str, data: dict[str, Any]) -> HostSnapshot:
    products: dict[int, str] = {}
    for service in data.get("data", []):
        port = service.get("port")
        product = service.get("product") or service.get("_shodan", {}).get("module") or "unknown"
        if port is not None:
            products[port] = product
    return HostSnapshot(
        target=target,
        ip=ip,
        ports=list(data.get("ports", [])),
        hostnames=list(data.get("hostnames", [])),
        products=products,
        vulns=list((data.get("vulns") or {}).keys()) if isinstance(data.get("vulns"), dict) else list(data.get("vulns") or []),
        org=data.get("org"),
        last_update=data.get("last_update"),
    )
