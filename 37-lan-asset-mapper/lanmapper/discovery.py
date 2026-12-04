"""
discovery.py
------------
ARP-based device discovery for your own local network segment, using
Scapy (https://scapy.net/). ARP requests are the same broadcast
mechanism every device on a LAN already uses just to find each other
(it's how your laptop finds its router); this module simply sends one
"who has this IP?" request per address in the range you specify and
records who answers.

Requires raw socket privileges (run as root / with CAP_NET_RAW on
Linux). Only run this against network segments you own or administer -
see README.md and SECURITY.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

try:
    from scapy.all import ARP, Ether, srp
    SCAPY_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only when scapy truly isn't installed
    SCAPY_AVAILABLE = False


class DiscoveryError(RuntimeError):
    pass


@dataclass
class DiscoveredDevice:
    ip: str
    mac: str


def arp_scan(cidr: str, timeout: float = 3.0, iface: Optional[str] = None,
             retry: int = 1) -> list[DiscoveredDevice]:
    """
    Send ARP "who-has" requests for every address in `cidr` and return
    the devices that answered. Requires root/raw-socket privileges.

    `cidr` can be a single IP or a network range, e.g. "192.168.1.0/24".
    Scapy accepts this directly as the ARP `pdst` field and expands it
    internally into one request per address.
    """
    if not SCAPY_AVAILABLE:
        raise DiscoveryError(
            "scapy is not installed. Install it with `pip install scapy` "
            "(see requirements.txt)."
        )

    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    kwargs = {"timeout": timeout, "verbose": 0, "retry": retry}
    if iface:
        kwargs["iface"] = iface

    try:
        answered, _unanswered = srp(request, **kwargs)
    except PermissionError as exc:
        raise DiscoveryError(
            "Permission denied sending raw packets. Run this tool as root "
            "(or grant the Python interpreter CAP_NET_RAW/CAP_NET_ADMIN on Linux)."
        ) from exc
    except OSError as exc:
        raise DiscoveryError(f"Network error while scanning: {exc}") from exc

    devices = [DiscoveredDevice(ip=received.psrc, mac=received.hwsrc) for _sent, received in answered]
    devices.sort(key=lambda d: tuple(int(o) for o in d.ip.split(".")))
    return devices
