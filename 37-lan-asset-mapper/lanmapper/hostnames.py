"""
hostnames.py
------------
Best-effort reverse DNS / NetBIOS-style hostname lookup for discovered
IPs, using only the standard library's socket module (no NetBIOS/mDNS
dependency required). Returns None if nothing resolves within the
timeout - this is expected for many consumer devices.
"""

from __future__ import annotations

import socket
from typing import Optional


def resolve_hostname(ip: str, timeout: float = 1.0) -> Optional[str]:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        name, _aliases, _addrs = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)
