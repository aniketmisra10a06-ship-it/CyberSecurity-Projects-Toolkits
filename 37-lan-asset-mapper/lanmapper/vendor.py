"""
vendor.py
---------
Best-effort vendor identification from a MAC address's OUI (the first
3 bytes, which IEEE assigns to manufacturers). Tries Scapy's bundled
manufacturer database first (which is reasonably current), then falls
back to a small, hand-curated table of common consumer/enterprise
network-device vendors for environments where Scapy's manuf DB file
isn't available or doesn't recognize the OUI.
"""

from __future__ import annotations

# A small, illustrative fallback table - not exhaustive. Extend this (or
# rely on Scapy's bundled database) for broader coverage.
FALLBACK_OUI_TABLE = {
    "00:1A:2B": "Cisco Systems",
    "00:50:56": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "00:0C:29": "VMware",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "FC:FB:FB": "Ubiquiti Networks",
    "24:A4:3C": "Ubiquiti Networks",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:17:88": "Philips Hue",
    "EC:B5:FA": "Apple",
}


def is_locally_administered(mac: str) -> bool:
    """
    The second-least-significant bit of the first octet marks a
    "locally administered" address (common for VMs, containers,
    randomized-MAC devices, and virtual interfaces) rather than one
    assigned by IEEE to a real manufacturer - vendor lookup for these
    will never succeed.
    """
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0b00000010)
    except (ValueError, IndexError):
        return False


def lookup_vendor(mac: str) -> str:
    """Return a best-effort vendor name for a MAC address, or a
    descriptive placeholder if none is known."""
    if is_locally_administered(mac):
        return "Locally administered / randomized (no vendor)"

    oui = ":".join(mac.split(":")[:3]).upper()

    try:
        from scapy.all import conf
        name = conf.manufdb._get_manuf(mac)
        if name and name != mac:
            return name
    except Exception:
        pass

    return FALLBACK_OUI_TABLE.get(oui, "Unknown vendor")
