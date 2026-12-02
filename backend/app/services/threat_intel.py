"""Offline IP threat intelligence, ASN/GeoIP attribution, and reputation scoring."""

from __future__ import annotations

import ipaddress
from typing import Any

KNOWN_THREAT_PREFIXES: dict[str, dict[str, Any]] = {
    "45.155.205.": {"country": "NL", "asn": "AS209605", "org": "HostBrr Bulletproof Transit", "risk": 92, "tag": "DDoS Botnet Source"},
    "185.220.101.": {"country": "DE", "asn": "AS205100", "org": "F3 Netze Tor Exit Relay", "risk": 84, "tag": "Tor Exit Node"},
    "103.82.19.": {"country": "SG", "asn": "AS136787", "org": "CloudHost APAC", "risk": 76, "tag": "Credential BruteForcer"},
    "198.51.100.": {"country": "US", "asn": "AS64512", "org": "TEST-NET-2 Exfil Relay", "risk": 88, "tag": "Covert Exfil C2"},
    "91.132.147.": {"country": "FR", "asn": "AS49981", "org": "WorldStream Scanner", "risk": 79, "tag": "Automated Recon Scanner"},
}


def enrich_ip(ip: str) -> dict[str, Any]:
    """Return GeoIP, ASN, and threat reputation metadata for an IPv4/IPv6 address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "scope": "UNKNOWN", "country": "--", "asn": "N/A", "org": "Invalid IP", "risk": 0, "tag": "Unknown"}

    if addr.is_private or addr.is_loopback:
        return {
            "ip": ip,
            "scope": "INTERNAL",
            "country": "LAN",
            "asn": "RFC1918",
            "org": "Enterprise Internal Segment",
            "risk": 5,
            "tag": "Internal Host",
        }

    for prefix, info in KNOWN_THREAT_PREFIXES.items():
        if ip.startswith(prefix):
            return {"ip": ip, "scope": "EXTERNAL", **info}

    # Deterministic fallback geo/ASN for arbitrary public IPs
    first_octet = int(str(addr).split(".")[0]) if addr.version == 4 else 100
    regions = [("US", "AS15169", "Public Cloud Edge"), ("GB", "AS2856", "EU Transit"), ("JP", "AS2516", "APAC ISP"), ("CA", "AS577", "North America Carrier")]
    country, asn, org = regions[first_octet % len(regions)]
    return {
        "ip": ip,
        "scope": "EXTERNAL",
        "country": country,
        "asn": asn,
        "org": org,
        "risk": 42,
        "tag": "External Peer",
    }
