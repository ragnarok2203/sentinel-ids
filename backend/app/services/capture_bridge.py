"""Host network interface discovery & live packet capture capability probe."""

from __future__ import annotations

import platform
import socket
from dataclasses import dataclass
from typing import Any


@dataclass
class CaptureStatus:
    mode: str = "hybrid-simulator"  # hybrid-simulator | live-nic
    interface: str = "auto"
    raw_socket_capable: bool = False
    scapy_available: bool = False
    platform_name: str = platform.system()
    detail: str = ""
    interfaces: list[str] | None = None


def probe_capture_capabilities(preferred_iface: str = "eth0") -> dict[str, Any]:
    """Detect available host NICs and raw packet capture privileges safely."""
    interfaces: list[str] = []
    if hasattr(socket, "if_nameindex"):
        try:
            interfaces = [name for _idx, name in socket.if_nameindex()]
        except Exception:
            interfaces = []
    if not interfaces:
        try:
            hostname = socket.gethostname()
            interfaces = [f"{hostname} (local)"]
        except Exception:
            interfaces = ["lo"]

    scapy_ok = False
    try:
        import scapy.all  # type: ignore  # noqa: F401
        scapy_ok = True
    except Exception:
        scapy_ok = False

    raw_ok = False
    detail = "Running in Hybrid Simulation + eve.json Tail mode"
    try:
        if platform.system() == "Linux":
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            s.close()
            raw_ok = True
            detail = "AF_PACKET raw capture available"
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.close()
            raw_ok = True
            detail = "Windows raw socket available (Npcap recommended for full L2 promiscuous capture)"
    except PermissionError:
        detail = "Unprivileged host context — using Hybrid Telemetry Simulator + Suricata eve.json tailer + PCAP upload"
    except Exception as exc:
        detail = f"Live raw capture unavailable ({type(exc).__name__}); using Hybrid Telemetry Simulator + eve.json tailer"

    return {
        "platform": platform.system(),
        "preferred_interface": preferred_iface if preferred_iface in interfaces else interfaces[0],
        "interfaces": interfaces[:16],
        "raw_socket_capable": raw_ok,
        "scapy_available": scapy_ok,
        "detail": detail,
    }
