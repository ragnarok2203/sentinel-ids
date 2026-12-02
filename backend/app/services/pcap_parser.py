"""Pure-Python PCAP / PCAPNG parser that extracts 28-feature CICIDS2017 bidirectional flows."""

from __future__ import annotations

import ipaddress
import statistics
import struct
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from app.ml.dataset import FEATURE_COLUMNS


@dataclass
class _FlowAccumulator:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    start_us: float
    last_us: float
    fwd_sizes: list[int] = field(default_factory=list)
    bwd_sizes: list[int] = field(default_factory=list)
    fwd_hdr_bytes: int = 0
    timestamps_us: list[float] = field(default_factory=list)
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0
    urg_count: int = 0
    init_win_fwd: int = 0
    init_win_bwd: int = 0
    seen_fwd_win: bool = False
    seen_bwd_win: bool = False


def _iter_pcap_packets(raw: bytes) -> tuple[int, list[tuple[float, bytes]]]:
    if len(raw) < 24:
        raise ValueError("File too small to be a valid PCAP capture")

    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, ts_scale = "<", 1.0
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, ts_scale = ">", 1.0
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, ts_scale = "<", 0.001
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, ts_scale = ">", 0.001
    else:
        raise ValueError("Unsupported PCAP magic header")

    _ver_maj, _ver_min, _tz, _sigfigs, _snaplen, linktype = struct.unpack(f"{endian}HHIIII", raw[4:24])
    offset = 24
    packets: list[tuple[float, bytes]] = []
    while offset + 16 <= len(raw):
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16
        if incl_len <= 0 or offset + incl_len > len(raw):
            break
        pkt_bytes = raw[offset : offset + incl_len]
        offset += incl_len
        ts_us = ts_sec * 1_000_000.0 + ts_sub * ts_scale
        packets.append((ts_us, pkt_bytes))
    return linktype, packets


def _iter_pcapng_packets(raw: bytes) -> tuple[int, list[tuple[float, bytes]]]:
    if len(raw) < 28:
        raise ValueError("File too small to be a valid PCAPNG capture")
    # Check endianness via byte-order magic at offset 8 inside SHB
    if raw[8:12] == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif raw[8:12] == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise ValueError("Unsupported PCAPNG byte-order magic")

    offset = 0
    linktype = 1
    packets: list[tuple[float, bytes]] = []
    while offset + 12 <= len(raw):
        block_type, block_len = struct.unpack(f"{endian}II", raw[offset : offset + 8])
        if block_len < 12 or offset + block_len > len(raw):
            break
        body = raw[offset + 8 : offset + block_len - 4]
        if block_type == 0x00000001 and len(body) >= 2:
            # Interface Description Block
            linktype = struct.unpack(f"{endian}H", body[:2])[0]
        elif block_type == 0x00000006 and len(body) >= 20:
            # Enhanced Packet Block
            _iface, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack(f"{endian}IIIII", body[:20])
            ts_us = float((ts_hi << 32) | ts_lo)
            pkt_bytes = body[20 : 20 + cap_len]
            packets.append((ts_us, pkt_bytes))
        offset += block_len
    return linktype, packets


def _extract_ipv4_offset(pkt: bytes, linktype: int) -> int | None:
    if linktype == 1:  # Ethernet II
        if len(pkt) < 14:
            return None
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        if ethertype == 0x8100 and len(pkt) >= 18:
            ethertype = struct.unpack("!H", pkt[16:18])[0]
            return 18 if ethertype == 0x0800 else None
        return 14 if ethertype == 0x0800 else None
    if linktype == 101:  # Raw IP
        return 0
    if linktype == 113 and len(pkt) >= 16:  # Linux SLL
        proto = struct.unpack("!H", pkt[14:16])[0]
        return 16 if proto == 0x0800 else None
    if linktype == 0 and len(pkt) >= 4:  # BSD/macOS loopback
        return 4
    return None


def parse_pcap_to_flows(raw: bytes, max_flows: int = 5000) -> tuple[pd.DataFrame, list[dict[str, Any]]]:
    """Parse .pcap or .pcapng bytes into canonical 28-feature DataFrame and flow metadata."""
    if raw[:4] == b"\x0a\x0d\x0d\x0a":
        linktype, packets = _iter_pcapng_packets(raw)
    else:
        linktype, packets = _iter_pcap_packets(raw)

    flows: dict[tuple[str, int, str, int, str], _FlowAccumulator] = {}

    for ts_us, pkt in packets:
        ip_off = _extract_ipv4_offset(pkt, linktype)
        if ip_off is None or len(pkt) < ip_off + 20:
            continue
        ver_ihl = pkt[ip_off]
        if (ver_ihl >> 4) != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_off + ihl:
            continue

        total_len = struct.unpack("!H", pkt[ip_off + 2 : ip_off + 4])[0]
        ip_proto = pkt[ip_off + 9]
        src_ip = str(ipaddress.IPv4Address(pkt[ip_off + 12 : ip_off + 16]))
        dst_ip = str(ipaddress.IPv4Address(pkt[ip_off + 16 : ip_off + 20]))
        l4_off = ip_off + ihl

        if ip_proto == 6 and len(pkt) >= l4_off + 20:
            proto_name = "TCP"
            sport, dport, _seq, _ack, data_off_flags, win = struct.unpack(
                "!HHIIHH", pkt[l4_off : l4_off + 16]
            )
            tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
            flags = data_off_flags & 0x3F
            payload_len = max(0, min(total_len, len(pkt) - ip_off) - ihl - max(20, tcp_hdr_len))
            hdr_len = max(20, tcp_hdr_len)
        elif ip_proto == 17 and len(pkt) >= l4_off + 8:
            proto_name = "UDP"
            sport, dport, udp_len, _chk = struct.unpack("!HHHH", pkt[l4_off : l4_off + 8])
            flags = 0
            win = 0
            hdr_len = 8
            payload_len = max(0, udp_len - 8)
        else:
            continue

        fwd_key = (src_ip, sport, dst_ip, dport, proto_name)
        rev_key = (dst_ip, dport, src_ip, sport, proto_name)

        if fwd_key in flows:
            acc = flows[fwd_key]
            is_fwd = True
        elif rev_key in flows:
            acc = flows[rev_key]
            is_fwd = False
        else:
            if len(flows) >= max_flows:
                continue
            acc = _FlowAccumulator(
                src_ip=src_ip,
                src_port=sport,
                dst_ip=dst_ip,
                dst_port=dport,
                protocol=proto_name,
                start_us=ts_us,
                last_us=ts_us,
            )
            flows[fwd_key] = acc
            is_fwd = True

        acc.last_us = max(acc.last_us, ts_us)
        acc.timestamps_us.append(ts_us)
        pkt_size = max(payload_len, len(pkt) - l4_off)
        if is_fwd:
            acc.fwd_sizes.append(pkt_size)
            acc.fwd_hdr_bytes += hdr_len
            if not acc.seen_fwd_win and proto_name == "TCP":
                acc.init_win_fwd = win
                acc.seen_fwd_win = True
        else:
            acc.bwd_sizes.append(pkt_size)
            if not acc.seen_bwd_win and proto_name == "TCP":
                acc.init_win_bwd = win
                acc.seen_bwd_win = True

        if proto_name == "TCP":
            if flags & 0x01:
                acc.fin_count += 1
            if flags & 0x02:
                acc.syn_count += 1
            if flags & 0x04:
                acc.rst_count += 1
            if flags & 0x08:
                acc.psh_count += 1
            if flags & 0x10:
                acc.ack_count += 1
            if flags & 0x20:
                acc.urg_count += 1

    if not flows:
        raise ValueError("No IPv4 TCP/UDP flows found in PCAP capture")

    rows: list[dict[str, float]] = []
    meta: list[dict[str, Any]] = []
    for acc in flows.values():
        dur_us = max(100.0, acc.last_us - acc.start_us)
        dur_sec = max(dur_us / 1_000_000.0, 0.0005)
        fwd_cnt = len(acc.fwd_sizes)
        bwd_cnt = len(acc.bwd_sizes)
        all_sizes = acc.fwd_sizes + acc.bwd_sizes
        tot_pkts = max(1, fwd_cnt + bwd_cnt)
        tot_fwd_bytes = float(sum(acc.fwd_sizes))
        tot_bwd_bytes = float(sum(acc.bwd_sizes))
        tot_bytes = tot_fwd_bytes + tot_bwd_bytes

        ts_sorted = sorted(acc.timestamps_us)
        iats = [ts_sorted[i] - ts_sorted[i - 1] for i in range(1, len(ts_sorted))]
        iat_mean = float(statistics.fmean(iats)) if iats else dur_us

        bwd_mean = float(statistics.fmean(acc.bwd_sizes)) if acc.bwd_sizes else 0.0
        bwd_min = float(min(acc.bwd_sizes)) if acc.bwd_sizes else 0.0
        bwd_std = float(statistics.pstdev(acc.bwd_sizes)) if len(acc.bwd_sizes) > 1 else 0.0
        all_std = float(statistics.pstdev(all_sizes)) if len(all_sizes) > 1 else 0.0

        row = {
            "Destination Port": float(acc.dst_port),
            "Flow Duration": float(dur_us),
            "Total Fwd Packets": float(fwd_cnt),
            "Total Backward Packets": float(bwd_cnt),
            "Total Length of Fwd Packets": tot_fwd_bytes,
            "Total Length of Bwd Packets": tot_bwd_bytes,
            "Fwd Packet Length Max": float(max(acc.fwd_sizes)) if acc.fwd_sizes else 0.0,
            "Fwd Packet Length Mean": float(statistics.fmean(acc.fwd_sizes)) if acc.fwd_sizes else 0.0,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytes/s": tot_bytes / dur_sec,
            "Flow Packets/s": tot_pkts / dur_sec,
            "Flow IAT Mean": iat_mean,
            "Fwd Header Length": float(acc.fwd_hdr_bytes),
            "Fwd Packets/s": fwd_cnt / dur_sec,
            "Bwd Packets/s": bwd_cnt / dur_sec,
            "Packet Length Std": all_std,
            "Average Packet Size": tot_bytes / tot_pkts,
            "Avg Bwd Segment Size": bwd_mean,
            "FIN Flag Count": float(acc.fin_count),
            "SYN Flag Count": float(acc.syn_count),
            "RST Flag Count": float(acc.rst_count),
            "PSH Flag Count": float(acc.psh_count),
            "ACK Flag Count": float(acc.ack_count),
            "URG Flag Count": float(acc.urg_count),
            "Init_Win_bytes_forward": float(acc.init_win_fwd),
            "Init_Win_bytes_backward": float(acc.init_win_bwd),
        }
        rows.append(row)
        meta.append(
            {
                "src_ip": acc.src_ip,
                "src_port": acc.src_port,
                "dst_ip": acc.dst_ip,
                "dst_port": acc.dst_port,
                "protocol": acc.protocol,
                "packets": tot_pkts,
                "bytes": int(tot_bytes),
            }
        )

    df = pd.DataFrame(rows, columns=FEATURE_COLUMNS).fillna(0.0)
    return df, meta
