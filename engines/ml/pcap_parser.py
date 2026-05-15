"""
PCAP / PCAPng parser — no external dependencies required.

Parses libpcap (classic .pcap) and PCAPng (.pcapng) files into a list of
`PacketRecord` objects, then reassembles them into bidirectional `Flow` objects.

Optional scapy path: if scapy is installed and `use_scapy=True` is passed,
scapy is used for richer dissection (VLAN, tunnels, etc.).

Supported link types (classic PCAP)
-------------------------------------
  1   LINKTYPE_ETHERNET
  101 LINKTYPE_RAW       (raw IPv4/IPv6)
  113 LINKTYPE_LINUX_SLL (Linux cooked capture)

Supported network layers
------------------------
  IPv4, IPv6 → TCP, UDP
  Payload bytes are captured for application-layer analysis.

Usage
-----
    from engines.ml.pcap_parser import parse_pcap, flows_from_records

    records = parse_pcap("trace.pcap")
    flows   = flows_from_records(records)
    for f in flows:
        print(f.key, "pkts=", f.packet_count, "bytes=", f.byte_count)
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ── Packet record ──────────────────────────────────────────────────────────────

@dataclass
class PacketRecord:
    """One captured packet."""
    ts_sec:      int         # UNIX seconds
    ts_usec:     int         # microseconds part
    ts_ms:       float       # absolute timestamp in milliseconds (computed)
    orig_len:    int         # original frame length on wire
    captured:    int         # number of bytes captured
    link_type:   int         # PCAP link-layer type
    proto:       str         # "TCP" / "UDP" / "OTHER" / "UNKNOWN"
    src_ip:      str         = ""
    dst_ip:      str         = ""
    src_port:    int         = 0
    dst_port:    int         = 0
    ip_proto:    int         = 0   # 6=TCP, 17=UDP
    payload:     bytes       = b""
    payload_len: int         = 0


# ── Flow ──────────────────────────────────────────────────────────────────────

@dataclass
class Flow:
    """
    Bidirectional network flow (5-tuple keyed, direction-merged).

    key = (min(src_ip,dst_ip), max(...), min(sport,dport), max(...), ip_proto)
    """
    key:          Tuple
    src_ip:       str
    dst_ip:       str
    src_port:     int
    dst_port:     int
    ip_proto:     int
    proto:        str         # "TCP" / "UDP"

    packets:      List[PacketRecord] = field(default_factory=list)

    # Computed after all packets are added (call flow.compute())
    packet_count:    int   = 0
    byte_count:      int   = 0
    payload_bytes:   int   = 0
    duration_ms:     float = 0.0
    first_ts_ms:     float = 0.0
    last_ts_ms:      float = 0.0
    packet_sizes:    List[int]   = field(default_factory=list)
    iats_ms:         List[float] = field(default_factory=list)   # inter-arrival times
    mean_size:       float = 0.0
    std_size:        float = 0.0
    mean_iat_ms:     float = 0.0
    std_iat_ms:      float = 0.0

    def add(self, pkt: PacketRecord) -> None:
        self.packets.append(pkt)

    def compute(self) -> None:
        """Derive statistics from the packet list."""
        if not self.packets:
            return
        self.packets.sort(key=lambda p: p.ts_ms)
        self.packet_count  = len(self.packets)
        self.byte_count    = sum(p.orig_len for p in self.packets)
        self.payload_bytes = sum(p.payload_len for p in self.packets)
        self.first_ts_ms   = self.packets[0].ts_ms
        self.last_ts_ms    = self.packets[-1].ts_ms
        self.duration_ms   = self.last_ts_ms - self.first_ts_ms
        self.packet_sizes  = [p.orig_len for p in self.packets]

        ts_list = [p.ts_ms for p in self.packets]
        self.iats_ms = [
            ts_list[i] - ts_list[i - 1]
            for i in range(1, len(ts_list))
        ]
        if self.packet_sizes:
            n = len(self.packet_sizes)
            m = sum(self.packet_sizes) / n
            self.mean_size = m
            self.std_size  = (sum((s - m) ** 2 for s in self.packet_sizes) / n) ** 0.5
        if self.iats_ms:
            n = len(self.iats_ms)
            m = sum(self.iats_ms) / n
            self.mean_iat_ms = m
            self.std_iat_ms  = (sum((t - m) ** 2 for t in self.iats_ms) / n) ** 0.5

    def session_type_hint(self) -> str:
        """
        Heuristic guess at session type based on ports and packet patterns.
        Returns one of: voip_sip, voip_rtp, web_browse, video_stream,
                        file_transfer, iot_sensor, dns, unknown
        """
        ports = {self.src_port, self.dst_port}

        if ports & {5060, 5061}:
            return "voip_sip"
        if ports & {5004, 5005} and self.proto == "UDP":
            return "voip_rtp"
        if self.proto == "UDP" and self.mean_size < 250 and self.mean_iat_ms < 30:
            return "voip_rtp"      # small periodic UDP → likely RTP audio
        if ports & {80, 8080, 8000}:
            return "web_browse"
        if ports & {443, 8443}:
            return "web_browse"
        if ports & {1935, 8888} and self.mean_size > 800:
            return "video_stream"
        if ports & {554, 8554}:
            return "video_stream"
        if ports & {20, 21, 22, 990}:
            return "file_transfer"
        if ports & {1883, 8883, 5683}:
            return "iot_sensor"
        if ports & {53}:
            return "dns"
        if self.proto == "TCP" and self.mean_size > 1000:
            return "file_transfer"
        return "unknown"


# ── PCAP classic format parser ────────────────────────────────────────────────

_MAGIC_LE      = 0xA1B2C3D4
_MAGIC_BE      = 0xD4C3B2A1
_MAGIC_LE_NS   = 0xA1B23C4D   # nanosecond variant
_MAGIC_BE_NS   = 0x4D3CB2A1


def _read_exactly(fh, n: int) -> bytes:
    data = fh.read(n)
    if len(data) < n:
        raise EOFError(f"Expected {n} bytes, got {len(data)}")
    return data


def _parse_classic_pcap(fh) -> Tuple[int, List[PacketRecord]]:
    """
    Parse a classic libpcap file.
    fh must be at offset 0.
    Returns (link_type, records).
    """
    hdr = _read_exactly(fh, 24)
    magic = struct.unpack_from("<I", hdr)[0]

    if magic in (_MAGIC_LE, _MAGIC_LE_NS):
        endian, ns_mode = "<", magic == _MAGIC_LE_NS
    elif magic in (_MAGIC_BE, _MAGIC_BE_NS):
        endian, ns_mode = ">", magic == _MAGIC_BE_NS
    else:
        raise ValueError(f"Not a valid PCAP file (magic=0x{magic:08x})")

    # version_major(2) version_minor(2) thiszone(4) sigfigs(4) snaplen(4) network(4)
    _, _, _, _, _, link_type = struct.unpack_from(endian + "HHIIII", hdr)

    records: List[PacketRecord] = []
    rec_fmt = endian + "IIII"
    rec_size = struct.calcsize(rec_fmt)

    while True:
        raw = fh.read(rec_size)
        if not raw:
            break
        if len(raw) < rec_size:
            break
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(rec_fmt, raw)
        ts_usec = ts_frac // 1000 if ns_mode else ts_frac
        ts_ms   = ts_sec * 1000.0 + ts_usec / 1000.0

        pkt_data = fh.read(incl_len)
        if len(pkt_data) < incl_len:
            pkt_data += b"\x00" * (incl_len - len(pkt_data))

        rec = _dissect(pkt_data, link_type, ts_sec, ts_usec, ts_ms, orig_len)
        records.append(rec)

    return link_type, records


def _parse_pcapng(fh) -> Tuple[int, List[PacketRecord]]:
    """
    Parse a PCAPng file.
    Handles SHB, IDB, EPB.  Returns (link_type, records).
    """
    link_type   = 1   # default Ethernet
    iface_links: Dict[int, int] = {}   # interface_id → link_type
    records: List[PacketRecord] = []
    ts_resol  = 1_000_000   # default: 1 µs ticks

    while True:
        blk_hdr = fh.read(8)
        if len(blk_hdr) < 8:
            break
        blk_type, blk_len = struct.unpack_from("<II", blk_hdr)

        body_len = blk_len - 12   # type(4) + len(4) + trailing_len(4)
        body = fh.read(body_len)
        fh.read(4)   # trailing block total length

        if blk_type == 0x0A0D0D0A:   # SHB — section header block
            pass

        elif blk_type == 0x00000001:  # IDB — interface description
            if len(body) >= 4:
                lt = struct.unpack_from("<H", body)[0]
                iface_id = len(iface_links)
                iface_links[iface_id] = lt
                link_type = lt

        elif blk_type == 0x00000006:  # EPB — enhanced packet block
            if len(body) < 20:
                continue
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(
                "<IIIII", body
            )
            ts_raw = (ts_hi << 32) | ts_lo
            ts_us  = ts_raw * 1_000_000 // ts_resol
            ts_sec  = int(ts_us // 1_000_000)
            ts_usec = int(ts_us %  1_000_000)
            ts_ms   = ts_sec * 1000.0 + ts_usec / 1000.0
            pkt_data = body[20:20 + cap_len]
            lt = iface_links.get(iface_id, link_type)
            rec = _dissect(pkt_data, lt, ts_sec, ts_usec, ts_ms, orig_len)
            records.append(rec)

    return link_type, records


# ── Link-layer dissection ─────────────────────────────────────────────────────

def _dissect(data: bytes, link_type: int,
             ts_sec: int, ts_usec: int, ts_ms: float, orig_len: int
             ) -> PacketRecord:
    """Strip link-layer header, dissect IP + transport layers."""
    rec = PacketRecord(
        ts_sec    = ts_sec,
        ts_usec   = ts_usec,
        ts_ms     = ts_ms,
        orig_len  = orig_len,
        captured  = len(data),
        link_type = link_type,
        proto     = "UNKNOWN",
    )

    # Advance past link-layer header
    if link_type == 1:     # Ethernet
        if len(data) < 14:
            return rec
        etype = struct.unpack_from("!H", data, 12)[0]
        # Skip VLAN tags (0x8100, 0x88a8)
        offset = 14
        while etype in (0x8100, 0x88A8) and offset + 4 <= len(data):
            etype   = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
        if etype == 0x0800:
            _dissect_ipv4(data, offset, rec)
        elif etype == 0x86DD:
            _dissect_ipv6(data, offset, rec)
    elif link_type == 101: # Raw IP
        if data and (data[0] >> 4) == 4:
            _dissect_ipv4(data, 0, rec)
        elif data and (data[0] >> 4) == 6:
            _dissect_ipv6(data, 0, rec)
    elif link_type == 113: # Linux cooked (SLL)
        if len(data) < 16:
            return rec
        proto = struct.unpack_from("!H", data, 14)[0]
        if proto == 0x0800:
            _dissect_ipv4(data, 16, rec)
        elif proto == 0x86DD:
            _dissect_ipv6(data, 16, rec)

    return rec


def _dissect_ipv4(data: bytes, off: int, rec: PacketRecord) -> None:
    if off + 20 > len(data):
        return
    ihl        = (data[off] & 0x0F) * 4
    ip_proto   = data[off + 9]
    src_ip_raw = data[off + 12:off + 16]
    dst_ip_raw = data[off + 16:off + 20]
    rec.src_ip   = socket.inet_ntoa(src_ip_raw)
    rec.dst_ip   = socket.inet_ntoa(dst_ip_raw)
    rec.ip_proto = ip_proto
    _dissect_transport(data, off + ihl, ip_proto, rec)


def _dissect_ipv6(data: bytes, off: int, rec: PacketRecord) -> None:
    if off + 40 > len(data):
        return
    next_hdr     = data[off + 6]
    src_ip_raw   = data[off + 8:off + 24]
    dst_ip_raw   = data[off + 24:off + 40]
    try:
        rec.src_ip = socket.inet_ntop(socket.AF_INET6, src_ip_raw)
        rec.dst_ip = socket.inet_ntop(socket.AF_INET6, dst_ip_raw)
    except OSError:
        pass
    rec.ip_proto = next_hdr
    _dissect_transport(data, off + 40, next_hdr, rec)


def _dissect_transport(data: bytes, off: int, ip_proto: int,
                       rec: PacketRecord) -> None:
    if ip_proto == 6 and off + 20 <= len(data):   # TCP
        rec.src_port   = struct.unpack_from("!H", data, off)[0]
        rec.dst_port   = struct.unpack_from("!H", data, off + 2)[0]
        tcp_hdr_len    = ((data[off + 12] >> 4) & 0xF) * 4
        payload_off    = off + tcp_hdr_len
        rec.payload    = data[payload_off:]
        rec.payload_len= len(rec.payload)
        rec.proto      = "TCP"
    elif ip_proto == 17 and off + 8 <= len(data): # UDP
        rec.src_port   = struct.unpack_from("!H", data, off)[0]
        rec.dst_port   = struct.unpack_from("!H", data, off + 2)[0]
        rec.payload    = data[off + 8:]
        rec.payload_len= len(rec.payload)
        rec.proto      = "UDP"
    else:
        rec.proto = "OTHER"


# ── Flow assembly ──────────────────────────────────────────────────────────────

def flows_from_records(
    records: List[PacketRecord],
    timeout_ms: float = 60_000.0,   # new flow after gap of 60 s
    bidirectional: bool = True,
) -> List[Flow]:
    """
    Assemble individual PacketRecords into Flow objects.

    Parameters
    ----------
    records       : output of parse_pcap()
    timeout_ms    : idle gap (ms) after which a new flow is created
    bidirectional : merge both directions into one Flow

    Returns
    -------
    List of Flow (sorted by first_ts_ms ascending)
    """
    active: Dict[Tuple, Flow] = {}
    completed: List[Flow]     = []

    def _flow_key(p: PacketRecord) -> Tuple:
        if bidirectional:
            endpoints = tuple(sorted([
                (p.src_ip, p.src_port), (p.dst_ip, p.dst_port)
            ]))
            return (endpoints[0][0], endpoints[0][1],
                    endpoints[1][0], endpoints[1][1], p.ip_proto)
        return (p.src_ip, p.src_port, p.dst_ip, p.dst_port, p.ip_proto)

    for pkt in sorted(records, key=lambda p: p.ts_ms):
        if pkt.proto not in ("TCP", "UDP") or not pkt.src_ip:
            continue
        key = _flow_key(pkt)
        if key in active:
            flow = active[key]
            # Timeout check — start a new flow on long gap
            if pkt.ts_ms - flow.last_ts_ms > timeout_ms:
                flow.compute()
                completed.append(flow)
                del active[key]
            else:
                flow.add(pkt)
                flow.last_ts_ms = pkt.ts_ms
                continue
        # New flow
        flow = Flow(
            key        = key,
            src_ip     = pkt.src_ip,
            dst_ip     = pkt.dst_ip,
            src_port   = pkt.src_port,
            dst_port   = pkt.dst_port,
            ip_proto   = pkt.ip_proto,
            proto      = pkt.proto,
            first_ts_ms= pkt.ts_ms,
            last_ts_ms = pkt.ts_ms,
        )
        flow.add(pkt)
        active[key] = flow

    for flow in active.values():
        flow.compute()
        completed.append(flow)

    completed.sort(key=lambda f: f.first_ts_ms)
    return completed


# ── Public entry points ───────────────────────────────────────────────────────

def parse_pcap(path: str, use_scapy: bool = False) -> List[PacketRecord]:
    """
    Parse a PCAP or PCAPng file.

    Parameters
    ----------
    path      : path to .pcap or .pcapng file
    use_scapy : use scapy for dissection if available (richer but slower)

    Returns
    -------
    List of PacketRecord (unsorted)
    """
    if use_scapy:
        try:
            return _parse_with_scapy(path)
        except ImportError:
            pass   # fall through to native parser

    with open(path, "rb") as fh:
        magic_raw = fh.read(4)
        fh.seek(0)
        if len(magic_raw) < 4:
            return []
        magic = struct.unpack_from("<I", magic_raw)[0]
        if magic == 0x0A0D0D0A:   # PCAPng
            _, records = _parse_pcapng(fh)
        elif magic in (_MAGIC_LE, _MAGIC_BE, _MAGIC_LE_NS, _MAGIC_BE_NS):
            _, records = _parse_classic_pcap(fh)
        else:
            raise ValueError(
                f"Unrecognised file format (magic=0x{magic:08x}). "
                "Expected PCAP or PCAPng."
            )
    return records


def parse_pcap_to_flows(
    path: str,
    use_scapy: bool = False,
    timeout_ms: float = 60_000.0,
) -> List[Flow]:
    """Parse PCAP and reassemble into bidirectional flows."""
    records = parse_pcap(path, use_scapy=use_scapy)
    return flows_from_records(records, timeout_ms=timeout_ms)


# ── Optional scapy path ───────────────────────────────────────────────────────

def _parse_with_scapy(path: str) -> List[PacketRecord]:
    from scapy.utils  import rdpcap
    from scapy.layers.inet import IP, TCP, UDP

    pkts = rdpcap(path)
    records = []
    for pkt in pkts:
        ts_ms  = float(pkt.time) * 1000.0
        ts_sec = int(pkt.time)
        ts_usec= int((float(pkt.time) - ts_sec) * 1_000_000)
        rec = PacketRecord(
            ts_sec   = ts_sec,
            ts_usec  = ts_usec,
            ts_ms    = ts_ms,
            orig_len = len(pkt),
            captured = len(pkt),
            link_type= 1,
            proto    = "UNKNOWN",
        )
        if IP in pkt:
            ip  = pkt[IP]
            rec.src_ip   = ip.src
            rec.dst_ip   = ip.dst
            rec.ip_proto = ip.proto
            if TCP in pkt:
                tcp = pkt[TCP]
                rec.src_port   = tcp.sport
                rec.dst_port   = tcp.dport
                rec.payload    = bytes(tcp.payload)
                rec.payload_len= len(rec.payload)
                rec.proto      = "TCP"
            elif UDP in pkt:
                udp = pkt[UDP]
                rec.src_port   = udp.sport
                rec.dst_port   = udp.dport
                rec.payload    = bytes(udp.payload)
                rec.payload_len= len(rec.payload)
                rec.proto      = "UDP"
        records.append(rec)
    return records
