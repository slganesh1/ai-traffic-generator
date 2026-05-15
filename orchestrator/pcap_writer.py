"""
PCAP file writer — produces Wireshark-compatible .pcap files.

Format  : libpcap classic (magic 0xa1b2c3d4)
Linktype: LINKTYPE_RAW = 101  (raw IPv4/IPv6 — no Ethernet header)

Every call to ``capture()`` in ``orchestrator/capture.py`` triggers
``write_packet()`` here if a file is currently open.

Thread-safe — a single background writer thread serialises all records.

Public API
----------
    start_pcap(path)    → open a new .pcap file and start recording
    stop_pcap()         → flush + close the current file
    write_packet(proto, dst_ip, dst_port, raw_payload)
                        → write one packet record (called by capture.py)
    pcap_path()         → path of the currently open file, or None
"""

from __future__ import annotations

import ipaddress
import os
import queue
import random
import socket
import struct
import threading
import time
from typing import Optional


# ── libpcap constants ─────────────────────────────────────────────────────────

_PCAP_MAGIC      = 0xA1B2C3D4   # big-endian timestamps, microsecond precision
_PCAP_MAJOR      = 2
_PCAP_MINOR      = 4
_PCAP_SNAPLEN    = 65535
_LINKTYPE_RAW    = 101           # raw IPv4 (no Ethernet)

_PCAP_GLOBAL_HDR = struct.pack(
    "<IHHiIII",
    _PCAP_MAGIC,
    _PCAP_MAJOR,
    _PCAP_MINOR,
    0,              # GMT offset
    0,              # timestamp accuracy
    _PCAP_SNAPLEN,
    _LINKTYPE_RAW,
)

# IP protocol numbers
_IPPROTO_ICMP = 1
_IPPROTO_TCP  = 6
_IPPROTO_UDP  = 17

# ── Checksum helper ───────────────────────────────────────────────────────────

def _checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


# ── IP header builder ─────────────────────────────────────────────────────────

def _build_ip_header(
    src_ip: str,
    dst_ip: str,
    proto:  int,
    payload_len: int,
) -> bytes:
    """Build a 20-byte IPv4 header with correct checksum."""
    try:
        src = socket.inet_aton(src_ip)
        dst = socket.inet_aton(dst_ip)
    except OSError:
        src = b"\x7f\x00\x00\x01"
        dst = b"\x7f\x00\x00\x01"

    total_len = 20 + payload_len
    ihl_ver   = (4 << 4) | 5        # version=4, IHL=5 (20 bytes)
    hdr = struct.pack(
        ">BBHHHBBH4s4s",
        ihl_ver,
        0,          # DSCP/ECN
        total_len,
        random.randint(0, 0xFFFF),  # IP ID
        0,          # flags/frag offset
        64,         # TTL
        proto,
        0,          # checksum placeholder
        src,
        dst,
    )
    csum = _checksum(hdr)
    return hdr[:10] + struct.pack(">H", csum) + hdr[12:]


# ── UDP header builder ────────────────────────────────────────────────────────

def _build_udp(
    src_ip:   str,
    dst_ip:   str,
    src_port: int,
    dst_port: int,
    payload:  bytes,
) -> bytes:
    """Build UDP header + payload with pseudo-header checksum."""
    udp_len = 8 + len(payload)
    # Pseudo-header for checksum
    try:
        src = socket.inet_aton(src_ip)
        dst = socket.inet_aton(dst_ip)
    except OSError:
        src = b"\x7f\x00\x00\x01"
        dst = b"\x7f\x00\x00\x01"

    pseudo = struct.pack(">4s4sBBH", src, dst, 0, _IPPROTO_UDP, udp_len)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)
    csum_data = pseudo + udp_hdr + payload
    if len(csum_data) % 2:
        csum_data += b"\x00"
    csum = _checksum(csum_data)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, csum)
    return udp_hdr + payload


# ── TCP header builder ────────────────────────────────────────────────────────

def _build_tcp(
    src_ip:   str,
    dst_ip:   str,
    src_port: int,
    dst_port: int,
    payload:  bytes,
    seq:      int = 0,
    flags:    int = 0x18,   # PSH + ACK
) -> bytes:
    """Build TCP header + payload with pseudo-header checksum (no options)."""
    data_offset = 5 << 4   # 20 bytes, no options
    tcp_hdr = struct.pack(
        ">HHIIHHHH",
        src_port,
        dst_port,
        seq,
        0,              # ack number
        data_offset,
        flags,
        65535,          # window
        0,              # checksum placeholder
    ) + b"\x00\x00"    # urgent pointer

    try:
        src = socket.inet_aton(src_ip)
        dst = socket.inet_aton(dst_ip)
    except OSError:
        src = b"\x7f\x00\x00\x01"
        dst = b"\x7f\x00\x00\x01"

    seg_len = len(tcp_hdr) + len(payload)
    pseudo  = struct.pack(">4s4sBBH", src, dst, 0, _IPPROTO_TCP, seg_len)
    csum_data = pseudo + tcp_hdr + payload
    if len(csum_data) % 2:
        csum_data += b"\x00"
    csum = _checksum(csum_data)
    # Patch checksum at offset 16
    tcp_hdr = tcp_hdr[:16] + struct.pack(">H", csum) + tcp_hdr[18:]
    return tcp_hdr + payload


# ── PCAP record builder ───────────────────────────────────────────────────────

def _pcap_record(frame: bytes) -> bytes:
    """Wrap a raw IP frame as a libpcap packet record."""
    ts      = time.time()
    ts_sec  = int(ts)
    ts_usec = int((ts - ts_sec) * 1_000_000)
    cap_len = min(len(frame), _PCAP_SNAPLEN)
    return (
        struct.pack("<IIII", ts_sec, ts_usec, cap_len, len(frame))
        + frame[:cap_len]
    )


# ── Writer state ──────────────────────────────────────────────────────────────

_lock       = threading.Lock()
_file_path: Optional[str]  = None
_file_obj                  = None
_write_q: queue.Queue      = queue.Queue(maxsize=10_000)
_writer_thread: Optional[threading.Thread] = None
_src_ip     = "127.0.0.1"   # default source IP for synthesised frames


def _writer_loop():
    """Background thread: drain the queue and write records to file."""
    while True:
        item = _write_q.get()
        if item is None:
            break   # sentinel → stop
        with _lock:
            if _file_obj and not _file_obj.closed:
                try:
                    _file_obj.write(item)
                    _file_obj.flush()
                except OSError:
                    pass
        _write_q.task_done()


# ── Public API ────────────────────────────────────────────────────────────────

def start_pcap(path: str) -> None:
    """
    Open *path* for writing and start recording packets.

    If a capture is already running it is stopped first.
    """
    global _file_path, _file_obj, _writer_thread, _src_ip

    stop_pcap()

    # Resolve a plausible source IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        _src_ip = s.getsockname()[0]
        s.close()
    except OSError:
        _src_ip = "127.0.0.1"

    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    f = open(path, "wb")
    f.write(_PCAP_GLOBAL_HDR)
    f.flush()

    with _lock:
        _file_path = path
        _file_obj  = f

    _writer_thread = threading.Thread(
        target=_writer_loop, daemon=True, name="pcap-writer")
    _writer_thread.start()


def stop_pcap() -> Optional[str]:
    """
    Flush and close the current .pcap file.

    Returns the path of the file that was closed, or None.
    """
    global _file_path, _file_obj, _writer_thread

    if _writer_thread and _writer_thread.is_alive():
        _write_q.put(None)          # send stop sentinel
        _writer_thread.join(timeout=5.0)

    with _lock:
        path = _file_path
        if _file_obj and not _file_obj.closed:
            try:
                _file_obj.flush()
                _file_obj.close()
            except OSError:
                pass
        _file_path    = None
        _file_obj     = None
        _writer_thread = None

    return path


def pcap_path() -> Optional[str]:
    """Return the path of the currently open .pcap file, or None."""
    return _file_path


def write_packet(
    proto:    str,
    dst_ip:   str,
    dst_port: int,
    payload:  bytes,
    src_ip:   Optional[str] = None,
    src_port: Optional[int] = None,
) -> None:
    """
    Synthesise an IP frame and enqueue it for writing.

    *proto*    : protocol hint — "TCP", "UDP", "DNS", "HTTP", "HTTPS", etc.
                 TCP protos: HTTP, HTTPS, TLS, SIP, DIAMETER, GTP(control), LDAP, SMPP
                 UDP protos: DNS, RTP, GTP-U, QUIC, anything else
    *dst_ip*   : destination IP address string
    *dst_port* : destination port
    *payload*  : the raw protocol payload (after transport header)
    """
    if _file_obj is None:
        return   # no capture file open — fast path

    src = src_ip or _src_ip
    sport = src_port or random.randint(1024, 65535)

    # Decide transport protocol
    _TCP_PROTOS = frozenset({
        "HTTP", "HTTPS", "TLS", "SSL", "SIP", "DIAMETER",
        "S6A", "GX", "LDAP", "SMPP", "HTTP2", "H2", "GRPC",
        "WEBSOCKET", "WS", "PFCP", "NGAP", "TCP",
    })
    use_tcp = proto.upper() in _TCP_PROTOS

    if use_tcp:
        transport = _build_tcp(src, dst_ip, sport, dst_port, payload)
        ip_proto  = _IPPROTO_TCP
    else:
        transport = _build_udp(src, dst_ip, sport, dst_port, payload)
        ip_proto  = _IPPROTO_UDP

    ip_frame = _build_ip_header(src, dst_ip, ip_proto, len(transport)) + transport
    record   = _pcap_record(ip_frame)

    try:
        _write_q.put_nowait(record)
    except queue.Full:
        pass   # drop if queue is full — prefer not to block traffic generation
