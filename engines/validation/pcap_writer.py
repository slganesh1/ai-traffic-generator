"""
PCAP Writer — synthesises valid libpcap (.pcap) files from traffic captures.

Every call to capture() in the state machines provides:
  proto   : application protocol name ("HTTP", "TLS", "RTP", ...)
  dst_ip  : destination IP
  port    : destination port
  raw     : payload bytes (application layer)
  fields  : optional metadata dict

This module wraps those payloads in correct Ethernet/IP/TCP/UDP frames —
including proper checksums — so the resulting PCAP can be opened in
Wireshark / tshark / Suricata without errors.

TCP connections include a full 3-way handshake (SYN / SYN-ACK / ACK) and
a graceful teardown (FIN / FIN-ACK / ACK), enabling TCP stream reassembly.

Usage
-----
    from engines.validation.pcap_writer import PCAPCaptureSession

    with PCAPCaptureSession("out.pcap", src_ip="192.168.1.100") as sess:
        run_stateful(config)          # runs traffic, fires capture() internally

    print("Written:", sess.pcap_path, "packets:", sess.packet_count)

The context manager monkey-patches orchestrator.capture.capture() for the
duration of the block, then restores the original.
"""

from __future__ import annotations

import random
import socket
import struct
import threading
import time
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ── Libpcap binary format constants ──────────────────────────────────────────

_PCAP_MAGIC     = 0xA1B2C3D4
_PCAP_VER_MAJ   = 2
_PCAP_VER_MIN   = 4
_LINKTYPE_ETH   = 1          # Ethernet frames with fake MACs
_SNAPLEN        = 65535

# Fake MAC addresses for synthesised frames
_CLI_MAC = b'\x02\x00\x00\x00\x00\x01'
_SRV_MAC = b'\x02\x00\x00\x00\x00\x02'

# IP protocols
_IPPROTO_TCP = 6
_IPPROTO_UDP = 17

# TCP flag byte values
_TCP_SYN     = 0x02
_TCP_ACK     = 0x10
_TCP_PSH_ACK = 0x18
_TCP_FIN_ACK = 0x11
_TCP_RST_ACK = 0x14

# UDP protocols (determined by port)
_UDP_PROTO_PORTS = {
    5060, 5061,               # SIP
    5004, 5005,               # RTP
    5006,                     # RTCP
    53,                       # DNS
    67, 68,                   # DHCP
    123,                      # NTP
    500, 4500,                # IKE / IPsec NAT-T
    4789,                     # VXLAN
    1883, 8883,               # MQTT over UDP (rare, but treat as UDP)
}

# Application protocols that ride over TCP
_TCP_APP_PROTOS = {
    "HTTP", "HTTPS", "HTTP/2", "HTTP2", "H2", "GRPC",
    "WEBSOCKET", "WS", "TLS", "SSL", "SMTP", "FTP",
    "MQTT", "DIAMETER", "RADIUS", "LDAP", "SIP/TCP",
}

# Application protocols that ride over UDP
_UDP_APP_PROTOS = {
    "RTP", "RTCP", "DNS", "DHCP", "NTP",
    "SIP", "SIP/UDP", "QUIC", "HTTP/3", "H3",
    "MEDIA", "AMR", "OPUS", "G711",
}


def _is_tcp_proto(proto: str, port: int) -> bool:
    p = proto.upper()
    if p in _TCP_APP_PROTOS:
        return True
    if p in _UDP_APP_PROTOS:
        return False
    # Heuristic: well-known TCP ports
    return port not in _UDP_PROTO_PORTS and port not in {5004, 5005, 5006}


# ── Checksum helpers ──────────────────────────────────────────────────────────

def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    words = struct.unpack('!%dH' % (len(data) // 2), data)
    s = sum(words)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _ip_checksum(header_without_csum: bytes) -> int:
    return _ones_complement_sum(header_without_csum)


def _transport_checksum(src_ip: str, dst_ip: str,
                         proto: int, segment: bytes) -> int:
    pseudo = struct.pack(
        '!4s4sBBH',
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0, proto, len(segment),
    )
    return _ones_complement_sum(pseudo + segment)


# ── Frame builders ────────────────────────────────────────────────────────────

def _eth(payload: bytes, src_mac: bytes, dst_mac: bytes) -> bytes:
    return dst_mac + src_mac + b'\x08\x00' + payload   # EtherType = IPv4


def _ip4(src: str, dst: str, proto: int, payload: bytes,
         ip_id: int = 0, ttl: int = 64) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0,
        total,
        ip_id & 0xFFFF,
        0x4000,           # Don't Fragment
        ttl, proto,
        0,                # checksum placeholder
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    csum = _ip_checksum(hdr)
    return hdr[:10] + struct.pack('!H', csum) + hdr[12:] + payload


def _tcp(src_port: int, dst_port: int, seq: int, ack: int,
         flags: int, window: int, payload: bytes,
         src_ip: str, dst_ip: str) -> bytes:
    hdr = struct.pack(
        '!HHIIBBHHH',
        src_port & 0xFFFF, dst_port & 0xFFFF,
        seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        0x50,             # data offset = 5 (no options)
        flags,
        window & 0xFFFF,
        0, 0,             # checksum=0, urgent=0
    ) + payload
    csum = _transport_checksum(src_ip, dst_ip, _IPPROTO_TCP, hdr)
    return hdr[:16] + struct.pack('!H', csum) + hdr[18:]


def _udp(src_port: int, dst_port: int, payload: bytes,
         src_ip: str, dst_ip: str) -> bytes:
    length = 8 + len(payload)
    seg = struct.pack('!HHHH', src_port, dst_port, length, 0) + payload
    csum = _transport_checksum(src_ip, dst_ip, _IPPROTO_UDP, seg)
    return seg[:6] + struct.pack('!H', csum) + seg[8:]


# ── PCAP record ───────────────────────────────────────────────────────────────

@dataclass
class _PCAPRecord:
    ts_ms:    float
    eth_frame: bytes


# ── Per-connection TCP state ──────────────────────────────────────────────────

@dataclass
class _TCPConn:
    src_ip:   str
    src_port: int
    dst_ip:   str
    dst_port: int
    cli_seq:  int = 0    # client ISN
    srv_seq:  int = 0    # server ISN
    cli_ack:  int = 0
    srv_ack:  int = 0
    opened:   bool = False
    closed:   bool = False


# ── PCAPWriter ────────────────────────────────────────────────────────────────

class PCAPWriter:
    """
    Thread-safe PCAP writer.

    Collects synthesised Ethernet/IP/TCP/UDP frames and writes them to a
    libpcap file.

    Parameters
    ----------
    path       : output .pcap file path
    src_ip     : client-side source IP for synthesised frames (default 192.168.1.100)
    base_port  : ephemeral source port base (default 49152)
    """

    def __init__(self, path: str, src_ip: str = "192.168.1.100",
                 base_port: int = 49152) -> None:
        self.path       = path
        self.src_ip     = src_ip
        self.base_port  = base_port
        self._records:  List[_PCAPRecord] = []
        self._conns:    Dict[Tuple, _TCPConn] = {}
        self._lock      = threading.Lock()
        self._port_ctr  = base_port
        self._ip_id_ctr = random.randint(1, 0xFFFF)
        # Monotonic ms counter for stable, ordered timestamps
        self._ts_ms:    float = 0.0

    # ── Public API ─────────────────────────────────────────────────────────────

    def write_capture(self, proto: str, dst_ip: str, port: int,
                      raw: bytes, fields: dict = None) -> None:
        """
        Synthesise a frame from a capture() event and append to the buffer.
        Thread-safe.
        """
        if not raw:
            return
        with self._lock:
            if _is_tcp_proto(proto, port):
                self._write_tcp_payload(dst_ip, port, raw)
            else:
                self._write_udp_payload(dst_ip, port, raw)

    def flush(self) -> int:
        """
        Write all buffered records to the PCAP file.
        Returns number of packets written.
        """
        with self._lock:
            records = list(self._records)

        # Add TCP teardowns for open connections
        with self._lock:
            for conn in self._conns.values():
                if conn.opened and not conn.closed:
                    self._tcp_teardown(conn)
                    conn.closed = True

        with self._lock:
            records = list(self._records)

        self._write_pcap_file(records)
        return len(records)

    @property
    def packet_count(self) -> int:
        return len(self._records)

    # ── Internal frame synthesis ───────────────────────────────────────────────

    def _next_ts(self, step_ms: float = 1.0) -> float:
        """Return current monotonic timestamp, then advance by step_ms."""
        ts = self._ts_ms
        self._ts_ms += step_ms
        return ts

    def _next_port(self) -> int:
        p = self._port_ctr
        self._port_ctr = self._port_ctr + 1
        if self._port_ctr > 65535:
            self._port_ctr = self.base_port
        return p

    def _next_ip_id(self) -> int:
        i = self._ip_id_ctr
        self._ip_id_ctr = (self._ip_id_ctr + 1) & 0xFFFF
        return i

    def _conn_key(self, dst_ip: str, port: int) -> Tuple:
        return (self.src_ip, dst_ip, port)

    def _get_or_create_conn(self, dst_ip: str, port: int) -> _TCPConn:
        """Return conn, performing the TCP handshake on first call."""
        key = self._conn_key(dst_ip, port)
        if key not in self._conns:
            conn = _TCPConn(
                src_ip   = self.src_ip,
                src_port = self._next_port(),
                dst_ip   = dst_ip,
                dst_port = port,
                cli_seq  = random.randint(1_000_000, 2_000_000_000),
                srv_seq  = random.randint(1_000_000, 2_000_000_000),
            )
            self._conns[key] = conn
            self._tcp_handshake(conn)
        return self._conns[key]

    def _add(self, eth_frame: bytes, ts_ms: float) -> None:
        self._records.append(_PCAPRecord(ts_ms=ts_ms, eth_frame=eth_frame))

    def _make_frame(self, src_ip: str, dst_ip: str,
                    transport: bytes, ts_ms: float,
                    src_mac: bytes = _CLI_MAC,
                    dst_mac: bytes = _SRV_MAC) -> None:
        ip_id  = self._next_ip_id()
        # Infer IP protocol from transport header
        # (TCP header: src_port 2B dst_port 2B seq 4B ack 4B ... flags)
        # We mark TCP vs UDP by passing proto explicitly via caller —
        # here we check payload length / structure heuristically.
        # Instead, callers pass pre-built transport segments and a proto hint.
        # We can't tell from bytes alone, so use a wrapper instead.
        pass  # See _make_tcp_frame / _make_udp_frame below

    def _make_tcp_frame(self, conn: _TCPConn, flags: int, payload: bytes,
                        is_cli: bool = True) -> None:
        if is_cli:
            s, a = conn.cli_seq, conn.cli_ack
            sp, dp = conn.src_port, conn.dst_port
            sip, dip = conn.src_ip, conn.dst_ip
            sm, dm = _CLI_MAC, _SRV_MAC
        else:
            s, a = conn.srv_seq, conn.srv_ack
            sp, dp = conn.dst_port, conn.src_port
            sip, dip = conn.dst_ip, conn.src_ip
            sm, dm = _SRV_MAC, _CLI_MAC

        seg = _tcp(sp, dp, s, a, flags, 65535, payload, sip, dip)
        pkt = _ip4(sip, dip, _IPPROTO_TCP, seg, ip_id=self._next_ip_id())
        self._add(_eth(pkt, sm, dm), self._next_ts())

        # Advance sequence numbers
        inc = len(payload)
        if flags & 0x02:   # SYN consumes one seq number
            inc += 1
        if flags & 0x01:   # FIN consumes one seq number
            inc += 1
        if is_cli:
            conn.cli_seq = (conn.cli_seq + inc) & 0xFFFFFFFF
        else:
            conn.srv_seq = (conn.srv_seq + inc) & 0xFFFFFFFF

    def _make_udp_frame(self, src_ip: str, dst_ip: str,
                        src_port: int, dst_port: int,
                        payload: bytes,
                        is_cli: bool = True) -> None:
        sm, dm = (_CLI_MAC, _SRV_MAC) if is_cli else (_SRV_MAC, _CLI_MAC)
        seg = _udp(src_port, dst_port, payload, src_ip, dst_ip)
        pkt = _ip4(src_ip, dst_ip, _IPPROTO_UDP, seg, ip_id=self._next_ip_id())
        self._add(_eth(pkt, sm, dm), self._next_ts())

    # ── TCP lifecycle ──────────────────────────────────────────────────────────

    def _tcp_handshake(self, conn: _TCPConn) -> None:
        """Synthesise SYN / SYN-ACK / ACK using monotonic counter."""
        # SYN (client -> server)
        conn.cli_ack = 0
        self._make_tcp_frame(conn, _TCP_SYN, b'', is_cli=True)

        # SYN-ACK (server -> client)
        conn.srv_ack = conn.cli_seq          # ack the client's SYN+1
        self._make_tcp_frame(conn, _TCP_SYN | _TCP_ACK, b'', is_cli=False)

        # ACK (client -> server)
        conn.cli_ack = conn.srv_seq          # ack the server's SYN+1
        self._make_tcp_frame(conn, _TCP_ACK, b'', is_cli=True)
        conn.opened = True

    def _tcp_teardown(self, conn: _TCPConn) -> None:
        """Synthesise FIN-ACK / FIN-ACK / ACK."""
        conn.cli_ack = conn.srv_seq
        self._make_tcp_frame(conn, _TCP_FIN_ACK, b'', is_cli=True)

        conn.srv_ack = conn.cli_seq
        self._make_tcp_frame(conn, _TCP_FIN_ACK, b'', is_cli=False)

        conn.cli_ack = conn.srv_seq
        self._make_tcp_frame(conn, _TCP_ACK, b'', is_cli=True)

    def _write_tcp_payload(self, dst_ip: str, port: int, raw: bytes) -> None:
        """Chunk payload into MSS-sized TCP segments with PSH+ACK."""
        conn = self._get_or_create_conn(dst_ip, port)
        MSS = 1448
        offset = 0
        while offset < len(raw):
            chunk = raw[offset:offset + MSS]
            offset += MSS
            is_last = offset >= len(raw)
            flags = _TCP_PSH_ACK if is_last else _TCP_ACK
            conn.cli_ack = conn.srv_seq
            self._make_tcp_frame(conn, flags, chunk, is_cli=True)

            # Server ACK
            conn.srv_ack = conn.cli_seq
            self._make_tcp_frame(conn, _TCP_ACK, b'', is_cli=False)

    def _write_udp_payload(self, dst_ip: str, port: int, raw: bytes) -> None:
        """Split payload into MTU-sized UDP datagrams."""
        MTU_PAYLOAD = 1472
        src_port = self._next_port()
        offset = 0
        while offset < len(raw):
            chunk = raw[offset:offset + MTU_PAYLOAD]
            offset += MTU_PAYLOAD
            self._make_udp_frame(self.src_ip, dst_ip, src_port, port, chunk)

    # ── File writer ───────────────────────────────────────────────────────────

    def _write_pcap_file(self, records: List[_PCAPRecord]) -> None:
        with open(self.path, 'wb') as fh:
            # Global header
            fh.write(struct.pack(
                '<IHHiIII',
                _PCAP_MAGIC,
                _PCAP_VER_MAJ, _PCAP_VER_MIN,
                0,              # thiszone (UTC)
                0,              # sigfigs
                _SNAPLEN,
                _LINKTYPE_ETH,
            ))
            # Sort by timestamp and write packet records
            for rec in sorted(records, key=lambda r: r.ts_ms):
                ts_sec  = int(rec.ts_ms // 1000)
                ts_usec = int((rec.ts_ms % 1000) * 1000)
                frame   = rec.eth_frame
                caplen  = min(len(frame), _SNAPLEN)
                fh.write(struct.pack('<IIII',
                    ts_sec, ts_usec, caplen, len(frame)))
                fh.write(frame[:caplen])


# ── Context manager — patch capture() ─────────────────────────────────────────

class PCAPCaptureSession:
    """
    Context manager that intercepts all capture() calls during traffic
    generation and writes them to a PCAP file.

    Parameters
    ----------
    pcap_path  : output .pcap file path
    src_ip     : client IP embedded in synthesised frames (default 192.168.1.100)
    append     : if True, append to existing file (default False = overwrite)

    Example
    -------
        from engines.validation.pcap_writer import PCAPCaptureSession
        from engines.stateful_engine import run_stateful

        with PCAPCaptureSession("run1.pcap") as sess:
            run_stateful({"protocol": "http", "target_ip": "10.0.0.1", ...})

        print(f"Captured {sess.packet_count} packets → {sess.pcap_path}")
    """

    def __init__(self, pcap_path: str,
                 src_ip: str  = "192.168.1.100",
                 append: bool = False) -> None:
        self.pcap_path     = pcap_path
        self._writer       = PCAPWriter(pcap_path, src_ip=src_ip)
        self._orig_capture = None
        self._append       = append

    def __enter__(self) -> "PCAPCaptureSession":
        import orchestrator.capture as _cap_mod
        self._orig_capture = _cap_mod.capture

        writer = self._writer

        def _patched_capture(proto, dst, port, raw, fields=None):
            # Call original (for logging/metrics)
            try:
                self._orig_capture(proto, dst, port, raw, fields)
            except Exception:
                pass
            # Write to PCAP
            writer.write_capture(proto, dst, port, raw, fields)

        _cap_mod.capture = _patched_capture
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        import orchestrator.capture as _cap_mod
        if self._orig_capture is not None:
            _cap_mod.capture = self._orig_capture
        try:
            self._writer.flush()
        except Exception as flush_exc:
            from orchestrator.logger import log as _log
            _log("ERROR", "PCAPCaptureSession",
                 "flush() failed: %s" % flush_exc)
            # Don't suppress the original exception (if any)
        return False   # never suppress caller exceptions

    @property
    def packet_count(self) -> int:
        return self._writer.packet_count
