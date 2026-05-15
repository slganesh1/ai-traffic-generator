"""
GTP-U packet builder — 3GPP TS 29.281

Pure functions, no I/O.  Builds G-PDU (0xFF) packets that carry inner IPv4
datagrams to the UPF/SGW on UDP port 2152.

Header layout (basic, E=0 S=0 PN=0)
──────────────────────────────────────
 Octet 1  : flags  (version=1, PT=1, E=0, S=0, PN=0) = 0x30
 Octet 2  : message type = 0xFF  (G-PDU)
 Octets 3–4: length  (bytes after octet 8, i.e. inner payload length)
 Octets 5–8: TEID

With sequence number (S=1)  →  flags = 0x32, length += 4:
 Octets 9–10: Sequence Number
 Octet  11  : N-PDU Number (= 0)
 Octet  12  : Next Extension Header Type (= 0x00 = No More Extension Headers)

Inner traffic builders
──────────────────────
  build_inner_udp()       — IPv4 / UDP generic payload
  build_inner_icmp_echo() — IPv4 / ICMP Echo Request  (simulate UE ping)
  build_inner_dns_query() — IPv4 / UDP DNS A-query    (simulate UE DNS lookup)
"""

import random
import socket as _socket
import struct


# ── GTP-U constants ───────────────────────────────────────────────────────────

GTPU_PORT   = 2152      # UDP port for GTP-U  (3GPP TS 29.281 §4.4.2)
MSG_GPDU    = 0xFF      # G-PDU — encapsulated user-plane IP datagram
FLAGS_BASIC = 0x30      # version=1, PT=1, E=0, S=0, PN=0
FLAGS_SEQ   = 0x32      # version=1, PT=1, E=0, S=1, PN=0  (adds 4-byte opt hdr)


# ── GTP-U G-PDU builder ───────────────────────────────────────────────────────

def build_gpdu(teid: int, inner_ip: bytes, seq: int = 0) -> bytes:
    """
    Build a GTP-U G-PDU packet (TS 29.281 §5.1).

    Parameters
    ----------
    teid     : UPF / SGW U-plane TEID (from F-TEID IE in CSR bearer context)
    inner_ip : Complete IPv4 packet to encapsulate as the G-PDU payload
    seq      : Optional sequence number; 0 = omit the 4-byte optional header
               fields (S flag not set).  Non-zero sets S=1 and includes
               seq(2) + N-PDU(1) + Next-Ext-Hdr-Type(1).

    Returns
    -------
    bytes : ready-to-send UDP payload for port 2152
    """
    if seq:
        length = len(inner_ip) + 4          # inner + 4-byte optional fields
        hdr    = struct.pack(">BBHI", FLAGS_SEQ, MSG_GPDU, length, teid)
        hdr   += struct.pack(">HBB", seq & 0xFFFF, 0, 0)   # seq, N-PDU, Next-Ext
    else:
        length = len(inner_ip)
        hdr    = struct.pack(">BBHI", FLAGS_BASIC, MSG_GPDU, length, teid)
    return hdr + inner_ip


# ── Inner IPv4 helpers ────────────────────────────────────────────────────────

def _ip_checksum(data: bytes) -> int:
    """RFC 791 one's-complement Internet checksum over 16-bit words."""
    if len(data) % 2:
        data += b'\x00'
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    s  = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def _build_ipv4(proto: int, src: str, dst: str, payload: bytes) -> bytes:
    """
    Build a minimal IPv4 header + payload.
    Computes and inserts the header checksum (RFC 791).
    """
    total_len = 20 + len(payload)
    ip_id     = random.randint(0, 0xFFFF)
    hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,                           # Version=4, IHL=5 (20-byte header)
        0x00,                           # DSCP / ECN
        total_len,
        ip_id,
        0x4000,                         # DF=1, Fragment Offset=0
        64,                             # TTL
        proto,                          # next-layer protocol number
        0,                              # checksum placeholder
        _socket.inet_aton(src),
        _socket.inet_aton(dst),
    )
    chk = _ip_checksum(hdr)
    hdr = hdr[:10] + struct.pack(">H", chk) + hdr[12:]
    return hdr + payload


def build_inner_udp(src_ip:   str,
                    dst_ip:   str,
                    src_port: int,
                    dst_port: int,
                    payload:  bytes) -> bytes:
    """
    Build an inner IPv4/UDP datagram.
    UDP checksum = 0 (optional for IPv4 per RFC 768).
    """
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", src_port, dst_port, udp_len, 0) + payload
    return _build_ipv4(17, src_ip, dst_ip, udp)


def build_inner_icmp_echo(src_ip:     str,
                           dst_ip:     str,
                           identifier: int = 0,
                           seq:        int = 0) -> bytes:
    """
    Build an inner IPv4/ICMP Echo Request (type=8, code=0).
    32-byte padding payload.
    """
    pad = b'\xab' * 32
    # ICMP header: type(1)+code(1)+checksum(2)+identifier(2)+seq_num(2)
    icmp = struct.pack(">BBHHH", 8, 0, 0, identifier & 0xFFFF, seq & 0xFFFF) + pad
    chk  = _ip_checksum(icmp)
    icmp = icmp[:2] + struct.pack(">H", chk) + icmp[4:]
    return _build_ipv4(1, src_ip, dst_ip, icmp)


def build_inner_dns_query(src_ip:  str,
                           dns_ip:  str = "8.8.8.8",
                           qname:   str = "example.com") -> bytes:
    """
    Build an inner IPv4/UDP DNS A-query for qname.
    Wire format per RFC 1035.
    """
    txid = random.randint(0, 0xFFFF)
    dns_hdr = struct.pack(">HHHHHH",
                          txid,
                          0x0100,   # QR=0 (query), OPCODE=0, RD=1
                          1, 0, 0, 0)   # QDCOUNT=1, others=0
    # Encode qname as length-prefixed labels
    labels = b""
    for part in qname.split("."):
        enc = part.encode("ascii")
        labels += struct.pack("B", len(enc)) + enc
    labels += b"\x00"                               # root label
    question = labels + struct.pack(">HH", 1, 1)   # QTYPE=A, QCLASS=IN

    payload  = dns_hdr + question
    src_port = random.randint(49152, 65535)
    return build_inner_udp(src_ip, dns_ip, src_port, 53, payload)
