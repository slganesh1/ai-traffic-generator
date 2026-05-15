"""
RTCP — Real-time Transport Control Protocol
RFC 3550 §6

Implements:
  SR    Sender Report        (PT=200)  — §6.4.1
  SDES  Source Description   (PT=202)  — §6.5  (CNAME item only)
  BYE   Goodbye              (PT=203)  — §6.6
  Compound packet            (SR + SDES in one UDP datagram)  — §6.1

  SSRCManager: RFC 3550 §8.2 collision detection + resolution
    • within-process deduplication via class-level registry
    • network-level detection via non-blocking recv on the send socket
    • resolve() → send BYE for old SSRC, allocate new SSRC

NTP Timestamp encoding (RFC 3550 §4):
  64-bit, MSW = seconds since 00:00:00 UTC 1 January 1900,
  LSW = fractional seconds × 2³²
"""

import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

# NTP epoch offset: seconds between 1 Jan 1900 and 1 Jan 1970
_NTP_EPOCH = 2_208_988_800


# ── NTP helpers ───────────────────────────────────────────────────────────────

def ntp_now() -> tuple[int, int]:
    """
    Return (ntp_sec, ntp_frac) for the current wall-clock time.
    ntp_sec  : seconds since 1 January 1900
    ntp_frac : fractional seconds × 2³²  (0–4294967295)
    """
    t = time.time()
    ntp_sec  = int(t) + _NTP_EPOCH
    ntp_frac = int((t % 1.0) * (1 << 32)) & 0xFFFF_FFFF
    return ntp_sec & 0xFFFF_FFFF, ntp_frac


# ── RTCP common header ────────────────────────────────────────────────────────

def _rtcp_header(version: int, padding: int, count: int,
                 pt: int, length_words: int) -> bytes:
    """
    4-byte RTCP common header (RFC 3550 §6.1).

    Byte 0: V(2) P(1) Count(5)
    Byte 1: Payload Type
    Bytes 2-3: Length in 32-bit words − 1
    """
    byte0 = ((version & 0x03) << 6) | ((padding & 0x01) << 5) | (count & 0x1F)
    return struct.pack(">BBH", byte0, pt & 0xFF, length_words & 0xFFFF)


# ── Sender Report (SR) ────────────────────────────────────────────────────────

def build_sr(ssrc:         int,
             rtp_ts:       int,
             packet_count: int,
             octet_count:  int) -> bytes:
    """
    RTCP Sender Report (PT=200) per RFC 3550 §6.4.1.

    Packet layout (28 bytes, RC=0 — no reception report blocks):
      4 bytes : common header  V=2, P=0, RC=0, PT=200, length=6
      4 bytes : SSRC of sender
      8 bytes : NTP timestamp  (MSW + LSW)
      4 bytes : RTP timestamp  (matching RTP packet clock)
      4 bytes : sender's packet count
      4 bytes : sender's octet count (payload bytes only, no RTP header)

    length field = (total_32bit_words − 1) = (28/4) − 1 = 6
    """
    ntp_sec, ntp_frac = ntp_now()
    hdr  = _rtcp_header(2, 0, 0, 200, 6)     # V=2, P=0, RC=0, PT=SR, len=6
    body = struct.pack(">IIIII",
                       ssrc          & 0xFFFF_FFFF,
                       ntp_sec       & 0xFFFF_FFFF,
                       ntp_frac      & 0xFFFF_FFFF,
                       rtp_ts        & 0xFFFF_FFFF,
                       packet_count  & 0xFFFF_FFFF)
    body += struct.pack(">I", octet_count & 0xFFFF_FFFF)
    return hdr + body   # 4 + 24 = 28 bytes


# ── SDES (CNAME) ─────────────────────────────────────────────────────────────

def build_sdes(ssrc: int, cname: str) -> bytes:
    """
    RTCP SDES (PT=202) with one CNAME item per RFC 3550 §6.5.

    Each SDES chunk:
      4 bytes : SSRC
      N bytes : items  (type=1 CNAME: 1-byte type, 1-byte length, N bytes text)
      1 byte  : NULL terminator (type=0)
      0-3 pad : pad chunk to 4-byte boundary with 0x00

    length field = (total_32bit_words − 1)
    """
    cname_b = cname.encode("utf-8")[:255]

    # Build the chunk: SSRC + CNAME item + NULL terminator
    chunk  = struct.pack(">I", ssrc & 0xFFFF_FFFF)
    chunk += bytes([0x01, len(cname_b)]) + cname_b   # CNAME item
    chunk += b'\x00'                                   # item list terminator

    # Pad chunk to 4-byte boundary
    pad = (4 - len(chunk) % 4) % 4
    chunk += b'\x00' * pad

    length_words = len(chunk) // 4   # does NOT include header word
    hdr = _rtcp_header(2, 0, 1, 202, length_words)   # SC=1
    return hdr + chunk


# ── BYE ──────────────────────────────────────────────────────────────────────

def build_bye(ssrc: int, reason: str = "") -> bytes:
    """
    RTCP BYE (PT=203) per RFC 3550 §6.6.

    Body: SSRC (4 bytes) + optional reason (length byte + UTF-8 text, padded to 4 bytes).
    length field = (total_32bit_words − 1)
    """
    body = struct.pack(">I", ssrc & 0xFFFF_FFFF)

    if reason:
        r = reason.encode("utf-8")[:255]
        body += bytes([len(r)]) + r
        # Pad reason section to 4-byte boundary
        pad = (4 - len(body) % 4) % 4
        body += b'\x00' * pad

    length_words = len(body) // 4   # body is already a multiple of 4
    hdr = _rtcp_header(2, 0, 1, 203, length_words)   # SC=1
    return hdr + body


# ── Compound packet (RFC 3550 §6.1) ──────────────────────────────────────────

def build_compound_sr(ssrc:         int,
                      rtp_ts:       int,
                      packet_count: int,
                      octet_count:  int,
                      cname:        str = "") -> bytes:
    """
    Compound RTCP packet = SR + SDES (CNAME).

    RFC 3550 §6.1: "It is recommended that compound RTCP packets be
    constructed as follows:
      First packet: SR or RR
      Second packet: SDES with at least a CNAME item"

    cname defaults to "rtpgen@localhost" when empty.
    """
    _cname = cname or "rtpgen@localhost"
    return build_sr(ssrc, rtp_ts, packet_count, octet_count) + \
           build_sdes(ssrc, _cname)


def build_compound_bye(ssrc: int, reason: str = "",
                       cname: str = "") -> bytes:
    """BYE compound packet (BYE + SDES, per RFC 3550 §6.1)."""
    _cname = cname or "rtpgen@localhost"
    return build_bye(ssrc, reason) + build_sdes(ssrc, _cname)


# ── RTCP response parser (for collision detection) ────────────────────────────

def parse_rtcp_ssrc(data: bytes) -> Optional[int]:
    """
    Extract the SSRC from the first RTCP packet in *data*.
    Returns None on malformed data.

    Used to detect incoming packets that share our SSRC.
    Works for SR (PT=200), RR (PT=201), SDES (PT=202), BYE (PT=203).
    """
    if len(data) < 8:
        return None
    pt = data[1] & 0x7F   # strip high bit if accidentally set
    if pt in (200, 201, 203):
        # SR / RR / BYE: SSRC is at offset 4
        return struct.unpack_from(">I", data, 4)[0]
    if pt == 202:
        # SDES: first chunk SSRC is at offset 4
        return struct.unpack_from(">I", data, 4)[0]
    # Also check RTP packets (SSRC at offset 8)
    if len(data) >= 12 and (data[0] >> 6) == 2:
        return struct.unpack_from(">I", data, 8)[0]
    return None


# ── SSRC Manager ─────────────────────────────────────────────────────────────

@dataclass
class SSRCStats:
    collisions_detected: int = 0
    collisions_resolved: int = 0
    ssrc_history:        list = field(default_factory=list)   # old SSRCs


class SSRCManager:
    """
    RFC 3550 §8.2 SSRC collision detection and resolution.

    Two collision vectors are handled:
      1. Within-process  : class-level registry prevents duplicate SSRCs
                           across concurrent streams in the same process.
      2. Network-level   : non-blocking recv polls detect incoming RTP/RTCP
                           packets that carry our SSRC from another source.

    Usage:
        mgr = SSRCManager(sock)
        ssrc = mgr.ssrc

        # In the send loop, every N packets:
        if mgr.check_network(source_addr=(target_ip, rtcp_port)):
            new_ssrc = mgr.resolve(
                bye_fn=lambda s, r: sock.sendto(build_bye(s, r), (target_ip, rtcp_port)),
                reason="SSRC collision"
            )
            ssrc = new_ssrc
    """

    # Class-level registry — shared across all SSRCManager instances
    _registry: set = set()
    _lock            = threading.Lock()

    def __init__(self, sock: socket.socket):
        self._sock          = sock
        self._ssrc          = self._allocate()
        self.stats          = SSRCStats()
        self.stats.ssrc_history.append(self._ssrc)

    @property
    def ssrc(self) -> int:
        return self._ssrc

    # ── SSRC allocation ───────────────────────────────────────────────────────

    def _allocate(self) -> int:
        """
        Pick a random SSRC that is not already in use within this process.
        Tries up to 200 candidates before raising RuntimeError.
        """
        with SSRCManager._lock:
            for _ in range(200):
                candidate = random.randint(1, 0xFFFF_FFFF)
                if candidate not in SSRCManager._registry:
                    SSRCManager._registry.add(candidate)
                    return candidate
        raise RuntimeError("SSRCManager: exhausted SSRC allocation attempts")

    def release(self) -> None:
        """Remove current SSRC from the global registry."""
        with SSRCManager._lock:
            SSRCManager._registry.discard(self._ssrc)

    # ── Collision detection ───────────────────────────────────────────────────

    def check_network(self, source_addr: tuple = None) -> bool:
        """
        Non-blocking recv poll on the send socket.

        Returns True if an incoming packet carries our SSRC.
        The check is best-effort — a missed recv is not fatal.

        source_addr: (ip, port) of the expected remote end.
                     If provided, packets from our own source addr are ignored.
        """
        old_blocking = self._sock.getblocking()
        try:
            self._sock.setblocking(False)
            data, addr = self._sock.recvfrom(1500)
            incoming_ssrc = parse_rtcp_ssrc(data)
            if incoming_ssrc is None:
                return False
            if incoming_ssrc != self._ssrc:
                return False
            # Same SSRC from a source that is not us → collision
            if source_addr and addr[0] == source_addr[0]:
                # Could be our own reflection — not a collision
                return False
            self.stats.collisions_detected += 1
            return True
        except (BlockingIOError, OSError):
            return False
        finally:
            self._sock.setblocking(old_blocking)

    def resolve(self,
                bye_fn:   Callable[[int, str], None],
                reason:   str = "SSRC collision") -> int:
        """
        Handle a detected collision per RFC 3550 §8.2:
          1. Call bye_fn(old_ssrc, reason) — caller sends RTCP BYE
          2. Release old SSRC from the registry
          3. Allocate a new unique SSRC
          4. New sequence number is the caller's responsibility

        Returns the new SSRC value.
        """
        old_ssrc = self._ssrc
        try:
            bye_fn(old_ssrc, reason)
        except Exception:
            pass   # best-effort — never let BYE crash the stream

        self.release()
        self._ssrc = self._allocate()
        self.stats.collisions_resolved += 1
        self.stats.ssrc_history.append(self._ssrc)
        return self._ssrc
