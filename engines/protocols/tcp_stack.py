"""
TCP Stack Emulation — header builder + per-flow state tracker
RFC 793 (TCP), RFC 1323 (window scaling + timestamps), RFC 2581 (congestion control)

Covers:
  • 3-way handshake  (SYN → SYN-ACK → ACK)
  • Data transfer    (segmentation, PSH/ACK)
  • Teardown         (FIN → FIN-ACK → ACK)
  • Window scaling   (RFC 1323 option 3)
  • Timestamps       (RFC 1323 option 8 — RTT measurement + PAWS)
  • Retransmission   (RTO with Jacobson/Karels SRTT estimation)
  • Fast retransmit  (3 duplicate ACKs)
  • Slow-start / congestion avoidance (Reno)
  • Packet loss injection   (uniform random or Gilbert-Elliott burst)
  • Out-of-order injection  (hold-back queue with configurable depth)
"""

from __future__ import annotations

import os
import random
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


# ── TCP flags ─────────────────────────────────────────────────────────────────
F_FIN = 0x01
F_SYN = 0x02
F_RST = 0x04
F_PSH = 0x08
F_ACK = 0x10
F_URG = 0x20


# ── TCP option kinds ──────────────────────────────────────────────────────────
OPT_EOL   = 0
OPT_NOP   = 1
OPT_MSS   = 2
OPT_WSCALE= 3
OPT_SACK_PERM = 4
OPT_TS    = 8


# ── TCP states ────────────────────────────────────────────────────────────────
class TCPState(Enum):
    CLOSED      = "CLOSED"
    SYN_SENT    = "SYN_SENT"
    SYN_RCVD    = "SYN_RCVD"
    ESTABLISHED = "ESTABLISHED"
    FIN_WAIT_1  = "FIN_WAIT_1"
    FIN_WAIT_2  = "FIN_WAIT_2"
    TIME_WAIT   = "TIME_WAIT"
    CLOSE_WAIT  = "CLOSE_WAIT"
    LAST_ACK    = "LAST_ACK"
    ERROR       = "ERROR"


# ── Segment descriptor (logical, before impairments) ─────────────────────────
@dataclass
class Segment:
    seq:        int
    ack:        int
    flags:      int
    payload:    bytes        = b""
    window:     int          = 65535
    options:    bytes        = b""
    ts_val:     int          = 0
    ts_ecr:     int          = 0


# ── TCP header builder ────────────────────────────────────────────────────────

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i+1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def build_options(
    mss:         int | None = None,
    wscale:      int | None = None,
    sack_perm:   bool       = False,
    ts_val:      int | None = None,
    ts_ecr:      int        = 0,
) -> bytes:
    """Build TCP options bytes, padded to 4-byte boundary."""
    opts = b""
    if mss is not None:
        opts += bytes([OPT_MSS, 4]) + struct.pack(">H", mss)
    if sack_perm:
        opts += bytes([OPT_SACK_PERM, 2])
    if wscale is not None:
        opts += bytes([OPT_NOP, OPT_WSCALE, 3, wscale & 0xFF])
    if ts_val is not None:
        opts += bytes([OPT_NOP, OPT_NOP, OPT_TS, 10])
        opts += struct.pack(">II", ts_val & 0xFFFFFFFF, ts_ecr & 0xFFFFFFFF)
    # pad to 4-byte boundary
    while len(opts) % 4:
        opts += bytes([OPT_NOP])
    return opts


def build_tcp_header(
    src_port:   int,
    dst_port:   int,
    seq:        int,
    ack:        int,
    flags:      int,
    window:     int,
    options:    bytes,
    payload:    bytes,
    src_ip:     str = "0.0.0.0",
    dst_ip:     str = "0.0.0.0",
) -> bytes:
    """
    Build a raw TCP segment (header + payload) with correct checksum.
    Checksum is computed over the IPv4 pseudo-header.
    """
    data_offset = (5 + len(options) // 4) << 4   # header length in 32-bit words
    header_no_cksum = struct.pack(
        ">HHIIBBHHH",
        src_port, dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset, flags,
        window & 0xFFFF,
        0,        # checksum placeholder
        0,        # urgent pointer
    ) + options + payload

    # pseudo-header for checksum
    import socket as _socket
    try:
        src_b = _socket.inet_aton(src_ip)
        dst_b = _socket.inet_aton(dst_ip)
    except OSError:
        src_b = b"\x00" * 4
        dst_b = b"\x00" * 4

    tcp_len = len(header_no_cksum)
    pseudo  = src_b + dst_b + bytes([0, 6]) + struct.pack(">H", tcp_len)
    cksum   = _checksum(pseudo + header_no_cksum)

    # inject checksum at offset 16
    return header_no_cksum[:16] + struct.pack(">H", cksum) + header_no_cksum[18:]


def parse_tcp_header(data: bytes) -> dict | None:
    """Parse a raw TCP header. Returns dict or None if too short."""
    if len(data) < 20:
        return None
    src_port, dst_port, seq, ack, off_flags, flags, window, cksum, urg = \
        struct.unpack_from(">HHIIBBHHH", data)
    data_offset = (off_flags >> 4) * 4
    return {
        "src_port":   src_port,
        "dst_port":   dst_port,
        "seq":        seq,
        "ack":        ack,
        "flags":      flags,
        "flag_names": _flag_names(flags),
        "window":     window,
        "checksum":   cksum,
        "data_offset": data_offset,
        "payload":    data[data_offset:] if data_offset <= len(data) else b"",
    }


def _flag_names(flags: int) -> list[str]:
    names = []
    if flags & F_SYN: names.append("SYN")
    if flags & F_ACK: names.append("ACK")
    if flags & F_FIN: names.append("FIN")
    if flags & F_RST: names.append("RST")
    if flags & F_PSH: names.append("PSH")
    if flags & F_URG: names.append("URG")
    return names


# ── Impairment injectors ──────────────────────────────────────────────────────

class LossModel(Enum):
    NONE    = "none"
    UNIFORM = "uniform"   # each packet dropped independently with probability p
    BURST   = "burst"     # Gilbert-Elliott 2-state Markov (good/bad)


@dataclass
class ImpairmentConfig:
    """All knobs for network impairment injection."""
    # Packet loss
    loss_model:      LossModel = LossModel.NONE
    loss_rate:       float     = 0.0    # 0.0–1.0  (uniform)
    burst_p_gb:      float     = 0.1   # good→bad transition probability
    burst_p_bg:      float     = 0.5   # bad→good transition probability
    burst_loss_rate: float     = 0.9   # loss rate while in "bad" state

    # Out-of-order
    reorder:         bool  = False
    reorder_prob:    float = 0.1   # probability a segment is held back
    reorder_max_ms:  float = 50.0  # max ms to hold a segment back

    # Artificial delay (additional latency on top of network RTT)
    extra_delay_ms:  float = 0.0

    # Window scaling
    window_scale:    int   = 0     # 0 = disabled, 1–14 = RFC 1323 shift

    # MSS
    mss:             int   = 1460


class PacketLossInjector:
    """Stateful packet loss injector (uniform or Gilbert-Elliott burst)."""

    def __init__(self, cfg: ImpairmentConfig):
        self.cfg   = cfg
        self._bad  = False    # current state for burst model
        self._rng  = random.Random()

    def should_drop(self) -> bool:
        """Return True if this packet should be dropped."""
        if self.cfg.loss_model == LossModel.NONE:
            return False
        if self.cfg.loss_model == LossModel.UNIFORM:
            return self._rng.random() < self.cfg.loss_rate
        # Gilbert-Elliott
        if self._bad:
            drop = self._rng.random() < self.cfg.burst_loss_rate
            if self._rng.random() < self.cfg.burst_p_bg:
                self._bad = False
        else:
            drop = self._rng.random() < self.cfg.loss_rate
            if self._rng.random() < self.cfg.burst_p_gb:
                self._bad = True
        return drop

    def reset(self):
        self._bad = False


# ── RTO estimator (Jacobson/Karels algorithm, RFC 6298) ──────────────────────

class RTOEstimator:
    """
    Smooth RTT estimator per RFC 6298.
      SRTT  = (1-α)·SRTT + α·R      α = 1/8
      RTTVAR= (1-β)·RTTVAR + β·|SRTT-R|  β = 1/4
      RTO   = SRTT + 4·RTTVAR
    Clamps: 200ms minimum, 60s maximum.
    """
    def __init__(self):
        self.srtt:   float | None = None
        self.rttvar: float        = 0.0
        self.rto:    float        = 1.0    # initial RTO = 1s (RFC 6298 §2.1)

    def update(self, rtt_s: float) -> None:
        if self.srtt is None:
            self.srtt   = rtt_s
            self.rttvar = rtt_s / 2.0
        else:
            diff        = abs(self.srtt - rtt_s)
            self.rttvar = 0.75 * self.rttvar + 0.25 * diff
            self.srtt   = 0.875 * self.srtt  + 0.125 * rtt_s
        self.rto = max(0.2, min(60.0, self.srtt + 4.0 * self.rttvar))

    def backoff(self) -> None:
        """Exponential backoff on retransmission (Karn's algorithm)."""
        self.rto = min(60.0, self.rto * 2.0)


# ── Per-flow TCP state ────────────────────────────────────────────────────────

@dataclass
class TCPFlowState:
    """Complete state for one TCP connection."""
    state:       TCPState = TCPState.CLOSED

    # Sequence numbers
    snd_isn:     int = 0         # our initial sequence number
    snd_nxt:     int = 0         # next seq to send
    snd_una:     int = 0         # oldest unacknowledged seq
    rcv_nxt:     int = 0         # next seq expected from peer
    rcv_isn:     int = 0         # peer's initial sequence number

    # Windows
    snd_wnd:     int = 65535     # peer's advertised window
    rcv_wnd:     int = 65535     # our advertised receive window
    wscale_snd:  int = 0         # our window scale
    wscale_rcv:  int = 0         # peer's window scale

    # Congestion control (TCP Reno)
    cwnd:        int = 1         # congestion window (in MSS units)
    ssthresh:    int = 65535     # slow-start threshold (bytes)
    dup_acks:    int = 0         # duplicate ACK counter

    # Retransmission
    retransmits: int = 0
    max_retransmits: int = 5

    # Timestamps (RFC 1323)
    ts_val:      int = 0
    ts_ecr:      int = 0

    # Metrics
    bytes_sent:     int   = 0
    bytes_acked:    int   = 0
    segments_sent:  int   = 0
    segments_retx:  int   = 0
    drops_injected: int   = 0
    reorders_injected: int = 0
    rtt_samples:    list  = field(default_factory=list)  # in ms

    def mss_effective(self, mss: int = 1460) -> int:
        return mss

    def cwnd_bytes(self, mss: int = 1460) -> int:
        return self.cwnd * mss

    def send_window_bytes(self, mss: int = 1460) -> int:
        """Effective send window: min(cwnd, snd_wnd)."""
        return min(self.cwnd_bytes(mss),
                   self.snd_wnd << self.wscale_rcv)

    def rtt_avg_ms(self) -> float:
        return sum(self.rtt_samples) / len(self.rtt_samples) if self.rtt_samples else 0.0

    def rtt_p95_ms(self) -> float:
        if not self.rtt_samples:
            return 0.0
        s = sorted(self.rtt_samples)
        k = int(len(s) * 0.95)
        return s[min(k, len(s)-1)]

    def summary(self) -> dict:
        return {
            "state":             self.state.value,
            "bytes_sent":        self.bytes_sent,
            "bytes_acked":       self.bytes_acked,
            "segments_sent":     self.segments_sent,
            "segments_retx":     self.segments_retx,
            "drops_injected":    self.drops_injected,
            "reorders_injected": self.reorders_injected,
            "cwnd_segments":     self.cwnd,
            "ssthresh":          self.ssthresh,
            "rtt_avg_ms":        round(self.rtt_avg_ms(), 2),
            "rtt_p95_ms":        round(self.rtt_p95_ms(), 2),
        }
