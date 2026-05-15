"""
H.264 (AVC) RTP Packetization — RFC 6184

Simulates H.264 video RTP streams with correct NAL unit framing for:
  - Single NAL unit packets (≤ MTU)
  - FU-A fragmented packets (NAL > MTU)
  - STAP-A aggregation (multiple tiny NALs, e.g. SPS+PPS at keyframe)

NAL unit types (RFC 6184 §5.3 / ITU-T H.264 Table 7-1)
──────────────────────────────────────────────────────────
  1  : Non-IDR coded slice (P-frame / B-frame)
  5  : IDR coded slice (keyframe)
  7  : Sequence Parameter Set (SPS)   — always precedes IDR
  8  : Picture Parameter Set (PPS)   — always precedes IDR
 24  : STAP-A (RFC 6184 §5.7.1)
 28  : FU-A   (RFC 6184 §5.8)

RTP parameters
───────────────
  PT        = 96   (dynamic; H264/90000)
  Clock     = 90000 Hz
  TS inc    = 90000 / fps   (e.g. 3000 at 30 fps)

Frame types and typical sizes (synthetic, no real encoder)
────────────────────────────────────────────────────────────
  Resolution / bitrate  │  IDR        │  P-frame   │  B-frame
  ─────────────────────────────────────────────────────────
  1080p  8 Mbps         │ 200–600 KB  │  20–50 KB  │  8–25 KB
  720p   4 Mbps         │  80–250 KB  │   8–20 KB  │  3–10 KB
  480p   1.5 Mbps       │  30–100 KB  │   3–8 KB   │  1–4 KB
  360p   0.8 Mbps       │  15–50 KB   │   1–4 KB   │  0.5–2 KB
  240p   0.4 Mbps       │   8–25 KB   │  0.5–2 KB  │  0.2–1 KB

MTU / fragmentation
────────────────────
  RTP payload MTU = 1400 bytes (fits GTP-U / Ethernet / LTE safely)
  NALs > 1400 bytes → FU-A fragmentation
  SPS + PPS at start of IDR → STAP-A aggregation
"""

from __future__ import annotations

import os
import random
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Iterator


# ── RTP constants ─────────────────────────────────────────────────────────────

H264_PT         = 96       # dynamic
H264_CLOCK_RATE = 90000    # Hz
H264_FPS_DEFAULT = 30

RTP_MTU = 1400             # bytes — safe payload MTU


# ── NAL unit types ────────────────────────────────────────────────────────────

class NALType(IntEnum):
    NON_IDR  = 1
    IDR      = 5
    SPS      = 7
    PPS      = 8
    STAP_A   = 24
    FU_A     = 28


# ── Video profiles ────────────────────────────────────────────────────────────

@dataclass
class H264Profile:
    """
    Describes a video encoding profile for synthetic frame generation.

    name         : human-readable name
    bitrate_kbps : target bitrate
    fps          : frames per second
    idr_min_kb   : minimum IDR (keyframe) size in KB
    idr_max_kb   : maximum IDR size in KB
    p_min_kb     : minimum P-frame size in KB
    p_max_kb     : maximum P-frame size in KB
    b_min_kb     : minimum B-frame size in KB
    b_max_kb     : maximum B-frame size in KB
    keyframe_interval : IDR every N frames (2 seconds at fps)
    """
    name:              str
    bitrate_kbps:      int
    fps:               int
    idr_min_kb:        float
    idr_max_kb:        float
    p_min_kb:          float
    p_max_kb:          float
    b_min_kb:          float
    b_max_kb:          float
    keyframe_interval: int   = field(default=60)   # 2 s × 30 fps


# Preset profiles — match common streaming bitrate ladders
H264_PROFILES: dict[str, H264Profile] = {
    "240p":  H264Profile("240p",    400,  30,   8,  25,  0.5,  2.0, 0.2, 1.0),
    "360p":  H264Profile("360p",    800,  30,  15,  50,  1.0,  4.0, 0.5, 2.0),
    "480p":  H264Profile("480p",   1500,  30,  30, 100,  3.0,  8.0, 1.0, 4.0),
    "720p":  H264Profile("720p",   4000,  30,  80, 250,  8.0, 20.0, 3.0,10.0),
    "1080p": H264Profile("1080p",  8000,  30, 200, 600, 20.0, 50.0, 8.0,25.0),
}


def get_profile(name: str) -> H264Profile:
    return H264_PROFILES.get(name.lower(), H264_PROFILES["720p"])


# ── Timestamp increment ───────────────────────────────────────────────────────

def ts_increment(fps: int = H264_FPS_DEFAULT) -> int:
    """RTP timestamp increment per video frame at H.264's 90 kHz clock."""
    return H264_CLOCK_RATE // fps


# ── SPS / PPS builders ────────────────────────────────────────────────────────

def _synthetic_sps(profile: H264Profile) -> bytes:
    """
    Minimal synthetic SPS NAL.
    Real SPS encodes resolution, profile, level, etc. via RBSP bit syntax.
    For traffic simulation we use a fixed-size random blob with correct NAL header.
    """
    nal_header = bytes([NALType.SPS & 0x1F])   # forbidden=0, NRI=0, type=7
    return nal_header + os.urandom(random.randint(16, 32))


def _synthetic_pps(profile: H264Profile) -> bytes:
    """Minimal synthetic PPS NAL."""
    nal_header = bytes([NALType.PPS & 0x1F])
    return nal_header + os.urandom(random.randint(4, 8))


# ── Frame body builder ────────────────────────────────────────────────────────

def _nal_body(nal_type: NALType, size_bytes: int) -> bytes:
    """
    Build a synthetic NAL unit of the given type.
    NAL header = forbidden(0) | NRI(2 bits) | type(5 bits)
    NRI = 3 for IDR/SPS/PPS (high importance), 1 for P/B frames.
    """
    nri = 3 if nal_type in (NALType.IDR, NALType.SPS, NALType.PPS) else 1
    header = bytes([(nri << 5) | (int(nal_type) & 0x1F)])
    return header + os.urandom(max(0, size_bytes - 1))


# ── FU-A packetizer ───────────────────────────────────────────────────────────

def _fua_fragments(nal: bytes, mtu: int = RTP_MTU) -> list[bytes]:
    """
    Fragment a NAL unit > mtu into FU-A packets (RFC 6184 §5.8).

    Each FU-A packet:
      Byte 0: FU indicator  = F(1) | NRI(2) | 28(5)
      Byte 1: FU header     = S(1) | E(1) | R(1) | nal_type(5)
      Byte 2…: payload fragment
    """
    if len(nal) <= mtu:
        return [nal]

    nal_header  = nal[0]
    nri         = (nal_header >> 5) & 0x03
    nal_type    = nal_header & 0x1F
    fu_indicator = (nri << 5) | int(NALType.FU_A)

    payload     = nal[1:]       # skip NAL header (goes into FU header)
    frag_size   = mtu - 2       # 2 bytes FU overhead
    fragments   = []

    for i in range(0, len(payload), frag_size):
        chunk = payload[i: i + frag_size]
        is_start = (i == 0)
        is_end   = (i + frag_size >= len(payload))
        fu_header = ((1 if is_start else 0) << 7) | \
                    ((1 if is_end   else 0) << 6) | \
                    (nal_type & 0x1F)
        fragments.append(bytes([fu_indicator, fu_header]) + chunk)

    return fragments


# ── STAP-A builder ────────────────────────────────────────────────────────────

def _stap_a(nals: list[bytes]) -> bytes:
    """
    Aggregate multiple small NALs into a STAP-A packet (RFC 6184 §5.7.1).
    STAP-A byte 0: F(1) | NRI(2) | 24(5)
    Each NAL: uint16 length + NAL data
    """
    stap_header = bytes([int(NALType.STAP_A) & 0x1F])
    body = bytearray()
    for nal in nals:
        body += struct.pack("!H", len(nal)) + nal
    return stap_header + bytes(body)


# ── Main frame → RTP packets generator ───────────────────────────────────────

def build_rtp_h264_packets(
    seq:       int,
    timestamp: int,
    ssrc:      int,
    frame_type: str,       # "IDR" | "P" | "B"
    profile:    H264Profile,
    marker_on_last: bool = True,
) -> list[tuple[bytes, int, int]]:
    """
    Build all RTP packets for one H.264 video frame.

    Returns a list of (rtp_packet_bytes, next_seq, timestamp) tuples.
    For FU-A, a single NAL generates multiple RTP packets; they share the
    same RTP timestamp but advance the sequence number.

    rtp_packet = 12-byte RTP header + payload
    """
    ft = frame_type.upper()

    # ── Step 1: generate NAL(s) ───────────────────────────────────────────────
    if ft == "IDR":
        # IDR frame: SPS + PPS + IDR NAL → aggregate SPS/PPS in STAP-A
        sps       = _synthetic_sps(profile)
        pps       = _synthetic_pps(profile)
        idr_size  = int(random.uniform(profile.idr_min_kb, profile.idr_max_kb) * 1024)
        idr_nal   = _nal_body(NALType.IDR, idr_size)
        nals      = [_stap_a([sps, pps]), idr_nal]
    elif ft == "B":
        b_size = int(random.uniform(profile.b_min_kb, profile.b_max_kb) * 1024)
        nals   = [_nal_body(NALType.NON_IDR, b_size)]
    else:  # P-frame (default)
        p_size = int(random.uniform(profile.p_min_kb, profile.p_max_kb) * 1024)
        nals   = [_nal_body(NALType.NON_IDR, p_size)]

    # ── Step 2: packetize each NAL ────────────────────────────────────────────
    rtp_packets: list[tuple[bytes, int, int]] = []
    cur_seq = seq

    for nal_idx, nal in enumerate(nals):
        fragments = _fua_fragments(nal, RTP_MTU)
        n_frags   = len(fragments)
        is_last_nal = (nal_idx == len(nals) - 1)

        for frag_idx, payload in enumerate(fragments):
            is_last_pkt = is_last_nal and (frag_idx == n_frags - 1)
            marker = marker_on_last and is_last_pkt

            pkt = _rtp_header(seq=cur_seq & 0xFFFF,
                              ts=timestamp & 0xFFFFFFFF,
                              ssrc=ssrc,
                              pt=H264_PT,
                              marker=marker) + payload
            rtp_packets.append((pkt, cur_seq, timestamp))
            cur_seq += 1

    return rtp_packets, cur_seq, timestamp


def _rtp_header(seq: int, ts: int, ssrc: int, pt: int, marker: bool) -> bytes:
    """Assemble 12-byte RTP fixed header (RFC 3550 §5.1)."""
    v_p_x_cc = 0x80                           # V=2, P=0, X=0, CC=0
    m_pt     = ((1 if marker else 0) << 7) | (pt & 0x7F)
    return struct.pack(">BBHII", v_p_x_cc, m_pt, seq, ts, ssrc)


# ── Codec descriptor ─────────────────────────────────────────────────────────

def codec_info(profile_name: str = "720p", fps: int = 30) -> dict:
    p = get_profile(profile_name)
    return {
        "codec":           "H.264 (AVC)",
        "profile":         p.name,
        "bitrate_kbps":    p.bitrate_kbps,
        "fps":             fps,
        "ts_increment":    ts_increment(fps),
        "payload_type":    f"PT={H264_PT} dynamic",
        "clock_rate":      H264_CLOCK_RATE,
        "keyframe_interval": p.keyframe_interval,
        "rtp_mtu":         RTP_MTU,
        "standard":        "RFC 6184 / ITU-T H.264",
    }
