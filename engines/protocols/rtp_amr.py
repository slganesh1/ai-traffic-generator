"""
AMR RTP Payload Builder — RFC 4867 Octet-Aligned Format

Generates correctly-structured AMR-NB and AMR-WB RTP payloads for VoLTE testing.

Standards:
  RFC 4867        §4.4.2   Octet-aligned packing
  3GPP TS 26.101           AMR-NB codec (8 kHz, 20ms frames)
  3GPP TS 26.201           AMR-WB codec (16 kHz, 20ms frames)
  3GPP TS 26.114           IMS Multimedia Telephony — mandates AMR-WB preferred

Frame structure (octet-aligned, single frame per packet):

  ┌──────────────┐
  │  CMR  │R R R R│  ← CMR byte: codec mode request (4-bit) + reserved 1111
  ├─────────────-─┤
  │F│  FT   │Q│P P│  ← ToC byte: F=0 last, FT=mode(4-bit), Q=quality, PP=pad
  ├───────────────┤
  │  speech data  │  ← variable length per mode (see AMR_NB_FRAME_SIZES)
  └───────────────┘

AMR-NB modes (PT typically 96-127, SDP: AMR/8000):
  Mode 0: 4.75 kbps →  12 bytes/frame
  Mode 1: 5.15 kbps →  13 bytes/frame
  Mode 2: 5.90 kbps →  15 bytes/frame
  Mode 3: 6.70 kbps →  17 bytes/frame
  Mode 4: 7.40 kbps →  19 bytes/frame
  Mode 5: 7.95 kbps →  20 bytes/frame  (default for VoLTE)
  Mode 6: 10.2 kbps →  26 bytes/frame
  Mode 7: 12.2 kbps →  31 bytes/frame
  SID:    comfort noise → 5 bytes/frame

AMR-WB modes (PT typically 96-127, SDP: AMR-WB/16000):
  Mode 0: 6.60 kbps  → 17 bytes/frame
  Mode 1: 8.85 kbps  → 23 bytes/frame
  Mode 2: 12.65 kbps → 32 bytes/frame  (default for VoLTE HD)
  ...
  Mode 8: 23.85 kbps → 60 bytes/frame
  SID:                  5 bytes/frame
"""

import os
import struct
from enum import IntEnum


# ── AMR-NB frame sizes per mode (bytes, RFC 4867 Table 1) ─────────────────────

class AMRNBMode(IntEnum):
    MODE_475  = 0    # 4.75 kbps
    MODE_515  = 1    # 5.15 kbps
    MODE_590  = 2    # 5.90 kbps
    MODE_670  = 3    # 6.70 kbps
    MODE_740  = 4    # 7.40 kbps
    MODE_795  = 5    # 7.95 kbps  ← VoLTE default
    MODE_102  = 6    # 10.2 kbps
    MODE_122  = 7    # 12.2 kbps  ← EVS fallback
    SID       = 8    # Comfort noise

AMR_NB_FRAME_SIZES: dict[int, int] = {
    0: 12, 1: 13, 2: 15, 3: 17,
    4: 19, 5: 20, 6: 26, 7: 31,
    8:  5,                          # SID
}

# SDP payload type (dynamic, negotiated; 96 is common default)
AMR_NB_PT   = 96
AMR_NB_RATE = 8000    # Hz
AMR_NB_PTIME = 20     # ms

# ── AMR-WB frame sizes per mode (bytes, RFC 4867 Table 2) ─────────────────────

class AMRWBMode(IntEnum):
    MODE_660  = 0    # 6.60 kbps
    MODE_885  = 1    # 8.85 kbps
    MODE_1265 = 2    # 12.65 kbps  ← VoLTE HD default
    MODE_1425 = 3    # 14.25 kbps
    MODE_1585 = 4    # 15.85 kbps
    MODE_1825 = 5    # 18.25 kbps
    MODE_1985 = 6    # 19.85 kbps
    MODE_2305 = 7    # 23.05 kbps
    MODE_2385 = 8    # 23.85 kbps
    SID       = 9    # Comfort noise

AMR_WB_FRAME_SIZES: dict[int, int] = {
    0: 17, 1: 23, 2: 32, 3: 36,
    4: 40, 5: 46, 6: 50, 7: 58,
    8: 60,
    9:  5,   # SID
}

AMR_WB_PT    = 97
AMR_WB_RATE  = 16000   # Hz
AMR_WB_PTIME = 20      # ms
AMR_WB_TS_INC = 320    # samples per frame at 16kHz (20ms)


# ── CMR / ToC helpers ──────────────────────────────────────────────────────────

def _cmr_byte(cmr: int = 15) -> int:
    """
    CMR byte (RFC 4867 §4.4.2).
    cmr = 0–7 requests a specific mode; 15 = no preference.
    High nibble = CMR, low nibble = reserved 1111.
    """
    return ((cmr & 0x0F) << 4) | 0x0F


def _toc_byte(ft: int, q: int = 1, f: int = 0) -> int:
    """
    ToC byte (RFC 4867 §4.4.2).
    f  = 1 if more frames follow, 0 if last
    ft = frame type (0–8 for NB, 0–9 for WB)
    q  = quality bit (1 = good, 0 = damaged)
    """
    return ((f & 1) << 7) | ((ft & 0x0F) << 3) | ((q & 1) << 2)


# ── Payload generators ─────────────────────────────────────────────────────────

def amr_nb_payload(mode: int = AMRNBMode.MODE_795, q: int = 1) -> bytes:
    """
    Build an AMR-NB RFC 4867 octet-aligned RTP payload for one 20ms frame.
    Speech data is synthetic (OS urandom) — correct length for the given mode.
    """
    if mode not in AMR_NB_FRAME_SIZES:
        mode = AMRNBMode.MODE_795
    speech_bytes = AMR_NB_FRAME_SIZES[mode]
    cmr  = _cmr_byte(15)           # no codec mode request
    toc  = _toc_byte(mode, q=q, f=0)
    data = os.urandom(speech_bytes)
    return bytes([cmr, toc]) + data


def amr_wb_payload(mode: int = AMRWBMode.MODE_1265, q: int = 1) -> bytes:
    """
    Build an AMR-WB RFC 4867 octet-aligned RTP payload for one 20ms frame.
    """
    if mode not in AMR_WB_FRAME_SIZES:
        mode = AMRWBMode.MODE_1265
    speech_bytes = AMR_WB_FRAME_SIZES[mode]
    cmr  = _cmr_byte(15)
    toc  = _toc_byte(mode, q=q, f=0)
    data = os.urandom(speech_bytes)
    return bytes([cmr, toc]) + data


def amr_sid_payload(wideband: bool = False) -> bytes:
    """
    SID (Silence Insertion Descriptor) frame — sent during silence periods.
    5 bytes of comfort noise parameters per RFC 4867.
    """
    ft  = 9 if wideband else 8
    cmr = _cmr_byte(15)
    toc = _toc_byte(ft, q=1, f=0)
    return bytes([cmr, toc]) + os.urandom(5)


# ── Full RTP packet builder ────────────────────────────────────────────────────

def build_rtp_amr(
    seq:       int,
    timestamp: int,
    ssrc:      int,
    payload:   bytes,
    pt:        int   = AMR_NB_PT,
    marker:    bool  = False,
) -> bytes:
    """
    Assemble a complete RTP packet (RFC 3550 header + AMR payload).

     0                   1                   2                   3
     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |V=2|P|X|  CC   |M|     PT      |       sequence number         |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                           timestamp                           |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |           synchronization source (SSRC) identifier           |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """
    v_p_x_cc = 0x80                           # V=2, P=0, X=0, CC=0
    m_pt     = ((1 if marker else 0) << 7) | (pt & 0x7F)
    header   = struct.pack(">BBHII",
                           v_p_x_cc, m_pt,
                           seq & 0xFFFF,
                           timestamp & 0xFFFFFFFF,
                           ssrc & 0xFFFFFFFF)
    return header + payload


# ── Codec descriptor (for SDP / Inspector display) ────────────────────────────

def codec_info(codec: str, mode: int = None) -> dict:
    """Return human-readable codec descriptor for capture metadata."""
    if codec.upper() == "AMR-WB":
        m = mode if mode is not None else AMRWBMode.MODE_1265
        sz = AMR_WB_FRAME_SIZES.get(m, 32)
        rate_kbps = {0:6.6,1:8.85,2:12.65,3:14.25,4:15.85,5:18.25,6:19.85,7:23.05,8:23.85,9:0}.get(m,12.65)
        return {
            "codec":        "AMR-WB (G.722.2)",
            "mode":         m,
            "bitrate_kbps": rate_kbps,
            "frame_bytes":  sz,
            "payload_type": f"PT={AMR_WB_PT} dynamic",
            "sample_rate":  "16000 Hz",
            "ptime_ms":     20,
            "standard":     "3GPP TS 26.201 / RFC 4867",
        }
    else:  # AMR-NB default
        m = mode if mode is not None else AMRNBMode.MODE_795
        sz = AMR_NB_FRAME_SIZES.get(m, 20)
        rate_kbps = {0:4.75,1:5.15,2:5.9,3:6.7,4:7.4,5:7.95,6:10.2,7:12.2,8:0}.get(m,7.95)
        return {
            "codec":        "AMR-NB",
            "mode":         m,
            "bitrate_kbps": rate_kbps,
            "frame_bytes":  sz,
            "payload_type": f"PT={AMR_NB_PT} dynamic",
            "sample_rate":  "8000 Hz",
            "ptime_ms":     20,
            "standard":     "3GPP TS 26.101 / RFC 4867",
        }
