"""
Opus Codec Simulation — RFC 7587

Generates RFC 7587-conformant Opus RTP payloads for WebRTC and IMS testing.

Opus TOC byte (RFC 6716 §3.1)
──────────────────────────────
  Bits 7-3 : config  (5 bits)  — bandwidth + mode + frame size
  Bit  2   : stereo  (1 bit)
  Bits 1-0 : code    (2 bits)  — 0=1 frame, 1=2 same-size, 2=2 diff-size, 3=N frames

Config space (RFC 6716 §3.1 Table 2, 20ms frames only — most common):
  12 : SILK  NB  (narrowband  8 kHz) 20ms
  13 : SILK  MB  (mediumband 12 kHz) 20ms
  14 : SILK  WB  (wideband   16 kHz) 20ms
  16 : HYBRID SWB (24 kHz)           20ms
  18 : HYBRID FB  (fullband  48 kHz) 20ms
  20 : CELT  NB  (narrowband  8 kHz) 20ms
  28 : CELT  FB  (fullband   48 kHz) 20ms

Clock rates & frame sizes
──────────────────────────
  All Opus RTP streams use a 48 kHz RTP clock regardless of actual bandwidth.
  For 20ms frames: RTP timestamp increment = 48000 × 0.020 = 960 samples.

Bitrate → payload size relationship (CBR approximation)
──────────────────────────────────────────────────────────
  payload_bytes ≈ bitrate_bps × frame_duration_s / 8
  6  kbps × 0.020 / 8 =  15 bytes   (very low bitrate)
  16 kbps × 0.020 / 8 =  40 bytes   (narrowband voice)
  24 kbps × 0.020 / 8 =  60 bytes   (wideband voice, Hangouts/Meet default)
  32 kbps × 0.020 / 8 =  80 bytes   (HD voice)
  48 kbps × 0.020 / 8 = 120 bytes   (high-quality voice / mono music)
  64 kbps × 0.020 / 8 = 160 bytes   (stereo voice)
 128 kbps × 0.020 / 8 = 320 bytes   (stereo music)

DTX (Discontinuous Transmission)
──────────────────────────────────
  During silence Opus sends Comfort Noise (CN) frames: 1–3 bytes.
  DTX_FRAME_BYTES = 2 bytes (minimum CN packet).

WebRTC defaults
────────────────
  PT = 111, clock = 48000, 1 channel, 20ms ptime, ~32 kbps
"""

from __future__ import annotations

import os
import struct
from enum import IntEnum


# ── RTP clock ────────────────────────────────────────────────────────────────

OPUS_PT          = 111        # dynamic PT used by Chrome / Firefox WebRTC
OPUS_CLOCK_RATE  = 48000      # Hz (always 48kHz per RFC 7587 §7)
OPUS_PTIME_MS    = 20         # ms (standard ptime)
OPUS_TS_INC      = 960        # samples per 20ms frame at 48 kHz

# ── Config (bandwidth × mode × frame size) ───────────────────────────────────

class OpusConfig(IntEnum):
    """RFC 6716 §3.1 Table 2 — selected 20ms configs."""
    SILK_NB   = 12    # SILK  narrowband  20ms   ~16 kbps
    SILK_MB   = 13    # SILK  mediumband  20ms   ~16 kbps
    SILK_WB   = 14    # SILK  wideband    20ms   ~20 kbps
    HYBRID_SWB = 16   # HYBRID superwideband 20ms ~24 kbps
    HYBRID_FB  = 18   # HYBRID fullband   20ms   ~32 kbps
    CELT_NB   = 20    # CELT  narrowband  20ms   ~32 kbps
    CELT_FB   = 28    # CELT  fullband    20ms   ~64 kbps


# ── Bitrate profiles ──────────────────────────────────────────────────────────

class OpusBitrate(IntEnum):
    """Common Opus bitrates in kbps (approximate CBR)."""
    VERY_LOW  =   6
    LOW       =  12
    VOICE_NB  =  16
    VOICE_WB  =  24   # typical wideband voice (Zoom, Teams)
    VOICE_FB  =  32   # fullband voice (WebRTC default)
    HIFI_MONO =  48
    HIFI_STEREO = 64
    MUSIC     = 128


# Bitrate → recommended config (heuristic)
_BITRATE_TO_CONFIG: dict[int, int] = {
    6:   OpusConfig.SILK_NB,
    12:  OpusConfig.SILK_NB,
    16:  OpusConfig.SILK_WB,
    24:  OpusConfig.SILK_WB,
    32:  OpusConfig.HYBRID_FB,
    48:  OpusConfig.CELT_FB,
    64:  OpusConfig.CELT_FB,
    128: OpusConfig.CELT_FB,
}

# Bitrate → approximate CBR payload size per 20ms frame (bytes)
def _payload_size(bitrate_kbps: int, ptime_ms: int = 20) -> int:
    return max(2, (bitrate_kbps * 1000 * ptime_ms) // (8 * 1000))


# ── DTX ───────────────────────────────────────────────────────────────────────

DTX_FRAME_BYTES = 2   # minimal Comfort Noise packet during silence


# ── Payload builders ──────────────────────────────────────────────────────────

def opus_toc(config: int, stereo: bool = False, frame_count_code: int = 0) -> int:
    """
    Build the Opus TOC byte (RFC 6716 §3.1).
    config           : OpusConfig value (5 bits)
    stereo           : True for stereo streams
    frame_count_code : 0 = 1 frame; 1 = 2 CBR frames; 3 = arbitrary N
    """
    return ((config & 0x1F) << 3) | ((1 if stereo else 0) << 2) | (frame_count_code & 0x03)


def opus_payload(bitrate_kbps: int = 32,
                 stereo:       bool = False,
                 ptime_ms:     int  = 20,
                 config:       int  = None,
                 dtx:          bool = False) -> bytes:
    """
    Generate a synthetic Opus payload for one frame.

    bitrate_kbps : target bitrate (determines payload size)
    stereo       : True for stereo streams
    ptime_ms     : frame duration (affects payload size)
    config       : explicit OpusConfig override; None = auto-select from bitrate
    dtx          : True = generate a silence/CN frame (2 bytes)

    Returns bytes: TOC byte + synthetic speech data
    """
    if dtx:
        toc = opus_toc(OpusConfig.SILK_NB, stereo=False, frame_count_code=0)
        return bytes([toc]) + b"\x00"   # minimal CN frame

    cfg = config if config is not None else _BITRATE_TO_CONFIG.get(bitrate_kbps, OpusConfig.HYBRID_FB)
    toc = opus_toc(cfg, stereo=stereo, frame_count_code=0)  # code=0 → single frame

    speech_size = _payload_size(bitrate_kbps, ptime_ms)
    # Stereo roughly doubles the payload (simple approximation)
    if stereo:
        speech_size = int(speech_size * 1.8)

    return bytes([toc]) + os.urandom(speech_size)


def opus_dtx_payload() -> bytes:
    """Minimal Discontinuous Transmission (silence) Opus packet."""
    return opus_payload(dtx=True)


# ── Codec descriptor ─────────────────────────────────────────────────────────

def codec_info(bitrate_kbps: int = 32, stereo: bool = False) -> dict:
    """Return a human-readable descriptor dict (matches AMR codec_info format)."""
    cfg = _BITRATE_TO_CONFIG.get(bitrate_kbps, OpusConfig.HYBRID_FB)
    cfg_name = OpusConfig(cfg).name if cfg in [c.value for c in OpusConfig] else str(cfg)
    return {
        "codec":        f"Opus ({'stereo' if stereo else 'mono'})",
        "config":       cfg_name,
        "bitrate_kbps": bitrate_kbps,
        "frame_bytes":  _payload_size(bitrate_kbps),
        "payload_type": f"PT={OPUS_PT} dynamic",
        "sample_rate":  "48000 Hz",
        "ptime_ms":     OPUS_PTIME_MS,
        "standard":     "RFC 7587 / RFC 6716",
    }
