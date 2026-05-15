"""
Media & Streaming Engine

Unified engine for three transport tiers:

  Tier 1 — RTP audio/video streams
    ├─ AMR-NB / AMR-WB   (existing, VoLTE/IMS)
    ├─ Opus               (WebRTC / IMS HD voice)
    └─ H.264 / AVC        (video — single NAL, FU-A, STAP-A)

  Tier 2 — Adaptive bitrate streaming (HTTP-based)
    ├─ HLS  (HTTP Live Streaming — Apple / RFC 8216)
    └─ DASH (Dynamic Adaptive Streaming over HTTP — ISO/IEC 23009-1)

  Tier 3 — Jitter buffer analysis
    └─ AdaptiveJitterBuffer + ITU-T G.107 MOS estimation

─────────────────────────────────────────────────────────────────────────────
HLS simulation flow
───────────────────
  1. GET /master.m3u8           → pick rendition (ABR tier)
  2. GET /360p/playlist.m3u8   → read segment URLs
  3. GET /360p/seg001.ts × N   → download segments (simulated size + delay)
  4. ABR decision after every segment: switch rendition if bandwidth changes

DASH simulation flow
─────────────────────
  1. GET /manifest.mpd          → parse representation list
  2. GET /video/init.mp4        → initialization segment
  3. GET /video/seg-1.m4s × N  → media segments
  4. ABR decision after every segment

ABR algorithm
──────────────
  Simulated "bandwidth" starts at full_bw_kbps and is modulated by the
  chosen network condition (excellent / good / fair / poor).
  After each segment the effective throughput is compared to the next-higher
  rendition's bitrate; if download was slow a lower rendition is selected.

─────────────────────────────────────────────────────────────────────────────
RTP codec summary
──────────────────
  Codec    │ PT  │ Clock  │ ptime │ TS-inc │ Typical use
  ─────────────────────────────────────────────────────────────────────────
  AMR-NB   │  96 │  8000  │ 20ms  │   160  │ VoLTE narrow-band voice
  AMR-WB   │  97 │ 16000  │ 20ms  │   320  │ VoLTE HD voice
  Opus     │ 111 │ 48000  │ 20ms  │   960  │ WebRTC / IMS wideband
  H.264    │  96 │ 90000  │ 1/fps │  3000  │ Video conferencing / IPTV
"""

from __future__ import annotations

import random
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture

from engines.protocols.rtp_models import (
    build_impairment,
    BernoulliLoss, GilbertElliottLoss,
    GaussianJitter, ParetoJitter,
    RTPStreamStats,
)
from engines.protocols.rtcp import SSRCManager, build_compound_sr, build_compound_bye
from engines.protocols.rtp_amr import (
    AMRNBMode, AMRWBMode,
    AMR_NB_PT, AMR_WB_PT, AMR_NB_RATE, AMR_WB_RATE,
    amr_nb_payload, amr_wb_payload, amr_sid_payload,
    build_rtp_amr, codec_info as amr_codec_info,
)
from engines.protocols.opus import (
    OPUS_PT, OPUS_CLOCK_RATE, OPUS_TS_INC,
    opus_payload, opus_dtx_payload,
    codec_info as opus_codec_info,
)
from engines.protocols.h264 import (
    H264_PT, H264_CLOCK_RATE,
    H264Profile, get_profile as h264_profile,
    build_rtp_h264_packets, ts_increment as h264_ts_inc,
    codec_info as h264_codec_info,
)
from engines.protocols.jitter_buffer import (
    AdaptiveJitterBuffer, RTPPacketEvent,
    simulate_jitter_buffer, JitterBufferKPI,
    mos_label,
)


# ══════════════════════════════════════════════════════════════════════════════
# ABR streaming — shared data structures
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class Rendition:
    """One quality tier in an HLS / DASH stream."""
    name:         str          # "360p", "720p", etc.
    bitrate_kbps: int          # target encoding bitrate
    width:        int
    height:       int

    @property
    def bitrate_bps(self) -> int:
        return self.bitrate_kbps * 1000


# Standard bitrate ladder (matching most CDN / OTT defaults)
ABR_LADDER: list[Rendition] = [
    Rendition("240p",    400,  426,  240),
    Rendition("360p",    800,  640,  360),
    Rendition("480p",   1500,  854,  480),
    Rendition("720p",   4000, 1280,  720),
    Rendition("1080p",  8000, 1920, 1080),
]


@dataclass
class ABRStats:
    """Adaptive bitrate streaming KPIs."""
    protocol:           str   = ""
    total_segments:     int   = 0
    bitrate_switches:   int   = 0
    rebuffer_events:    int   = 0
    rebuffer_total_ms:  float = 0.0
    avg_bitrate_kbps:   float = 0.0
    peak_bitrate_kbps:  int   = 0
    min_bitrate_kbps:   int   = 0
    startup_delay_ms:   float = 0.0
    total_bytes:        int   = 0
    total_duration_ms:  float = 0.0

    def as_dict(self) -> dict:
        return {
            "protocol":           self.protocol,
            "total_segments":     self.total_segments,
            "bitrate_switches":   self.bitrate_switches,
            "rebuffer_events":    self.rebuffer_events,
            "rebuffer_total_ms":  round(self.rebuffer_total_ms, 1),
            "avg_bitrate_kbps":   round(self.avg_bitrate_kbps, 1),
            "peak_bitrate_kbps":  self.peak_bitrate_kbps,
            "min_bitrate_kbps":   self.min_bitrate_kbps,
            "startup_delay_ms":   round(self.startup_delay_ms, 1),
            "total_bytes":        self.total_bytes,
            "total_duration_ms":  round(self.total_duration_ms, 1),
        }


# ══════════════════════════════════════════════════════════════════════════════
# Bandwidth simulator
# ══════════════════════════════════════════════════════════════════════════════

class _BandwidthSimulator:
    """
    Produces a simulated network throughput sample (kbps) modulated by a
    network condition preset.  Used by the ABR segment download model.
    """

    _PRESETS = {
        # (mean_kbps, stddev_kbps, min_kbps)
        "excellent": (20_000, 500,  18_000),
        "good":      (10_000, 1_000, 6_000),
        "fair":       (4_000, 1_000, 2_000),
        "poor":       (1_500,   500,   400),
        "mobile_4g":  (8_000, 2_000, 1_000),
        "mobile_3g":  (1_000,   300,   200),
        "wifi":      (15_000, 3_000, 2_000),
    }

    def __init__(self, condition: str = "good", initial_kbps: int = 0):
        mean, std, mn = self._PRESETS.get(condition, self._PRESETS["good"])
        self._mean = initial_kbps if initial_kbps > 0 else mean
        self._std  = std
        self._min  = mn

    def sample(self) -> int:
        """Return a bandwidth sample (kbps)."""
        v = max(self._min, int(random.gauss(self._mean, self._std)))
        # Slight autocorrelation (bandwidth is sticky)
        self._mean = int(0.8 * self._mean + 0.2 * v)
        return v


# ══════════════════════════════════════════════════════════════════════════════
# HLS engine
# ══════════════════════════════════════════════════════════════════════════════

def run_hls(
    target_ip:      str,
    port:           int   = 80,
    stream_path:    str   = "/live/master.m3u8",
    segment_count:  int   = 10,
    segment_dur_s:  float = 6.0,
    condition:      str   = "good",
    start_rendition: str  = "360p",
    ladder:         list  = None,
    timeout:        float = 5.0,
    ue_id:          str   = "hls0",
    simulate_only:  bool  = True,
) -> ABRStats:
    """
    Simulate an HLS adaptive bitrate session.

    simulate_only=True  : no real TCP connections — measures and models only.
    simulate_only=False : sends real HTTP/1.1 GET requests (requires a live server).

    ABR decisions are taken after each segment based on measured (or simulated)
    download throughput vs. the next rendition's bitrate requirement.
    """
    from engines.state_machines.http_sm import HTTPSessionMachine
    from engines.payload_realism import PayloadProfile

    _ladder = ladder or ABR_LADDER
    bw      = _BandwidthSimulator(condition=condition)
    stats   = ABRStats(protocol="HLS")
    t_start = time.monotonic()

    # Pick initial rendition
    cur_rend = next((r for r in _ladder if r.name == start_rendition), _ladder[1])
    bitrate_history: list[int] = []

    log("INFO", "HLS",
        f"[{ue_id}] Starting HLS  → {target_ip}:{port}  "
        f"segments={segment_count}  cond={condition}  "
        f"start={cur_rend.name}  simulate={simulate_only}")

    # ── Startup: fetch master playlist ──────────────────────────────────────
    manifest_bytes = _simulate_manifest_fetch(
        target_ip, port, stream_path, timeout, ue_id, simulate_only,
        expected_size=512
    )
    stats.startup_delay_ms = (time.monotonic() - t_start) * 1000
    log("DEBUG", "HLS",
        f"[{ue_id}] Master playlist → {len(manifest_bytes)}B "
        f"startup={stats.startup_delay_ms:.0f}ms")

    # ── Variant playlist for initial rendition ──────────────────────────────
    variant_path = f"/{cur_rend.name}/playlist.m3u8"
    _simulate_manifest_fetch(
        target_ip, port, variant_path, timeout, ue_id, simulate_only,
        expected_size=256
    )

    # ── Segment download loop ────────────────────────────────────────────────
    prev_rend = cur_rend
    for seg_idx in range(1, segment_count + 1):
        seg_path = f"/{cur_rend.name}/seg{seg_idx:03d}.ts"
        seg_size_bytes = int(cur_rend.bitrate_bps * segment_dur_s / 8)

        t_seg = time.monotonic()
        bw_now = bw.sample()
        # Simulated download time = segment_size / available_bandwidth
        download_ms = (seg_size_bytes * 8 / (bw_now * 1000)) * 1000

        if simulate_only:
            time.sleep(min(0.01, download_ms / 1000))  # fast-forward
        else:
            _http_get_segment(target_ip, port, seg_path, timeout, ue_id)
            download_ms = (time.monotonic() - t_seg) * 1000

        stats.total_segments  += 1
        stats.total_bytes     += seg_size_bytes
        bitrate_history.append(cur_rend.bitrate_kbps)

        # Rebuffer check: if download_ms > segment_dur × 1000 → rebuffer
        segment_ms = segment_dur_s * 1000
        if download_ms > segment_ms:
            rb_ms = download_ms - segment_ms
            stats.rebuffer_events    += 1
            stats.rebuffer_total_ms  += rb_ms
            log("WARNING", "HLS",
                f"[{ue_id}]  seg{seg_idx:03d}  REBUFFER {rb_ms:.0f}ms  "
                f"bw={bw_now}kbps < bitrate={cur_rend.bitrate_kbps}kbps")
        else:
            log("DEBUG", "HLS",
                f"[{ue_id}]  seg{seg_idx:03d}  {cur_rend.name}  "
                f"dl={download_ms:.0f}ms  bw={bw_now}kbps  "
                f"size={seg_size_bytes//1024}KB")

        increment_packets()
        capture("HLS", target_ip, port,
            f"seg{seg_idx:03d} {cur_rend.name} {seg_size_bytes}B dl={download_ms:.0f}ms".encode())

        # ── ABR decision ──────────────────────────────────────────────────────
        next_rend = _abr_decision(cur_rend, bw_now, _ladder)
        if next_rend.name != cur_rend.name:
            stats.bitrate_switches += 1
            log("INFO", "HLS",
                f"[{ue_id}]  ABR switch: {cur_rend.name} → {next_rend.name}  "
                f"bw={bw_now}kbps")
            cur_rend = next_rend
            # Fetch new variant playlist
            _simulate_manifest_fetch(
                target_ip, port, f"/{cur_rend.name}/playlist.m3u8",
                timeout, ue_id, simulate_only, expected_size=256
            )

    stats.total_duration_ms  = (time.monotonic() - t_start) * 1000
    stats.avg_bitrate_kbps   = sum(bitrate_history) / len(bitrate_history) if bitrate_history else 0
    stats.peak_bitrate_kbps  = max(bitrate_history) if bitrate_history else 0
    stats.min_bitrate_kbps   = min(bitrate_history) if bitrate_history else 0

    log("INFO", "HLS",
        f"[{ue_id}]  Done  segs={stats.total_segments}  "
        f"rebuf={stats.rebuffer_events}  switches={stats.bitrate_switches}  "
        f"avg={stats.avg_bitrate_kbps:.0f}kbps  "
        f"total={stats.total_duration_ms:.0f}ms")
    return stats


# ══════════════════════════════════════════════════════════════════════════════
# DASH engine
# ══════════════════════════════════════════════════════════════════════════════

def run_dash(
    target_ip:      str,
    port:           int   = 80,
    stream_path:    str   = "/dash/manifest.mpd",
    segment_count:  int   = 10,
    segment_dur_s:  float = 4.0,
    condition:      str   = "good",
    start_rendition: str  = "360p",
    ladder:         list  = None,
    timeout:        float = 5.0,
    ue_id:          str   = "dash0",
    simulate_only:  bool  = True,
) -> ABRStats:
    """
    Simulate a DASH (ISO MPEG-DASH) adaptive bitrate session.

    DASH uses fMP4 segments (.m4s) and an XML MPD manifest.
    Segment duration is typically 2–4 seconds (shorter than HLS for lower latency).
    """
    _ladder = ladder or ABR_LADDER
    bw      = _BandwidthSimulator(condition=condition)
    stats   = ABRStats(protocol="DASH")
    t_start = time.monotonic()

    cur_rend = next((r for r in _ladder if r.name == start_rendition), _ladder[1])
    bitrate_history: list[int] = []

    log("INFO", "DASH",
        f"[{ue_id}] Starting DASH  → {target_ip}:{port}  "
        f"segments={segment_count}  cond={condition}  "
        f"start={cur_rend.name}  simulate={simulate_only}")

    # ── MPD manifest ────────────────────────────────────────────────────────
    _simulate_manifest_fetch(
        target_ip, port, stream_path, timeout, ue_id, simulate_only,
        expected_size=2048
    )
    stats.startup_delay_ms = (time.monotonic() - t_start) * 1000

    # ── Initialization segment ───────────────────────────────────────────────
    init_path = f"/dash/{cur_rend.name}/init.mp4"
    init_size = 1024   # typical fMP4 moov box
    _simulate_manifest_fetch(
        target_ip, port, init_path, timeout, ue_id, simulate_only,
        expected_size=init_size
    )
    stats.total_bytes += init_size

    # ── Segment loop ─────────────────────────────────────────────────────────
    prev_rend = cur_rend
    for seg_idx in range(1, segment_count + 1):
        seg_path   = f"/dash/{cur_rend.name}/seg-{seg_idx}.m4s"
        seg_size   = int(cur_rend.bitrate_bps * segment_dur_s / 8)

        t_seg  = time.monotonic()
        bw_now = bw.sample()
        download_ms = (seg_size * 8 / (bw_now * 1000)) * 1000

        if simulate_only:
            time.sleep(min(0.01, download_ms / 1000))
        else:
            _http_get_segment(target_ip, port, seg_path, timeout, ue_id)
            download_ms = (time.monotonic() - t_seg) * 1000

        stats.total_segments  += 1
        stats.total_bytes     += seg_size
        bitrate_history.append(cur_rend.bitrate_kbps)

        segment_ms = segment_dur_s * 1000
        if download_ms > segment_ms:
            rb_ms = download_ms - segment_ms
            stats.rebuffer_events   += 1
            stats.rebuffer_total_ms += rb_ms
            log("WARNING", "DASH",
                f"[{ue_id}]  seg-{seg_idx}  REBUFFER {rb_ms:.0f}ms  "
                f"bw={bw_now}kbps")
        else:
            log("DEBUG", "DASH",
                f"[{ue_id}]  seg-{seg_idx}  {cur_rend.name}  "
                f"dl={download_ms:.0f}ms  bw={bw_now}kbps  "
                f"size={seg_size//1024}KB")

        increment_packets()
        capture("DASH", target_ip, port,
            f"seg-{seg_idx} {cur_rend.name} {seg_size}B dl={download_ms:.0f}ms".encode())

        # ── ABR decision ──────────────────────────────────────────────────────
        next_rend = _abr_decision(cur_rend, bw_now, _ladder)
        if next_rend.name != cur_rend.name:
            stats.bitrate_switches += 1
            log("INFO", "DASH",
                f"[{ue_id}]  ABR switch: {cur_rend.name} → {next_rend.name}  "
                f"bw={bw_now}kbps")
            cur_rend = next_rend
            # Fetch new initialization segment on rendition switch (DASH requirement)
            new_init = f"/dash/{cur_rend.name}/init.mp4"
            _simulate_manifest_fetch(
                target_ip, port, new_init, timeout, ue_id, simulate_only,
                expected_size=init_size
            )
            stats.total_bytes += init_size

    stats.total_duration_ms  = (time.monotonic() - t_start) * 1000
    stats.avg_bitrate_kbps   = sum(bitrate_history) / len(bitrate_history) if bitrate_history else 0
    stats.peak_bitrate_kbps  = max(bitrate_history) if bitrate_history else 0
    stats.min_bitrate_kbps   = min(bitrate_history) if bitrate_history else 0

    log("INFO", "DASH",
        f"[{ue_id}]  Done  segs={stats.total_segments}  "
        f"rebuf={stats.rebuffer_events}  switches={stats.bitrate_switches}  "
        f"avg={stats.avg_bitrate_kbps:.0f}kbps  "
        f"total={stats.total_duration_ms:.0f}ms")
    return stats


# ══════════════════════════════════════════════════════════════════════════════
# Enhanced RTP engine — Opus + H.264 + AMR
# ══════════════════════════════════════════════════════════════════════════════

def start_rtp_media(
    target_ip:    str,
    port:         int   = 5004,
    codec:        str   = "opus",       # "opus" | "h264" | "amr-nb" | "amr-wb"
    packets:      int   = 200,
    condition:    str   = "good",
    # Opus-specific
    opus_bitrate: int   = 32,           # kbps
    opus_stereo:  bool  = False,
    opus_dtx:     bool  = False,        # enable DTX silence frames
    # H.264-specific
    h264_profile_name: str = "720p",
    h264_fps:     int   = 30,
    # AMR parameters (forwarded to rtp_engine)
    amr_mode:     int   = None,
    # Impairment
    jitter_ms:    float = None,
    loss_rate:    float = None,
    # Jitter buffer analysis
    run_jb_analysis: bool = True,
    ue_id:        str   = None,
    ssrc:         int   = None,
    call_id:      str   = "",
) -> dict:
    """
    Send a realistic RTP media stream and optionally run jitter buffer analysis.

    codec : "opus"   → RFC 7587 Opus (WebRTC / IMS)
            "h264"   → RFC 6184 H.264 FU-A / STAP-A / Single NAL
            "amr-nb" → RFC 4867 AMR-NB (falls back to rtp_engine.start_rtp)
            "amr-wb" → RFC 4867 AMR-WB (falls back to rtp_engine.start_rtp)

    Returns a dict with stream stats + optional jitter buffer KPIs.
    """
    codec_lc = codec.lower().replace("_", "-")

    # Delegate AMR streams to the existing rtp_engine for full RTCP support
    if "amr" in codec_lc:
        from engines.rtp_engine import start_rtp
        amr_codec = "AMR-WB" if "wb" in codec_lc else "AMR-NB"
        rtp_stats = start_rtp(
            target_ip  = target_ip,
            port       = port,
            packets    = packets,
            codec      = amr_codec,
            amr_mode   = amr_mode,
            condition  = condition,
            jitter_ms  = jitter_ms,
            loss_rate  = loss_rate,
            ue_id      = ue_id,
            ssrc       = ssrc,
            call_id    = call_id,
        )
        result = rtp_stats.summary()
        if run_jb_analysis:
            jb_kpi = _run_jitter_buffer_analysis(condition, jitter_ms, loss_rate, packets)
            result["jitter_buffer"] = jb_kpi.as_dict()
            result["mos_label"] = mos_label(jb_kpi.mos)
        return result

    if codec_lc == "opus":
        return _run_opus_stream(
            target_ip, port, packets, condition,
            opus_bitrate, opus_stereo, opus_dtx,
            jitter_ms, loss_rate, run_jb_analysis, ue_id or "opus0",
            ssrc=ssrc, call_id=call_id,
        )

    if codec_lc in ("h264", "h.264", "avc"):
        return _run_h264_stream(
            target_ip, port, packets, condition,
            h264_profile_name, h264_fps,
            jitter_ms, loss_rate, run_jb_analysis, ue_id or "h264_0",
            ssrc=ssrc, call_id=call_id,
        )

    raise ValueError(f"Unknown codec: {codec!r}. "
                     "Valid: opus | h264 | amr-nb | amr-wb")


# ── Opus stream sender ─────────────────────────────────────────────────────────

def _run_opus_stream(
    target_ip:    str,
    port:         int,
    packets:      int,
    condition:    str,
    bitrate_kbps: int,
    stereo:       bool,
    dtx:          bool,
    jitter_ms:    float | None,
    loss_rate:    float | None,
    run_jb:       bool,
    ue_id:        str,
    ssrc:         int | None = None,
    call_id:      str = "",
) -> dict:
    jitter_model, loss_model = build_impairment(condition)
    if jitter_ms is not None:
        jitter_model = GaussianJitter(20.0, sigma_ms=jitter_ms)
    if loss_rate is not None:
        loss_model = BernoulliLoss(loss_rate)

    stats     = RTPStreamStats()
    sock      = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ssrc      = int(ssrc) if ssrc else random.randint(1, 0xFFFFFFFF)
    seq       = random.randint(0, 0xFFFF)
    timestamp = random.randint(0, 0xFFFFFFFF)
    cinfo     = opus_codec_info(bitrate_kbps, stereo)

    log("INFO", "RTP/Opus",
        f"[{ue_id}] ▶ Opus {bitrate_kbps}kbps  "
        f"{'stereo' if stereo else 'mono'}  "
        f"→ {target_ip}:{port}  {packets}pkts  "
        f"{jitter_model.describe()}  {loss_model.describe()}"
        f"{'  DTX=on' if dtx else ''}")

    try:
        for i in range(packets):
            marker  = (i == 0)
            is_dtx  = dtx and (i % 8 == 7)
            payload = opus_dtx_payload() if is_dtx else opus_payload(
                bitrate_kbps=bitrate_kbps, stereo=stereo
            )

            if loss_model.is_lost():
                stats.record_lost()
                seq       = (seq + 1) & 0xFFFF
                timestamp = (timestamp + OPUS_TS_INC) & 0xFFFFFFFF
                delay = jitter_model.next_delay()
                time.sleep(max(0, delay))
                continue

            m_pt   = ((1 if marker else 0) << 7) | (OPUS_PT & 0x7F)
            header = struct.pack(">BBHII", 0x80, m_pt,
                                 seq & 0xFFFF,
                                 timestamp & 0xFFFFFFFF,
                                 ssrc & 0xFFFFFFFF)
            pkt = header + payload

            try:
                sock.sendto(pkt, (target_ip, port))
                increment_packets()
                stats.record_sent(timestamp)
                capture("RTP/Opus", target_ip, port, pkt[:32],
                        {"seq": seq, "ts": timestamp, "dtx": is_dtx,
                         "sz": len(pkt), "ssrc": f"0x{ssrc:08X}",
                         "call_id": call_id})
            except OSError as e:
                log("WARNING", "RTP/Opus", str(e))

            seq       = (seq + 1) & 0xFFFF
            timestamp = (timestamp + OPUS_TS_INC) & 0xFFFFFFFF
            delay     = jitter_model.next_delay()
            time.sleep(max(0, delay))

    finally:
        sock.close()

    s = stats.summary()
    log("INFO", "RTP/Opus",
        f"[{ue_id}] Done  sent={s['sent']} lost={s['lost']} "
        f"loss={s['loss_pct']}  jitter={s['jitter_ms']}ms")

    result = {**s, "codec": "Opus", "rtp_ssrc": ssrc, **cinfo}
    if run_jb:
        jb_kpi = _run_jitter_buffer_analysis(condition, jitter_ms,
                                              loss_rate, packets)
        result["jitter_buffer"] = jb_kpi.as_dict()
        result["mos_label"]     = mos_label(jb_kpi.mos)
    return result


# ── H.264 stream sender ────────────────────────────────────────────────────────

def _run_h264_stream(
    target_ip:    str,
    port:         int,
    frames:       int,
    condition:    str,
    profile_name: str,
    fps:          int,
    jitter_ms:    float | None,
    loss_rate:    float | None,
    run_jb:       bool,
    ue_id:        str,
    ssrc:         int | None = None,
    call_id:      str = "",
) -> dict:
    jitter_model, loss_model = build_impairment(condition)
    if jitter_ms is not None:
        jitter_model = GaussianJitter(1000.0 / fps, sigma_ms=jitter_ms)
    if loss_rate is not None:
        loss_model = BernoulliLoss(loss_rate)

    profile   = h264_profile(profile_name)
    ts_inc    = h264_ts_inc(fps)
    cinfo     = h264_codec_info(profile_name, fps)

    sock      = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ssrc      = int(ssrc) if ssrc else random.randint(1, 0xFFFFFFFF)
    seq       = random.randint(0, 0xFFFF)
    timestamp = random.randint(0, 0xFFFFFFFF)

    total_pkts_sent   = 0
    total_pkts_lost   = 0
    total_frames_sent = 0
    total_bytes_sent  = 0
    keyframe_interval = profile.keyframe_interval

    log("INFO", "RTP/H264",
        f"[{ue_id}] ▶ H.264 {profile.name}  {fps}fps  "
        f"{profile.bitrate_kbps}kbps  → {target_ip}:{port}  "
        f"{frames}frames  {jitter_model.describe()}  {loss_model.describe()}")

    try:
        for frame_idx in range(frames):
            # IDR every keyframe_interval frames, P otherwise
            # Simple pattern: IDR | P P P … | IDR | P P P …
            # No B-frames by default (simplest H.264 baseline profile)
            if frame_idx % keyframe_interval == 0:
                frame_type = "IDR"
            elif frame_idx % 4 == 3:
                frame_type = "B"
            else:
                frame_type = "P"

            rtp_packets, seq, _ = build_rtp_h264_packets(
                seq=seq, timestamp=timestamp, ssrc=ssrc,
                frame_type=frame_type, profile=profile,
            )

            for pkt, pkt_seq, pkt_ts in rtp_packets:
                if loss_model.is_lost():
                    total_pkts_lost += 1
                    continue
                try:
                    sock.sendto(pkt, (target_ip, port))
                    increment_packets()
                    total_pkts_sent  += 1
                    total_bytes_sent += len(pkt)
                except OSError as e:
                    log("WARNING", "RTP/H264", str(e))

            total_frames_sent += 1
            capture("RTP/H264", target_ip, port, b"",
                    {"frame": frame_idx, "type": frame_type,
                     "pkts": len(rtp_packets), "ssrc": f"0x{ssrc:08X}",
                     "call_id": call_id})

            timestamp = (timestamp + ts_inc) & 0xFFFFFFFF
            delay     = jitter_model.next_delay()
            time.sleep(max(0, delay))

    finally:
        sock.close()

    loss_pct = (total_pkts_lost / (total_pkts_sent + total_pkts_lost) * 100
                if (total_pkts_sent + total_pkts_lost) > 0 else 0.0)

    log("INFO", "RTP/H264",
        f"[{ue_id}] Done  frames={total_frames_sent}  "
        f"pkts_sent={total_pkts_sent}  loss={loss_pct:.2f}%  "
        f"bytes={total_bytes_sent}")

    result = {
        "sent":           total_pkts_sent,
        "lost":           total_pkts_lost,
        "loss_pct":       f"{loss_pct:.2f}%",
        "frames_sent":    total_frames_sent,
        "bytes_sent":     total_bytes_sent,
        "codec":          "H.264",
        "rtp_ssrc":       ssrc,
        **cinfo,
    }
    if run_jb:
        ptime_ms = 1000.0 / fps
        jb_kpi   = _run_jitter_buffer_analysis(
            condition, jitter_ms, loss_rate, frames,
            ptime_ms=ptime_ms, ie_max=10.0
        )
        result["jitter_buffer"] = jb_kpi.as_dict()
        result["mos_label"]     = mos_label(jb_kpi.mos)
    return result


# ── Jitter buffer analysis helper ─────────────────────────────────────────────

def _run_jitter_buffer_analysis(
    condition:  str,
    jitter_ms:  float | None,
    loss_rate:  float | None,
    num_packets: int,
    ptime_ms:   float = 20.0,
    ie_max:     float = 30.0,
) -> JitterBufferKPI:
    jitter_model, loss_model = build_impairment(condition)
    if jitter_ms is not None:
        jitter_model = GaussianJitter(ptime_ms, sigma_ms=jitter_ms)
    if loss_rate is not None:
        loss_model = BernoulliLoss(loss_rate)
    return simulate_jitter_buffer(
        num_packets  = num_packets,
        ptime_ms     = ptime_ms,
        loss_model   = loss_model,
        jitter_model = jitter_model,
    )


# ══════════════════════════════════════════════════════════════════════════════
# ABR helpers
# ══════════════════════════════════════════════════════════════════════════════

def _abr_decision(current: Rendition,
                  bw_kbps: int,
                  ladder: list[Rendition]) -> Rendition:
    """
    Simple throughput-based ABR:
      - Target the highest rendition whose bitrate ≤ 0.8 × available bandwidth
        (20% safety margin to avoid rebuffering on bandwidth fluctuations).
      - Upgrade is instant; downgrade is also instant (aggressive).
    """
    target_kbps = int(bw_kbps * 0.8)
    best = ladder[0]
    for r in ladder:
        if r.bitrate_kbps <= target_kbps:
            best = r
    return best


def _simulate_manifest_fetch(
    target_ip:     str,
    port:          int,
    path:          str,
    timeout:       float,
    ue_id:         str,
    simulate_only: bool,
    expected_size: int = 512,
) -> bytes:
    """Fetch or simulate a manifest/playlist request."""
    if simulate_only:
        # Simulate a fast manifest fetch (< 50ms)
        time.sleep(random.uniform(0.005, 0.050))
        increment_packets()
        capture("Manifest", target_ip, port,
                f"GET {path} (simulated, {expected_size}B)".encode())
        return b"#EXTM3U\n" + b"x" * (expected_size - 8)

    return _http_get_segment(target_ip, port, path, timeout, ue_id)


def _http_get_segment(target_ip: str, port: int,
                      path: str, timeout: float,
                      ue_id: str) -> bytes:
    """Real HTTP/1.1 GET request for one segment or manifest."""
    import socket as _socket
    try:
        s = _socket.create_connection((target_ip, port), timeout=timeout)
        req = (f"GET {path} HTTP/1.1\r\n"
               f"Host: {target_ip}:{port}\r\n"
               f"Connection: close\r\n"
               f"User-Agent: AI-TrafficGen-Media/1.0\r\n"
               f"Accept: */*\r\n\r\n")
        s.sendall(req.encode())
        increment_packets()

        buf = bytearray()
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
        s.close()

        # Strip HTTP headers
        sep = buf.find(b"\r\n\r\n")
        body = bytes(buf[sep + 4:]) if sep != -1 else bytes(buf)
        capture("HTTP", target_ip, port, body[:128], {"path": path})
        return body

    except OSError as exc:
        log("WARNING", "Media", f"[{ue_id}] HTTP GET {path} failed: {exc}")
        return b""


# ══════════════════════════════════════════════════════════════════════════════
# Unified entry point (for stateful_engine.py dispatch)
# ══════════════════════════════════════════════════════════════════════════════

def run_media(data: dict) -> dict:
    """
    Dispatch function for the stateful engine.

    data keys:
      media_type  : "rtp" | "hls" | "dash"
      target      : server/peer IP
      port        : UDP (RTP) or TCP (HLS/DASH)
      codec       : "opus" | "h264" | "amr-nb" | "amr-wb"
      condition   : "excellent" | "good" | "fair" | "poor"
      packets     : RTP packet count  (default 200)
      segment_count: HLS/DASH segment count (default 10)
      simulate_only: True = no real TCP connections (default True)
      … plus all codec-specific keys above
    """
    media_type = data.get("media_type", "rtp").lower()
    target     = data.get("target", "127.0.0.1")
    port       = int(data.get("port", 5004))
    condition  = data.get("condition", "good")
    ctx        = data.get("_session_context") or (
        (data.get("_session_contexts") or [{}])[0] if data.get("_session_contexts") else {}
    )
    ue_id      = data.get("ue_id") or ctx.get("ue_id", "media0")
    rtp_ssrc   = int(data.get("rtp_ssrc") or ctx.get("rtp_ssrc") or 0) or None
    call_id    = data.get("call_id") or ctx.get("sip_call_id", "")
    if ctx.get("rtp_remote_ip"):
        target = ctx["rtp_remote_ip"]
    if ctx.get("rtp_remote_port"):
        port = int(ctx["rtp_remote_port"])

    if media_type == "hls":
        stats = run_hls(
            target_ip      = target,
            port           = int(data.get("port", 80)),
            stream_path    = data.get("stream_path", "/live/master.m3u8"),
            segment_count  = int(data.get("segment_count", 10)),
            segment_dur_s  = float(data.get("segment_dur_s", 6.0)),
            condition      = condition,
            start_rendition= data.get("start_rendition", "360p"),
            timeout        = float(data.get("timeout", 5.0)),
            ue_id          = ue_id,
            simulate_only  = bool(data.get("simulate_only", True)),
        )
        return stats.as_dict()

    if media_type == "dash":
        stats = run_dash(
            target_ip      = target,
            port           = int(data.get("port", 80)),
            stream_path    = data.get("stream_path", "/dash/manifest.mpd"),
            segment_count  = int(data.get("segment_count", 10)),
            segment_dur_s  = float(data.get("segment_dur_s", 4.0)),
            condition      = condition,
            start_rendition= data.get("start_rendition", "360p"),
            timeout        = float(data.get("timeout", 5.0)),
            ue_id          = ue_id,
            simulate_only  = bool(data.get("simulate_only", True)),
        )
        return stats.as_dict()

    # Default: RTP
    return start_rtp_media(
        target_ip          = target,
        port               = port,
        codec              = data.get("codec", "opus"),
        packets            = int(data.get("packets", 200)),
        condition          = condition,
        opus_bitrate       = int(data.get("opus_bitrate", 32)),
        opus_stereo        = bool(data.get("opus_stereo", False)),
        opus_dtx           = bool(data.get("opus_dtx", False)),
        h264_profile_name  = data.get("h264_profile", "720p"),
        h264_fps           = int(data.get("h264_fps", 30)),
        amr_mode           = data.get("amr_mode"),
        jitter_ms          = data.get("jitter_ms"),
        loss_rate          = data.get("loss_rate"),
        run_jb_analysis    = bool(data.get("jitter_buffer_analysis", True)),
        ue_id              = ue_id,
        ssrc               = rtp_ssrc,
        call_id            = call_id,
    )
