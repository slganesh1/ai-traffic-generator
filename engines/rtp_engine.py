"""
Realistic RTP Engine

Generates VoLTE-grade RTP streams with:
  - AMR-NB (PT=96, 8kHz, 20ms) — 3GPP TS 26.101 / RFC 4867
  - AMR-WB (PT=97, 16kHz, 20ms) — 3GPP TS 26.201 / RFC 4867 (HD Voice)
  - G.711 PCMU/PCMA (PT=0/8) — legacy fallback
  - Configurable jitter: constant / uniform / gaussian / pareto
  - Configurable loss: bernoulli / gilbert-elliott / periodic
  - DTX: Discontinuous Transmission — SID frames during silence (3GPP TS 26.093)
  - RFC 3550 §A.8 interarrival jitter estimation (sender side)
  - Named network condition presets: voip_lab / excellent / good / fair / poor / handover
"""

import random
import socket
import struct
import time

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture

from engines.protocols.rtcp import (
    SSRCManager, build_compound_sr, build_compound_bye,
)
from engines.protocols.rtp_amr import (
    AMRNBMode, AMRWBMode,
    AMR_NB_PT, AMR_WB_PT, AMR_NB_RATE, AMR_WB_RATE,
    amr_nb_payload, amr_wb_payload, amr_sid_payload,
    build_rtp_amr, codec_info,
)
from engines.protocols.rtp_models import (
    ConstantJitter, UniformJitter, GaussianJitter, ParetoJitter,
    NullLoss, BernoulliLoss, GilbertElliottLoss, PeriodicLoss,
    build_impairment, RTPStreamStats,
)


# ── Codec constants ────────────────────────────────────────────────────────────

_CODEC_G711_PCMU = "G711_PCMU"
_CODEC_G711_PCMA = "G711_PCMA"
_CODEC_AMR_NB    = "AMR-NB"
_CODEC_AMR_WB    = "AMR-WB"

_G711_TS_INC = 160    # 20ms × 8kHz
_AMR_NB_TS_INC = 160  # 20ms × 8kHz
_AMR_WB_TS_INC = 320  # 20ms × 16kHz


# ── Jitter model factory ───────────────────────────────────────────────────────

def _make_jitter(cfg: dict, ptime_ms: float = 20.0):
    kind     = str(cfg.get("jitter_model", "gaussian")).lower()
    sigma    = float(cfg.get("jitter_ms", 5.0))
    if kind == "constant":
        return ConstantJitter(ptime_ms)
    elif kind == "uniform":
        return UniformJitter(ptime_ms, sigma)
    elif kind == "pareto":
        return ParetoJitter(ptime_ms, alpha=float(cfg.get("jitter_alpha", 3.0)),
                            scale_ms=sigma)
    else:  # gaussian (default)
        return GaussianJitter(ptime_ms, sigma)


def _make_loss(cfg: dict):
    kind = str(cfg.get("loss_model", "bernoulli")).lower()
    rate = float(cfg.get("loss_rate", 0.0))
    if kind == "gilbert" or kind == "gilbert-elliott":
        preset = cfg.get("loss_preset")
        return GilbertElliottLoss(
            alpha  = float(cfg.get("ge_alpha", 0.01)),
            beta   = float(cfg.get("ge_beta",  0.20)),
            p_g    = float(cfg.get("ge_p_g",   0.01)),
            p_b    = float(cfg.get("ge_p_b",   0.50)),
            preset = preset,
        )
    elif kind == "periodic":
        return PeriodicLoss(period=int(cfg.get("loss_period", 50)))
    elif kind == "none" or kind == "null":
        return NullLoss()
    else:  # bernoulli (default)
        return BernoulliLoss(rate)


# ── Per-packet payload generator ──────────────────────────────────────────────

def _make_payload(codec: str, mode: int, dtx: bool, seq: int) -> tuple[bytes, int]:
    """
    Return (payload_bytes, ts_increment).
    With DTX, 1 in 8 packets is a SID frame (silence period).
    """
    is_silence = dtx and (seq % 8 == 7)

    if codec == _CODEC_AMR_WB:
        payload    = amr_sid_payload(wideband=True) if is_silence else amr_wb_payload(mode)
        ts_inc     = _AMR_WB_TS_INC
    elif codec == _CODEC_AMR_NB:
        payload    = amr_sid_payload(wideband=False) if is_silence else amr_nb_payload(mode)
        ts_inc     = _AMR_NB_TS_INC
    elif codec == _CODEC_G711_PCMA:
        payload    = bytes(random.randint(0, 255) for _ in range(160))
        ts_inc     = _G711_TS_INC
    else:  # G.711 PCMU (default / fallback)
        payload    = bytes(random.randint(0, 255) for _ in range(160))
        ts_inc     = _G711_TS_INC

    return payload, ts_inc, is_silence


# ── Main public API ────────────────────────────────────────────────────────────

def start_rtp(
    target_ip:  str,
    port:       int   = 4000,
    packets:    int   = 100,
    codec:      str   = "AMR-NB",   # AMR-NB | AMR-WB | G711_PCMU | G711_PCMA
    amr_mode:   int   = None,       # None = default per codec
    condition:  str   = "good",     # named preset (overridden by explicit params)
    jitter_ms:  float = None,       # override preset jitter sigma
    loss_rate:  float = None,       # override preset loss rate
    loss_model: str   = None,       # override preset loss model
    dtx:        bool  = True,       # Discontinuous Transmission (SID frames)
    payload_type: int = None,       # override RTP PT (default per codec)
    ue_id:      str   = None,       # UE identifier for KPI reporting
    ssrc:       int   = None,       # canonical RTP SSRC for call correlation
    call_id:    str   = "",         # SIP Call-ID for capture correlation
    **kwargs,
):
    """
    Send a realistic RTP stream to (target_ip, port).

    Uses AMR-NB by default (VoLTE standard).
    Named conditions: voip_lab, excellent, good, fair, poor, handover
    """
    # ── Codec setup ───────────────────────────────────────────────────────────
    codec = codec.upper().replace("_", "-") if "_" in codec else codec.upper()
    if codec not in (_CODEC_AMR_NB, _CODEC_AMR_WB, _CODEC_G711_PCMU, _CODEC_G711_PCMA):
        codec = _CODEC_AMR_NB

    if codec == _CODEC_AMR_WB:
        pt      = payload_type or AMR_WB_PT
        mode    = amr_mode if amr_mode is not None else AMRWBMode.MODE_1265
        ptime   = 20.0
        ts_rate = AMR_WB_RATE
    elif codec == _CODEC_AMR_NB:
        pt      = payload_type or AMR_NB_PT
        mode    = amr_mode if amr_mode is not None else AMRNBMode.MODE_795
        ptime   = 20.0
        ts_rate = AMR_NB_RATE
    else:  # G.711
        pt      = payload_type or (0 if codec == _CODEC_G711_PCMU else 8)
        mode    = 0
        ptime   = 20.0
        ts_rate = 8000

    # ── Impairment models ─────────────────────────────────────────────────────
    jitter_model, loss_model_obj = build_impairment(condition)

    # Explicit overrides beat the preset
    if jitter_ms is not None:
        jitter_model = GaussianJitter(ptime, sigma_ms=jitter_ms)
    if loss_rate is not None:
        loss_model_obj = BernoulliLoss(loss_rate)
    if loss_model is not None:
        cfg = {"loss_model": loss_model, "loss_rate": loss_rate or 0.0, **kwargs}
        loss_model_obj = _make_loss(cfg)

    cinfo = codec_info(codec, mode) if codec in (_CODEC_AMR_NB, _CODEC_AMR_WB) else {
        "codec": codec, "payload_type": f"PT={pt}", "ptime_ms": 20,
    }
    log("INFO", "RTP",
        f"▶ {cinfo['codec']}  PT={pt}  → {target_ip}:{port}  "
        f"{packets}pkts  {jitter_model.describe()}  {loss_model_obj.describe()}"
        f"{'  DTX=on' if dtx else ''}")

    # ── Stream state ──────────────────────────────────────────────────────────
    seq         = random.randint(0, 0xFFFF)
    timestamp   = random.randint(0, 0xFFFFFFFF)
    stats       = RTPStreamStats()
    sock        = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ts_inc      = _AMR_WB_TS_INC if codec == _CODEC_AMR_WB else _AMR_NB_TS_INC
    rtcp_port   = port + 1
    mgr         = SSRCManager(sock)
    ssrc        = int(ssrc) if ssrc else mgr.ssrc
    cname       = kwargs.get("cname", f"rtpgen@{target_ip}")
    octet_count = 0

    # RTCP SR interval: every 50 packets (≈ 1 s at 20ms ptime)
    _RTCP_INTERVAL   = 50
    # Collision check interval: every 20 packets
    _COLL_INTERVAL   = 20

    try:
        for i in range(packets):
            marker = (i == 0)   # marker bit on first packet (RFC 3550 §5.3)

            # ── SSRC collision check ──────────────────────────────────────────
            if i > 0 and i % _COLL_INTERVAL == 0:
                if mgr.check_network(source_addr=(target_ip, rtcp_port)):
                    log("WARNING", "RTP",
                        f"SSRC collision detected (0x{ssrc:08X}) — resolving")
                    ssrc = mgr.resolve(
                        bye_fn=lambda s, r: sock.sendto(
                            build_compound_bye(s, r, cname),
                            (target_ip, rtcp_port)
                        ),
                        reason="SSRC collision"
                    )
                    seq = random.randint(0, 0xFFFF)   # restart sequence per §8.2
                    log("INFO", "RTP",
                        f"New SSRC=0x{ssrc:08X}  collisions={mgr.stats.collisions_detected}")

            # ── Build payload ─────────────────────────────────────────────────
            payload, ts_inc, is_sid = _make_payload(codec, mode, dtx, i)

            # ── Packet loss ───────────────────────────────────────────────────
            if loss_model_obj.is_lost():
                stats.record_lost()
                # Advance RTP sequence + timestamp even when lost
                # (receiver sees gap — exercises jitter buffer)
                seq       = (seq + 1) & 0xFFFF
                timestamp = (timestamp + ts_inc) & 0xFFFFFFFF
                # Jitter delay still applies (simulate real send attempt)
                delay = jitter_model.next_delay()
                time.sleep(max(0, delay))
                continue

            # ── Assemble and send ─────────────────────────────────────────────
            if codec in (_CODEC_AMR_NB, _CODEC_AMR_WB):
                pkt = build_rtp_amr(seq, timestamp, ssrc, payload, pt, marker)
            else:
                hdr = struct.pack(">BBHII",
                                  0x80,
                                  ((1 if marker else 0) << 7) | (pt & 0x7F),
                                  seq & 0xFFFF,
                                  timestamp & 0xFFFFFFFF,
                                  ssrc)
                pkt = hdr + payload

            try:
                sock.sendto(pkt, (target_ip, port))
                increment_packets()
                octet_count += len(payload)

                stats.record_sent(timestamp)

                # ── Capture metadata ─────────────────────────────────────────
                ge_state = (
                    f"GE={loss_model_obj._state}"
                    if isinstance(loss_model_obj, GilbertElliottLoss) else ""
                )
                capture("RTP", target_ip, port, pkt, {
                    **cinfo,
                    "seq":        seq & 0xFFFF,
                    "timestamp":  timestamp & 0xFFFFFFFF,
                    "ssrc":       f"0x{ssrc:08X}",
                    "call_id":    call_id,
                    "marker":     marker,
                    "sid_frame":  is_sid,
                    "pkt_size":   len(pkt),
                    "jitter_mdl": jitter_model.describe(),
                    "loss_mdl":   loss_model_obj.describe(),
                    **({"ge_state": ge_state} if ge_state else {}),
                })

            except OSError as e:
                log("WARNING", "RTP", str(e))

            seq       = (seq + 1) & 0xFFFF
            timestamp = (timestamp + ts_inc) & 0xFFFFFFFF

            # ── RTCP Sender Report ────────────────────────────────────────────
            if stats.sent > 0 and stats.sent % _RTCP_INTERVAL == 0:
                try:
                    rtcp_pkt = build_compound_sr(
                        ssrc, timestamp, stats.sent, octet_count, cname
                    )
                    sock.sendto(rtcp_pkt, (target_ip, rtcp_port))
                    log("DEBUG", "RTP",
                        f"  RTCP SR → {target_ip}:{rtcp_port}  "
                        f"ssrc=0x{ssrc:08X}  pkt={stats.sent}  oct={octet_count}")
                except OSError as e:
                    log("WARNING", "RTP", f"RTCP SR send failed: {e}")

            # ── Jitter-modulated inter-packet delay ───────────────────────────
            delay = jitter_model.next_delay()
            time.sleep(max(0, delay))

            if i % 50 == 0 and i > 0:
                s = stats.summary()
                log("DEBUG", "RTP",
                    f"  {i+1}/{packets}  sent={s['sent']} lost={s['lost']}"
                    f"  loss={s['loss_pct']}  jitter={s['jitter_ms']}ms")

    finally:
        # ── Final RTCP BYE ────────────────────────────────────────────────────
        try:
            bye_pkt = build_compound_bye(ssrc, "stream end", cname)
            sock.sendto(bye_pkt, (target_ip, rtcp_port))
            log("DEBUG", "RTP",
                f"  RTCP BYE → {target_ip}:{rtcp_port}  ssrc=0x{ssrc:08X}")
        except OSError:
            pass
        mgr.release()
        sock.close()

    s = stats.summary()
    log("INFO", "RTP",
        f"Stream done — {target_ip}:{port}  "
        f"sent={s['sent']} lost={s['lost']} loss={s['loss_pct']}"
        f"  jitter={s['jitter_ms']}ms  codec={cinfo.get('codec', codec)}")

    if ue_id:
        from orchestrator.kpi import kpi
        kpi.rtp_quality(ue_id, stats.loss_pct, stats.jitter_ms, codec)

    stats.ssrc = ssrc

    return stats
