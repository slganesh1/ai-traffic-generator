"""
Adaptive Jitter Buffer Simulation

Models a receiver-side adaptive jitter buffer to evaluate:
  - How packet loss patterns affect playout continuity
  - How variable inter-packet delay (jitter) causes late arrivals
  - Concealment events (when a packet is needed but hasn't arrived)
  - Buffer overflow (when a late packet arrives after playout deadline)
  - MOS (Mean Opinion Score) estimation via ITU-T G.107 E-model

Architecture
─────────────
  The JitterBuffer consumes a stream of RTPPacket events produced by
  the sender-side loss/jitter models (from rtp_models.py).

  For each simulation tick (one ptime interval):
    1. Offer all packets whose nominal send_time ≤ now + buffer_delay
    2. At the playout tick, pop the packet with the expected seq number
    3. If it's present → PLAY
    4. If it's absent → CONCEAL (PLC — packet loss concealment)
    5. Track late arrivals: packets that arrive after their playout slot

  The buffer_delay (playout offset) grows adaptively when jitter increases
  and shrinks during stable periods (IETF RFC 7160 §2.5 style algorithm).

MOS (Mean Opinion Score) — ITU-T G.107 E-model (simplified)
──────────────────────────────────────────────────────────────
  R  = Ro − Id − Ie

  Ro  = 93.2             (max ideal R factor)
  Id  = delay impairment
        = 0.024 × d + 0.11 × max(0, d − 177.3)     d = one-way delay ms
  Ie  = equipment impairment from packet loss
        ≈ Ie_max × (loss_pct / (loss_pct + BurstR))
        Using simplified Ie ≈ 2.5 × loss_pct for Bernoulli
        (Ie_max ≈ 30 for G.711; ≈ 10 for Opus at 32 kbps)
  A   = advantage factor (0 for LTE/WiFi)

  MOS = 1 + 0.035 × R + 7×10⁻⁶ × R × (R − 60) × (100 − R)
        (valid for 0 ≤ R ≤ 100; clamp MOS to [1.0, 4.5])

Interpreting MOS
─────────────────
  4.5 : Excellent (imperceptible impairment)
  4.0 : Good      (perceptible but not annoying)
  3.5 : Fair      (slightly annoying)
  3.0 : Poor      (annoying but usable)
  2.0 : Bad       (very annoying, barely usable)
  1.0 : Terrible  (completely unusable)
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Optional


# ══════════════════════════════════════════════════════════════════════════════
# Data structures
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class RTPPacketEvent:
    """
    Represents one RTP packet as seen from the receiver's perspective.

    seq            : 16-bit RTP sequence number
    send_time_ms   : when the sender transmitted this packet (monotonic ms)
    arrive_time_ms : when the packet arrived at the receiver (None if lost)
    lost           : True if the sender's loss model dropped this packet
    """
    seq:            int
    send_time_ms:   float
    arrive_time_ms: Optional[float]
    lost:           bool = False

    @property
    def one_way_delay_ms(self) -> Optional[float]:
        if self.arrive_time_ms is None:
            return None
        return self.arrive_time_ms - self.send_time_ms


@dataclass
class PlayoutEvent:
    """Result of one playout tick."""
    seq:          int
    tick_ms:      float
    outcome:      str        # "PLAY" | "CONCEAL" | "LATE_DISCARD" | "DUPLICATE"
    delay_ms:     float      # actual one-way delay if packet arrived, else 0
    buffer_depth: int        # packets currently in buffer


@dataclass
class JitterBufferKPI:
    """Per-stream quality metrics produced by the jitter buffer."""
    total_frames:      int   = 0
    played:            int   = 0
    concealed:         int   = 0    # lost or too-late: PLC required
    late_discards:     int   = 0    # arrived after playout slot
    reorders:          int   = 0    # arrived out of order (but usable)
    buffer_overflows:  int   = 0    # buffer_depth exceeded max_buffer_ms
    avg_delay_ms:      float = 0.0
    max_delay_ms:      float = 0.0
    avg_buffer_depth:  float = 0.0
    effective_loss_pct: float = 0.0  # conceal / total
    mos:               float = 0.0
    r_factor:          float = 0.0
    playout_delay_ms:  float = 0.0  # adaptive buffer target at stream end

    def as_dict(self) -> dict:
        return {
            "total_frames":       self.total_frames,
            "played":             self.played,
            "concealed":          self.concealed,
            "late_discards":      self.late_discards,
            "reorders":           self.reorders,
            "buffer_overflows":   self.buffer_overflows,
            "avg_delay_ms":       round(self.avg_delay_ms,  2),
            "max_delay_ms":       round(self.max_delay_ms,  2),
            "avg_buffer_depth":   round(self.avg_buffer_depth, 2),
            "effective_loss_pct": round(self.effective_loss_pct, 3),
            "mos":                round(self.mos, 2),
            "r_factor":           round(self.r_factor, 2),
            "playout_delay_ms":   round(self.playout_delay_ms, 2),
        }


# ══════════════════════════════════════════════════════════════════════════════
# Adaptive Jitter Buffer
# ══════════════════════════════════════════════════════════════════════════════

class AdaptiveJitterBuffer:
    """
    Simulates an adaptive playout-delay jitter buffer.

    Parameters
    ──────────
    ptime_ms           : codec frame duration (20ms for AMR, Opus; variable for H.264)
    initial_delay_ms   : starting playout delay (default 60ms)
    min_delay_ms       : minimum allowed playout delay (default 20ms = 1 frame)
    max_delay_ms       : maximum buffer before overflow declared (default 300ms)
    adapt_up_factor    : how aggressively the buffer grows on jitter (default 2.0)
    adapt_down_step_ms : how fast the buffer shrinks during stable periods (default 2ms/frame)
    network_delay_ms   : simulated one-way propagation delay added to all packets
    """

    def __init__(self,
                 ptime_ms:           float = 20.0,
                 initial_delay_ms:   float = 60.0,
                 min_delay_ms:       float = 20.0,
                 max_delay_ms:       float = 300.0,
                 adapt_up_factor:    float = 2.0,
                 adapt_down_step_ms: float = 2.0,
                 network_delay_ms:   float = 50.0):

        self.ptime_ms           = ptime_ms
        self.min_delay_ms       = min_delay_ms
        self.max_delay_ms       = max_delay_ms
        self.adapt_up_factor    = adapt_up_factor
        self.adapt_down_step_ms = adapt_down_step_ms
        self.network_delay_ms   = network_delay_ms

        # Adaptive playout target
        self._playout_delay_ms  = initial_delay_ms
        # Sorted dict: seq → RTPPacketEvent (arrived, not yet played)
        self._buffer:  dict[int, RTPPacketEvent] = {}
        self._next_play_seq: Optional[int] = None
        # Running stats
        self._delay_samples:  list[float] = []
        self._depth_samples:  list[int]   = []
        # Output log
        self.events: list[PlayoutEvent] = []

    # ── Public API ─────────────────────────────────────────────────────────────

    def run(self, packets: list[RTPPacketEvent]) -> JitterBufferKPI:
        """
        Drive the jitter buffer through the full packet sequence.

        packets : sorted list of RTPPacketEvent in send-time order.
        Returns JitterBufferKPI with all quality metrics.
        """
        if not packets:
            return JitterBufferKPI()

        self._next_play_seq = packets[0].seq

        # Sort by sequence number to find the complete ordered stream
        seq_min = min(p.seq for p in packets)
        seq_max = max(p.seq for p in packets)

        # Build a lookup by seq for fast access
        by_seq: dict[int, RTPPacketEvent] = {p.seq: p for p in packets}

        # Build the arrival list (lost packets have arrive_time = None)
        # For arrived packets: simulate network delay + jitter
        for pkt in packets:
            if not pkt.lost:
                self._buffer[pkt.seq] = pkt

        # Process each playout tick
        current_time_ms = 0.0
        for seq in range(seq_min, seq_max + 1):
            current_time_ms += self.ptime_ms
            self._playout_tick(seq, current_time_ms, by_seq)

        return self._compute_kpi()

    # ── Internal ───────────────────────────────────────────────────────────────

    def _playout_tick(self, expected_seq: int,
                      tick_ms: float,
                      by_seq: dict[int, RTPPacketEvent]) -> None:
        """One playout tick: decide what happens at tick_ms for expected_seq."""
        depth = len(self._buffer)
        self._depth_samples.append(depth)

        pkt = by_seq.get(expected_seq)

        if pkt is None:
            # Packet was lost by the network — must conceal
            self.events.append(PlayoutEvent(
                seq=expected_seq, tick_ms=tick_ms,
                outcome="CONCEAL", delay_ms=0.0, buffer_depth=depth,
            ))
            return

        # Packet was sent: simulate when it arrives at receiver
        arrive_time = pkt.send_time_ms + self.network_delay_ms
        # The packet is usable only if it arrives before playout deadline
        playout_deadline = pkt.send_time_ms + self._playout_delay_ms

        if arrive_time > playout_deadline:
            # Packet arrived late — discard and conceal
            self.events.append(PlayoutEvent(
                seq=expected_seq, tick_ms=tick_ms,
                outcome="CONCEAL", delay_ms=0.0, buffer_depth=depth,
            ))
            self.events[-1].outcome = "CONCEAL"   # late-caused conceal
            # Grow buffer to accommodate this jitter
            observed_jitter = arrive_time - pkt.send_time_ms
            new_target = observed_jitter * self.adapt_up_factor
            self._playout_delay_ms = min(
                self.max_delay_ms,
                max(self._playout_delay_ms, new_target)
            )
        else:
            one_way = arrive_time - pkt.send_time_ms
            self._delay_samples.append(one_way)
            if one_way > (self._playout_delay_ms * 0.5):
                # Noticeably late within the buffer window — track reorder risk
                pass
            # Successful playout
            outcome = "PLAY"
            if expected_seq in self._buffer:
                del self._buffer[expected_seq]
            self.events.append(PlayoutEvent(
                seq=expected_seq, tick_ms=tick_ms,
                outcome=outcome, delay_ms=one_way, buffer_depth=depth,
            ))
            # Slowly shrink the buffer target during stable playout
            self._playout_delay_ms = max(
                self.min_delay_ms,
                self._playout_delay_ms - self.adapt_down_step_ms
            )

        # Overflow check: if buffer has grown too large, flush old frames
        if depth > int(self.max_delay_ms / self.ptime_ms):
            self.events[-1].outcome = "BUFFER_OVERFLOW"

    def _compute_kpi(self) -> JitterBufferKPI:
        kpi = JitterBufferKPI()
        kpi.total_frames     = len(self.events)
        kpi.played           = sum(1 for e in self.events if e.outcome == "PLAY")
        kpi.concealed        = sum(1 for e in self.events if "CONCEAL" in e.outcome)
        kpi.late_discards    = sum(1 for e in self.events if e.outcome == "LATE_DISCARD")
        kpi.buffer_overflows = sum(1 for e in self.events if e.outcome == "BUFFER_OVERFLOW")
        kpi.reorders         = self.reorders  if hasattr(self, "reorders") else 0

        if self._delay_samples:
            kpi.avg_delay_ms = sum(self._delay_samples) / len(self._delay_samples)
            kpi.max_delay_ms = max(self._delay_samples)

        if self._depth_samples:
            kpi.avg_buffer_depth = sum(self._depth_samples) / len(self._depth_samples)

        kpi.effective_loss_pct = (
            (kpi.concealed / kpi.total_frames * 100) if kpi.total_frames > 0 else 0.0
        )
        kpi.playout_delay_ms = self._playout_delay_ms

        # ── MOS / E-model ─────────────────────────────────────────────────────
        kpi.r_factor, kpi.mos = mos_from_metrics(
            one_way_delay_ms = kpi.avg_delay_ms + self._playout_delay_ms,
            loss_pct         = kpi.effective_loss_pct,
        )
        return kpi


# ══════════════════════════════════════════════════════════════════════════════
# ITU-T G.107 E-model MOS estimation
# ══════════════════════════════════════════════════════════════════════════════

def mos_from_metrics(one_way_delay_ms: float = 0.0,
                     loss_pct:         float = 0.0,
                     ie_max:           float = 30.0,
                     burst_r:          float = 1.0) -> tuple[float, float]:
    """
    Estimate MOS and R-factor from network metrics (ITU-T G.107 simplified).

    Parameters
    ──────────
    one_way_delay_ms : mean one-way packet delay (ms)
    loss_pct         : effective packet loss % (0–100)
    ie_max           : equipment impairment at 100% loss
                       G.711 ≈ 30, Opus@32kbps ≈ 10, AMR-NB ≈ 15
    burst_r          : burst-ratio from G.107 (1.0 = Bernoulli loss)

    Returns (r_factor, mos) where:
      r_factor : 0–100 (continuous quality scale)
      mos      : 1.0–4.5 (Mean Opinion Score)
    """
    ro = 93.2
    d  = max(0.0, one_way_delay_ms)

    # Delay impairment Id (G.107 §7.4)
    id_factor = 0.024 * d + 0.11 * max(0.0, d - 177.3)

    # Equipment impairment Ie (G.107 §7.8 / ETSI EG 202 057)
    p = max(0.0, min(100.0, loss_pct))
    if p <= 0:
        ie = 0.0
    else:
        ie = ie_max * (p / (p + burst_r * 100.0 / (burst_r + 1)))

    r = max(0.0, min(100.0, ro - id_factor - ie))

    # R → MOS (G.107 §B.4)
    if r < 0:
        mos = 1.0
    elif r > 100:
        mos = 4.5
    else:
        mos = 1.0 + 0.035 * r + 7e-6 * r * (r - 60.0) * (100.0 - r)
        mos = max(1.0, min(4.5, mos))

    return r, mos


def mos_label(mos: float) -> str:
    """Convert MOS to a human-readable quality label."""
    if mos >= 4.3:  return "Excellent"
    if mos >= 4.0:  return "Good"
    if mos >= 3.6:  return "Fair"
    if mos >= 3.1:  return "Poor"
    if mos >= 2.5:  return "Bad"
    return "Terrible"


# ══════════════════════════════════════════════════════════════════════════════
# Convenience: simulate a full jitter buffer run from sender-side parameters
# ══════════════════════════════════════════════════════════════════════════════

def simulate_jitter_buffer(
    num_packets:       int   = 200,
    ptime_ms:          float = 20.0,
    loss_model        = None,    # rtp_models loss object (must have .is_lost())
    jitter_model      = None,    # rtp_models jitter object (must have .next_delay())
    network_delay_ms:  float = 50.0,
    initial_delay_ms:  float = 60.0,
    min_delay_ms:      float = 20.0,
    max_delay_ms:      float = 300.0,
) -> JitterBufferKPI:
    """
    Run a full jitter buffer simulation from scratch.

    Generates synthetic RTPPacketEvent objects driven by the supplied loss and
    jitter models, then runs the adaptive jitter buffer over them.

    If loss_model / jitter_model are None, defaults to 1% Bernoulli loss and
    5ms Gaussian jitter (the "good" preset from rtp_models).
    """
    # Lazy import to avoid circular dependency
    from engines.protocols.rtp_models import (
        GaussianJitter, BernoulliLoss,
    )

    if jitter_model is None:
        jitter_model = GaussianJitter(ptime_ms=ptime_ms, sigma_ms=5.0)
    if loss_model is None:
        loss_model = BernoulliLoss(0.01)

    # Build packet events
    packets: list[RTPPacketEvent] = []
    time_ms = 0.0
    for i in range(num_packets):
        lost = loss_model.is_lost()
        # Jitter adds variable delay on top of base one-way delay
        jitter_ms = (jitter_model.next_delay() * 1000.0) - ptime_ms
        arrive = None if lost else (time_ms + network_delay_ms + max(0, jitter_ms))
        packets.append(RTPPacketEvent(
            seq            = i & 0xFFFF,
            send_time_ms   = time_ms,
            arrive_time_ms = arrive,
            lost           = lost,
        ))
        time_ms += ptime_ms

    buf = AdaptiveJitterBuffer(
        ptime_ms         = ptime_ms,
        initial_delay_ms = initial_delay_ms,
        min_delay_ms     = min_delay_ms,
        max_delay_ms     = max_delay_ms,
        network_delay_ms = network_delay_ms,
    )
    return buf.run(packets)
