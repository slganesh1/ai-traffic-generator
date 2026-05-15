"""
RTP Impairment Models — Jitter and Packet Loss

Provides composable network impairment simulation for realistic VoLTE/RTP testing.

Jitter models:
  ConstantJitter  — fixed inter-packet delay (baseline, no impairment)
  UniformJitter   — ±N ms uniform random variation
  GaussianJitter  — Gaussian distribution around ptime (models typical LTE)
  ParetoJitter    — Heavy-tailed / bursty (models congested backhaul)

Packet loss models:
  NullLoss        — no loss (baseline)
  BernoulliLoss   — independent random loss per packet (i.i.d. model)
  GilbertElliott — 2-state Markov chain (good/bad bursts — models fading channels)
  PeriodicLoss    — deterministic: lose every N-th packet

Network condition presets:
  "excellent"  — 0% loss, 1ms jitter     (LTE ideal)
  "good"       — 0.1% loss, 5ms jitter   (LTE typical)
  "fair"       — 1% loss, 15ms jitter    (degraded cell edge)
  "poor"       — 3% loss, 30ms jitter    (congested / handover)
  "voip_lab"   — 0% loss, 0ms jitter     (lab / direct connect)

References:
  ITU-T G.107   — E-model for voice quality
  ITU-T G.114   — One-way delay for VoIP
  RFC 3550 §A.8 — Interarrival jitter calculation
  3GPP TS 26.114 §10 — QoS requirements for IMS multimedia telephony
"""

import random
import time
from dataclasses import dataclass, field
from typing import Optional


# ── Jitter models ─────────────────────────────────────────────────────────────

class ConstantJitter:
    """No jitter — send exactly at ptime interval."""

    def __init__(self, ptime_ms: float = 20.0):
        self.ptime_s = ptime_ms / 1000.0

    def next_delay(self) -> float:
        return self.ptime_s

    def describe(self) -> str:
        return f"constant ptime={self.ptime_s*1000:.0f}ms"


class UniformJitter:
    """
    Uniform ±jitter_ms variation around ptime.
    Clip to [0, 2*ptime] to avoid negative or excessively large delays.
    Models: minor network variation, lab QoS testing.
    """

    def __init__(self, ptime_ms: float = 20.0, jitter_ms: float = 5.0):
        self.ptime_s  = ptime_ms / 1000.0
        self.jitter_s = jitter_ms / 1000.0

    def next_delay(self) -> float:
        d = self.ptime_s + random.uniform(-self.jitter_s, self.jitter_s)
        return max(0.001, d)

    def describe(self) -> str:
        return f"uniform ptime={self.ptime_s*1000:.0f}ms ±{self.jitter_s*1000:.1f}ms"


class GaussianJitter:
    """
    Gaussian jitter with mean=ptime, stddev=sigma_ms.
    Models: LTE uplink/downlink scheduling variation.
    Typical LTE: sigma ~ 3–10ms in good conditions, up to 30ms at cell edge.
    """

    def __init__(self, ptime_ms: float = 20.0, sigma_ms: float = 5.0):
        self.ptime_s = ptime_ms / 1000.0
        self.sigma_s = sigma_ms / 1000.0

    def next_delay(self) -> float:
        d = random.gauss(self.ptime_s, self.sigma_s)
        return max(0.001, d)

    def describe(self) -> str:
        return f"gaussian ptime={self.ptime_s*1000:.0f}ms sigma={self.sigma_s*1000:.1f}ms"


class ParetoJitter:
    """
    Pareto (heavy-tailed) jitter — models bursty congestion and handover events.
    Most packets arrive near ptime; rare packets are delayed significantly.

    Pareto shape α: smaller → heavier tail (more extreme delays).
    α=1.2 → very bursty (congested WiFi backhaul)
    α=3.0 → moderate (LTE congestion)
    α=5.0 → light (near-constant, like ConstantJitter)
    """

    def __init__(self, ptime_ms: float = 20.0, alpha: float = 3.0,
                 scale_ms: float = 5.0):
        self.ptime_s = ptime_ms / 1000.0
        self.alpha   = alpha
        self.scale_s = scale_ms / 1000.0

    def next_delay(self) -> float:
        # Pareto sample: X = scale / U^(1/alpha) where U ~ Uniform(0,1)
        u = random.random()
        if u == 0:
            u = 1e-9
        extra = self.scale_s / (u ** (1.0 / self.alpha)) - self.scale_s
        d = self.ptime_s + extra
        return max(0.001, min(d, self.ptime_s * 5))   # cap at 5× ptime

    def describe(self) -> str:
        return f"pareto ptime={self.ptime_s*1000:.0f}ms a={self.alpha} scale={self.scale_s*1000:.1f}ms"


# ── Packet loss models ─────────────────────────────────────────────────────────

class NullLoss:
    """No packet loss."""

    def is_lost(self) -> bool:
        return False

    def describe(self) -> str:
        return "no loss"


class BernoulliLoss:
    """
    Independent random loss — each packet lost independently with probability p.
    Models: random bit errors, occasional buffer drops.
    ITU-T G.107 uses this for E-model calculations.
    """

    def __init__(self, loss_rate: float = 0.01):
        """loss_rate: 0.0–1.0 (e.g. 0.01 = 1%)"""
        self.loss_rate = max(0.0, min(1.0, loss_rate))

    def is_lost(self) -> bool:
        return random.random() < self.loss_rate

    def describe(self) -> str:
        return f"bernoulli loss={self.loss_rate*100:.2f}%"


class GilbertElliottLoss:
    """
    2-state Markov chain (Gilbert-Elliott model) for burst packet loss.
    Models: fading channels, handover gaps, congestion bursts.

    States:
      GOOD: low loss probability p_g (typically 0–2%)
      BAD:  high loss probability p_b (typically 50–100%)

    Transition probabilities:
      alpha: P(GOOD → BAD)  — burst entry rate
      beta:  P(BAD  → GOOD) — burst recovery rate
      mean_burst_length = 1 / beta

    Presets:
      "lte_normal":  alpha=0.01, beta=0.20, p_g=0.01, p_b=0.50
                     → avg burst len=5, ~0.5% effective loss
      "handover":    alpha=0.05, beta=0.10, p_g=0.00, p_b=1.00
                     → avg burst len=10, complete outage during burst
      "congestion":  alpha=0.02, beta=0.15, p_g=0.02, p_b=0.70
                     → bursty with moderate background loss
    """

    _PRESETS = {
        "lte_normal":  dict(alpha=0.01, beta=0.20, p_g=0.01, p_b=0.50),
        "handover":    dict(alpha=0.05, beta=0.10, p_g=0.00, p_b=1.00),
        "congestion":  dict(alpha=0.02, beta=0.15, p_g=0.02, p_b=0.70),
    }

    def __init__(self,
                 alpha: float = 0.01,
                 beta:  float = 0.20,
                 p_g:   float = 0.01,
                 p_b:   float = 0.50,
                 preset: str  = None):
        if preset and preset in self._PRESETS:
            p = self._PRESETS[preset]
            alpha, beta, p_g, p_b = p["alpha"], p["beta"], p["p_g"], p["p_b"]
        self.alpha = alpha   # P(G → B)
        self.beta  = beta    # P(B → G)
        self.p_g   = p_g     # loss prob in GOOD state
        self.p_b   = p_b     # loss prob in BAD state
        self._state = "GOOD"

    def is_lost(self) -> bool:
        # State transition
        if self._state == "GOOD":
            if random.random() < self.alpha:
                self._state = "BAD"
        else:
            if random.random() < self.beta:
                self._state = "GOOD"

        # Loss decision in current state
        p = self.p_b if self._state == "BAD" else self.p_g
        return random.random() < p

    @property
    def in_bad_state(self) -> bool:
        return self._state == "BAD"

    def describe(self) -> str:
        burst = 1 / self.beta if self.beta > 0 else float("inf")
        return (f"gilbert-elliott a={self.alpha} b={self.beta} "
                f"p_g={self.p_g*100:.1f}% p_b={self.p_b*100:.0f}% "
                f"mean_burst={burst:.1f}pkts")


class PeriodicLoss:
    """
    Deterministic: lose every N-th packet.
    Useful for testing jitter buffer / PLC response to predictable loss patterns.
    """

    def __init__(self, period: int = 50):
        """period: lose 1 packet every `period` packets (e.g. 50 = 2% loss)."""
        self.period  = max(2, period)
        self._counter = 0

    def is_lost(self) -> bool:
        self._counter += 1
        if self._counter >= self.period:
            self._counter = 0
            return True
        return False

    def describe(self) -> str:
        return f"periodic 1/{self.period} ({100/self.period:.1f}%)"


# ── Network condition presets ─────────────────────────────────────────────────

def build_impairment(condition: str = "good") -> tuple:
    """
    Return (jitter_model, loss_model) for a named network condition.

    Conditions align with 3GPP TS 26.114 QoS classes.
    """
    presets = {
        "voip_lab": (
            ConstantJitter(20),
            NullLoss(),
        ),
        "excellent": (
            GaussianJitter(20, sigma_ms=1.0),
            BernoulliLoss(0.0),
        ),
        "good": (
            GaussianJitter(20, sigma_ms=5.0),
            BernoulliLoss(0.001),       # 0.1%
        ),
        "fair": (
            GaussianJitter(20, sigma_ms=15.0),
            GilbertElliottLoss(preset="lte_normal"),
        ),
        "poor": (
            ParetoJitter(20, alpha=2.0, scale_ms=20.0),
            GilbertElliottLoss(preset="congestion"),
        ),
        "handover": (
            GaussianJitter(20, sigma_ms=10.0),
            GilbertElliottLoss(preset="handover"),
        ),
    }
    return presets.get(condition, presets["good"])


# ── Stream statistics collector ───────────────────────────────────────────────

@dataclass
class RTPStreamStats:
    """
    Accumulates per-stream statistics for display / QoS reporting.
    Implements RFC 3550 §A.8 interarrival jitter estimator.
    """
    sent:          int   = 0
    lost:          int   = 0
    total:         int   = 0     # sent + lost (sequence numbers used)
    jitter_acc:    float = 0.0   # RFC 3550 interarrival jitter estimator
    _last_send_ts: float = field(default=0.0, repr=False)
    _last_rtp_ts:  int   = field(default=0, repr=False)

    def record_sent(self, rtp_ts: int):
        self.sent  += 1
        self.total += 1
        now = time.monotonic()
        if self._last_send_ts > 0:
            # RFC 3550 §A.8 jitter estimate (simplified, sender-side)
            send_gap  = (now - self._last_send_ts) * 1000   # ms
            ts_gap    = (rtp_ts - self._last_rtp_ts) / 8.0  # samples→ms at 8kHz
            d         = abs(send_gap - ts_gap)
            self.jitter_acc += (d - self.jitter_acc) / 16.0
        self._last_send_ts = now
        self._last_rtp_ts  = rtp_ts

    def record_lost(self):
        self.lost  += 1
        self.total += 1

    @property
    def loss_pct(self) -> float:
        return (self.lost / self.total * 100) if self.total > 0 else 0.0

    @property
    def jitter_ms(self) -> float:
        return self.jitter_acc

    def summary(self) -> dict:
        return {
            "sent":       self.sent,
            "lost":       self.lost,
            "loss_pct":   f"{self.loss_pct:.2f}%",
            "jitter_ms":  f"{self.jitter_ms:.2f}",
        }
