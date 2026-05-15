"""
Timing & Jitter Simulation Engine
==================================
Pluggable inter-packet delay (IPD) models for realistic traffic generation.

Models
------
  constant   Fixed IPD — equivalent to a plain PPS rate-limiter
  gaussian   Normal distribution IPD: sleep(max(0, N(mean_ms, jitter_ms)))
             Approximates LAN bulk-transfer jitter (RFC 3393)
  pareto     Heavy-tail (Pareto) inter-arrivals — web browsing, HTTP/2
             Most packets arrive quickly; rare long pauses (the "long tail")
  poisson    Exponential inter-arrivals — memoryless Poisson process
             Classic telco / packet-switched network model
  burst      N packets at full speed, then a silent gap
             Models TCP cwnd bursts, video I-frame bursts, etc.
  onoff      Alternating active/silent periods (exponential durations)
             Models human behaviour or application think-time

All models clamp output to [min_ms, max_ms] and return 0.0 when
mean_ms == 0 (i.e. unlimited / no rate-limit).

Usage
-----
    cfg = TimingConfig(model=TimingModel.GAUSSIAN, mean_ms=20, jitter_ms=5)
    tmr = InterPacketTimer(cfg)

    for pkt in packets:
        send(pkt)
        tmr.sleep()          # blocks for correct IPD
        # -- or --
        d = tmr.next_delay_s()
        time.sleep(d)

    stats = tmr.stats()      # {"sent": N, "mean_ms": X, "jitter_ms": Y, ...}
"""

from __future__ import annotations

import math
import random
import statistics
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ── Model enum ────────────────────────────────────────────────────────────────

class TimingModel(Enum):
    CONSTANT = "constant"   # fixed IPD (1 / pps)
    GAUSSIAN = "gaussian"   # N(mean, jitter) — LAN/WAN jitter
    PARETO   = "pareto"     # heavy-tail (Pareto) — web / bursty
    POISSON  = "poisson"    # exponential inter-arrival — Poisson process
    BURST    = "burst"      # N pkts at line-rate then gap
    ONOFF    = "onoff"      # on-period / off-period (think-time)


# ── Configuration ─────────────────────────────────────────────────────────────

@dataclass
class TimingConfig:
    """All knobs for the timing / jitter engine."""

    model:        TimingModel = TimingModel.CONSTANT

    # ── Common
    mean_ms:      float = 0.0        # target average IPD in ms  (0 = unlimited)
    jitter_ms:    float = 0.0        # std-dev for Gaussian; unused by others
    min_ms:       float = 0.0        # hard floor clamp (all models)
    max_ms:       float = 10_000.0   # hard ceiling clamp (all models)

    # ── Pareto (heavy-tail)
    # shape α > 1 required for finite mean; 1 < α < 2 → infinite variance
    # α ≈ 1.2  → very bursty (WAN web); α ≈ 2.0 → less bursty
    pareto_shape: float = 1.2

    # ── Burst
    burst_size:   int   = 10         # packets sent at full speed per burst
    burst_gap_ms: float = 100.0      # silent gap between bursts (ms)

    # ── On/Off
    on_mean_ms:   float = 500.0      # mean active-period duration (ms)
    off_mean_ms:  float = 200.0      # mean silent-period duration (ms)

    def __post_init__(self):
        if isinstance(self.model, str):
            self.model = TimingModel(self.model.lower())


# ── Core timer ────────────────────────────────────────────────────────────────

class InterPacketTimer:
    """
    Stateful IPD generator.  Call `sleep()` after each packet send,
    or `next_delay_s()` if you need the value without sleeping.

    Thread-safe: each instance owns its own RNG and state.
    """

    def __init__(self, cfg: TimingConfig):
        self.cfg  = cfg
        self._rng = random.Random()

        # Burst state
        self._burst_count = 0   # packets sent in current burst

        # On/Off state
        self._onoff_active   = True
        self._onoff_ends_at  = 0.0   # monotonic time when current phase ends

        # Stats
        self._samples: list[float] = []   # ms

    # ── Public interface ──────────────────────────────────────────────────────

    def sleep(self) -> float:
        """Block for the correct IPD. Returns actual delay in ms."""
        d = self.next_delay_s()
        if d > 0:
            time.sleep(d)
        return d * 1000.0

    def next_delay_s(self) -> float:
        """Return next IPD in seconds (0.0 = send immediately)."""
        if self.cfg.mean_ms <= 0:
            return 0.0
        ms = self._compute_ms()
        ms = max(self.cfg.min_ms, min(self.cfg.max_ms, ms))
        self._samples.append(ms)
        return ms / 1000.0

    def stats(self) -> dict:
        """Return timing statistics after a run."""
        if not self._samples:
            return {"sent": 0, "mean_ms": 0.0, "jitter_ms": 0.0,
                    "min_ms": 0.0, "max_ms": 0.0, "p95_ms": 0.0}
        s = sorted(self._samples)
        p95 = s[min(int(len(s) * 0.95), len(s) - 1)]
        jitter = statistics.stdev(self._samples) if len(self._samples) > 1 else 0.0
        return {
            "sent":      len(self._samples),
            "mean_ms":   round(sum(self._samples) / len(self._samples), 3),
            "jitter_ms": round(jitter, 3),
            "min_ms":    round(s[0], 3),
            "max_ms":    round(s[-1], 3),
            "p95_ms":    round(p95, 3),
        }

    def reset(self):
        """Reset state and stats (reuse for a new flow)."""
        self._burst_count   = 0
        self._onoff_active  = True
        self._onoff_ends_at = 0.0
        self._samples.clear()

    # ── Internal per-model computation ────────────────────────────────────────

    def _compute_ms(self) -> float:
        m = self.cfg.model
        if m == TimingModel.CONSTANT:
            return self.cfg.mean_ms

        elif m == TimingModel.GAUSSIAN:
            return max(0.0,
                       self._rng.gauss(self.cfg.mean_ms, self.cfg.jitter_ms))

        elif m == TimingModel.PARETO:
            # Pareto-distributed: mean = α·scale/(α-1)  →  scale = mean·(α-1)/α
            α = max(1.001, self.cfg.pareto_shape)
            scale = self.cfg.mean_ms * (α - 1.0) / α
            # Use Pareto inverse CDF: X = scale / U^(1/α)
            u = self._rng.random()
            u = max(u, 1e-9)
            return scale / (u ** (1.0 / α))

        elif m == TimingModel.POISSON:
            # Exponential inter-arrival: mean = 1/λ  →  λ = 1/mean_ms
            return self._rng.expovariate(1.0 / max(self.cfg.mean_ms, 0.001))

        elif m == TimingModel.BURST:
            self._burst_count += 1
            if self._burst_count < self.cfg.burst_size:
                return 0.0   # within burst: send at line rate
            else:
                self._burst_count = 0
                return self.cfg.burst_gap_ms

        elif m == TimingModel.ONOFF:
            return self._onoff_delay_ms()

        return self.cfg.mean_ms   # fallback

    def _onoff_delay_ms(self) -> float:
        now = time.monotonic()
        if now >= self._onoff_ends_at:
            # Phase transition
            if self._onoff_active:
                # Switch to off
                self._onoff_active  = False
                duration = self._rng.expovariate(
                    1.0 / max(self.cfg.off_mean_ms, 0.001))
                self._onoff_ends_at = now + duration / 1000.0
                return duration   # sleep for the whole off period
            else:
                # Switch to on
                self._onoff_active  = True
                duration = self._rng.expovariate(
                    1.0 / max(self.cfg.on_mean_ms, 0.001))
                self._onoff_ends_at = now + duration / 1000.0

        if self._onoff_active:
            return 0.0   # active phase: send immediately
        else:
            remaining = (self._onoff_ends_at - now) * 1000.0
            return max(0.0, remaining)


# ── Convenience factory ───────────────────────────────────────────────────────

def timer_from_config(data: dict) -> InterPacketTimer:
    """
    Build an InterPacketTimer from a run-config dict.

    Recognised keys (all optional):
      timing_model     : "constant"|"gaussian"|"pareto"|"poisson"|"burst"|"onoff"
      mean_ms          : float  (also accepts legacy "pps" → converts to ms)
      jitter_ms        : float
      min_ms / max_ms  : float
      pareto_shape     : float
      burst_size       : int
      burst_gap_ms     : float
      on_mean_ms       : float
      off_mean_ms      : float
    """
    model_str = data.get("timing_model", "constant").lower()

    # Legacy pps → mean_ms conversion
    mean_ms = float(data.get("mean_ms", 0.0))
    if mean_ms == 0.0 and data.get("pps"):
        pps = float(data["pps"])
        if pps > 0:
            mean_ms = 1000.0 / pps

    cfg = TimingConfig(
        model        = TimingModel(model_str) if model_str in {m.value for m in TimingModel}
                       else TimingModel.CONSTANT,
        mean_ms      = mean_ms,
        jitter_ms    = float(data.get("jitter_ms",    0.0)),
        min_ms       = float(data.get("min_ms",       0.0)),
        max_ms       = float(data.get("max_ms",   10_000.0)),
        pareto_shape = float(data.get("pareto_shape", 1.2)),
        burst_size   = int(data.get("burst_size",     10)),
        burst_gap_ms = float(data.get("burst_gap_ms", 100.0)),
        on_mean_ms   = float(data.get("on_mean_ms",   500.0)),
        off_mean_ms  = float(data.get("off_mean_ms",  200.0)),
    )
    return InterPacketTimer(cfg)
