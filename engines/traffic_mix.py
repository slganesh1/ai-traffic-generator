"""
Traffic Mix and Scenario Configuration
========================================
Models what Spirent/Ixia call a "traffic profile":

  - Weighted mix of application scenarios
  - Network type, UE count, test duration
  - Error injection: failed sessions, handover failures, retries
  - Per-network impairments: jitter, loss

The ScenarioConfig is the single top-level object that drives the
PopulationSimulator.  It can be constructed from code, loaded from JSON
(produced by the AI ScenarioPlanner), or built from a named preset.

Usage
-----
    from engines.traffic_mix import ScenarioConfig, get_preset, PRESETS

    # From code
    cfg = ScenarioConfig(
        name="5g_sa_peak_hour",
        network="5g_sa",
        ue_count=1000,
        duration_s=600,
        traffic_mix=[
            TrafficMixEntry("volte_call",  0.10),
            TrafficMixEntry("youtube",     0.30),
            TrafficMixEntry("web_browse",  0.20),
            TrafficMixEntry("whatsapp",    0.15),
            TrafficMixEntry("gaming_fps",  0.10),
            TrafficMixEntry("iot_sensor",  0.10),
            TrafficMixEntry("_failed",     0.05),
        ],
        impairments=ImpairmentConfig(packet_loss_pct=0.2, jitter_ms=8,
                                     handover_fail_pct=1.0),
        target_ip="10.0.0.1",
    )

    # From a named preset
    cfg = get_preset("mobile_operator_5g")
    cfg.ue_count = 2000

    # From AI-generated dict
    cfg = ScenarioConfig.from_dict(ai_json_dict)

    # Weighted scenario selection
    scenario_name = cfg.pick_scenario()
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# ══════════════════════════════════════════════════════════════════════════════
# Building blocks
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class TrafficMixEntry:
    """
    One row in a traffic mix table.

    profile  : scenario name (from user_behavior.SCENARIOS) or "_failed" /
               "_retry" for synthetic error injection
    weight   : relative weight (need not sum to 1.0)
    override : optional per-entry config overrides passed to run_user_scenario
    """
    profile: str
    weight: float
    override: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = {"profile": self.profile, "weight": self.weight}
        if self.override:
            d["override"] = self.override
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "TrafficMixEntry":
        return cls(
            profile=d["profile"],
            weight=float(d["weight"]),
            override=d.get("override", {}),
        )


@dataclass
class ImpairmentConfig:
    """
    Network-level impairments applied to every session in the scenario.
    Per-UE mobility jitter/loss from SubscriberProfile is *added on top*.
    """
    packet_loss_pct:    float = 0.0    # baseline packet loss %
    jitter_ms:          float = 0.0    # baseline jitter (ms)
    handover_fail_pct:  float = 0.0    # % of 5G handovers that fail
    failed_session_pct: float = 0.05   # % of sessions that fail (no data)
    retry_pct:          float = 0.03   # % of sessions that retry once after fail

    def to_dict(self) -> dict:
        return {
            "packet_loss_pct":    self.packet_loss_pct,
            "jitter_ms":          self.jitter_ms,
            "handover_fail_pct":  self.handover_fail_pct,
            "failed_session_pct": self.failed_session_pct,
            "retry_pct":          self.retry_pct,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ImpairmentConfig":
        return cls(
            packet_loss_pct=   float(d.get("packet_loss_pct",    0.0)),
            jitter_ms=         float(d.get("jitter_ms",          0.0)),
            handover_fail_pct= float(d.get("handover_fail_pct",  0.0)),
            failed_session_pct=float(d.get("failed_session_pct", 0.05)),
            retry_pct=         float(d.get("retry_pct",          0.03)),
        )


# ══════════════════════════════════════════════════════════════════════════════
# Scenario configuration
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class ScenarioConfig:
    """
    Complete test scenario configuration — the single object passed to
    PopulationSimulator.run().
    """
    name:        str   = "unnamed"
    description: str   = ""
    network:     str   = "5g_sa"    # "4g_lte"|"5g_nsa"|"5g_sa"|"wifi"|"fixed"
    ue_count:    int   = 100
    duration_s:  float = 300.0
    traffic_mix: List[TrafficMixEntry] = field(default_factory=list)
    impairments: ImpairmentConfig     = field(default_factory=ImpairmentConfig)
    target_ip:   str   = "127.0.0.1"
    seed:        Optional[int] = None
    # Subscriber profile weights: user_type → fraction of UE population
    subscriber_mix: Dict[str, float] = field(default_factory=dict)
    # Mobility profile for the whole scenario (overridden per-UE by subscriber_mix)
    mobility:    str   = "urban_macro"

    # ── Weighted scenario selection ──────────────────────────────────────────

    def pick_scenario(self) -> str:
        """
        Weighted random draw from traffic_mix.
        Special entries "_failed" and "_retry" are resolved to
        (None, None) — the simulator handles them.
        """
        if not self.traffic_mix:
            return "web_browse"
        names   = [e.profile for e in self.traffic_mix]
        weights = [e.weight  for e in self.traffic_mix]
        total   = sum(weights)
        r = random.uniform(0.0, total)
        cum = 0.0
        for name, w in zip(names, weights):
            cum += w
            if r <= cum:
                return name
        return names[-1]

    def pick_scenario_with_override(self) -> tuple:
        """Return (scenario_name, override_dict)."""
        if not self.traffic_mix:
            return ("web_browse", {})
        entries = self.traffic_mix
        weights = [e.weight for e in entries]
        total   = sum(weights)
        r = random.uniform(0.0, total)
        cum = 0.0
        for entry in entries:
            cum += entry.weight
            if r <= cum:
                return (entry.profile, entry.override)
        e = entries[-1]
        return (e.profile, e.override)

    def ue_counts_by_scenario(self) -> Dict[str, int]:
        """
        Return how many UEs should run each scenario based on weights.
        Respects ue_count total.
        """
        if not self.traffic_mix:
            return {"web_browse": self.ue_count}
        total_weight = sum(e.weight for e in self.traffic_mix)
        counts: Dict[str, int] = {}
        allocated = 0
        entries = sorted(self.traffic_mix, key=lambda e: e.weight, reverse=True)
        for i, entry in enumerate(entries):
            if i == len(entries) - 1:
                counts[entry.profile] = self.ue_count - allocated
            else:
                n = round(self.ue_count * entry.weight / total_weight)
                counts[entry.profile] = max(0, n)
                allocated += counts[entry.profile]
        return counts

    # ── Serialisation ────────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "name":           self.name,
            "description":    self.description,
            "network":        self.network,
            "ue_count":       self.ue_count,
            "duration_s":     self.duration_s,
            "traffic_mix":    [e.to_dict() for e in self.traffic_mix],
            "impairments":    self.impairments.to_dict(),
            "target_ip":      self.target_ip,
            "seed":           self.seed,
            "subscriber_mix": self.subscriber_mix,
            "mobility":       self.mobility,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, d: dict) -> "ScenarioConfig":
        mix = [TrafficMixEntry.from_dict(e) for e in d.get("traffic_mix", [])]
        imp = ImpairmentConfig.from_dict(d.get("impairments", {}))
        return cls(
            name=           d.get("name",        "unnamed"),
            description=    d.get("description", ""),
            network=        d.get("network",     "5g_sa"),
            ue_count=       int(d.get("ue_count",    100)),
            duration_s=     float(d.get("duration_s",  300)),
            traffic_mix=    mix,
            impairments=    imp,
            target_ip=      d.get("target_ip",   "127.0.0.1"),
            seed=           d.get("seed"),
            subscriber_mix= d.get("subscriber_mix", {}),
            mobility=       d.get("mobility",    "urban_macro"),
        )

    @classmethod
    def from_json(cls, s: str) -> "ScenarioConfig":
        return cls.from_dict(json.loads(s))


# ══════════════════════════════════════════════════════════════════════════════
# Pre-built scenario presets
# ══════════════════════════════════════════════════════════════════════════════

def _mix(*args) -> List[TrafficMixEntry]:
    """Shorthand: _mix("scenario", w, "scenario2", w2, …)"""
    it = iter(args)
    return [TrafficMixEntry(n, float(w)) for n, w in zip(it, it)]


_PRESETS: Dict[str, ScenarioConfig] = {}


def _preset(cfg: ScenarioConfig) -> ScenarioConfig:
    _PRESETS[cfg.name] = cfg
    return cfg


# ── Mobile operator 5G SA ─────────────────────────────────────────────────────
_preset(ScenarioConfig(
    name="mobile_operator_5g",
    description="Typical mobile operator 5G SA mix: voice, video, social, IoT",
    network="5g_sa",
    ue_count=1000,
    duration_s=600,
    traffic_mix=_mix(
        "volte_call",  0.10,
        "youtube",     0.30,
        "web_browse",  0.20,
        "whatsapp",    0.15,
        "gaming_fps",  0.10,
        "iot_sensor",  0.10,
        "_failed",     0.05,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.2,
        jitter_ms=8.0,
        handover_fail_pct=1.0,
        failed_session_pct=0.05,
        retry_pct=0.03,
    ),
    subscriber_mix={
        "heavy_video_mobile":  0.30,
        "volte_heavy":         0.15,
        "casual_browser":      0.20,
        "enterprise_user":     0.10,
        "gamer":               0.10,
        "iot_home_device":     0.15,
    },
    mobility="urban_macro",
))

# ── Residential broadband (5G FWA / FTTH) ─────────────────────────────────────
_preset(ScenarioConfig(
    name="residential_broadband",
    description="Home broadband: streaming-heavy, stationary users",
    network="5g_sa",
    ue_count=500,
    duration_s=600,
    traffic_mix=_mix(
        "netflix",     0.35,
        "youtube",     0.20,
        "web_browse",  0.25,
        "spotify",     0.10,
        "gaming_fps",  0.10,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.05,
        jitter_ms=3.0,
        failed_session_pct=0.02,
    ),
    subscriber_mix={
        "streaming_tablet": 0.40,
        "casual_browser":   0.35,
        "gamer":            0.25,
    },
    mobility="stationary",
))

# ── Enterprise WAN / campus ────────────────────────────────────────────────────
_preset(ScenarioConfig(
    name="enterprise_wan",
    description="Enterprise campus: Teams, API calls, file transfers, auth",
    network="wifi",
    ue_count=200,
    duration_s=600,
    traffic_mix=_mix(
        "teams_call",    0.25,
        "web_browse",    0.25,
        "enterprise_app",0.20,
        "grpc_api",      0.15,
        "file_download", 0.10,
        "zoom_call",     0.05,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.0,
        jitter_ms=2.0,
        failed_session_pct=0.01,
    ),
    subscriber_mix={
        "enterprise_user": 0.70,
        "road_warrior":    0.30,
    },
    mobility="stationary",
))

# ── IoT massive deployment ─────────────────────────────────────────────────────
_preset(ScenarioConfig(
    name="iot_massive",
    description="Massive IoT: smart home + industrial sensors + occasional voice",
    network="5g_sa",
    ue_count=5000,
    duration_s=300,
    traffic_mix=_mix(
        "iot_sensor",     0.45,
        "iot_industrial", 0.35,
        "volte_call",     0.10,
        "web_browse",     0.10,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.1,
        jitter_ms=5.0,
        failed_session_pct=0.08,
    ),
    subscriber_mix={
        "iot_home_device":       0.55,
        "iot_industrial_device": 0.35,
        "volte_heavy":           0.10,
    },
    mobility="stationary",
))

# ── Gaming / esports ──────────────────────────────────────────────────────────
_preset(ScenarioConfig(
    name="gaming_esports",
    description="Esports / gaming network: FPS, MOBA, Discord voice",
    network="fixed",
    ue_count=300,
    duration_s=600,
    traffic_mix=_mix(
        "gaming_fps",  0.40,
        "gaming_moba", 0.30,
        "discord",     0.20,
        "web_browse",  0.10,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.05,
        jitter_ms=1.0,
        failed_session_pct=0.01,
    ),
    subscriber_mix={
        "gamer": 1.0,
    },
    mobility="stationary",
))

# ── 5G SA peak stress (handovers, variable radio) ─────────────────────────────
_preset(ScenarioConfig(
    name="5g_sa_peak_stress",
    description="5G SA under load: 1000 UEs, handovers, variable radio quality",
    network="5g_sa",
    ue_count=1000,
    duration_s=600,
    traffic_mix=_mix(
        "volte_call",  0.20,
        "youtube",     0.35,
        "web_browse",  0.25,
        "gaming_fps",  0.10,
        "iot_sensor",  0.10,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.2,
        jitter_ms=8.0,
        handover_fail_pct=1.0,
        failed_session_pct=0.05,
        retry_pct=0.05,
    ),
    subscriber_mix={
        "heavy_video_mobile": 0.35,
        "volte_heavy":        0.20,
        "road_warrior":       0.20,
        "iot_home_device":    0.15,
        "gamer":              0.10,
    },
    mobility="urban_macro",
))

# ── VoLTE voice focus ─────────────────────────────────────────────────────────
_preset(ScenarioConfig(
    name="volte_focus",
    description="VoLTE-heavy: high concurrent voice calls with IMS signalling",
    network="4g_lte",
    ue_count=500,
    duration_s=300,
    traffic_mix=_mix(
        "volte_call",   0.60,
        "whatsapp",     0.20,
        "web_browse",   0.15,
        "_failed",      0.05,
    ),
    impairments=ImpairmentConfig(
        packet_loss_pct=0.1,
        jitter_ms=5.0,
        failed_session_pct=0.05,
        retry_pct=0.05,
    ),
    subscriber_mix={
        "volte_heavy": 0.70,
        "casual_browser": 0.30,
    },
    mobility="urban_macro",
))


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

PRESETS = _PRESETS


def get_preset(name: str) -> ScenarioConfig:
    """
    Return a *copy* of the named preset so callers can mutate it freely.
    """
    cfg = _PRESETS.get(name)
    if cfg is None:
        raise ValueError(
            f"Unknown preset '{name}'. Available: {sorted(_PRESETS.keys())}"
        )
    # Shallow-copy via round-trip through dict so mutations don't pollute preset
    return ScenarioConfig.from_dict(cfg.to_dict())


def list_presets() -> List[str]:
    return sorted(_PRESETS.keys())
