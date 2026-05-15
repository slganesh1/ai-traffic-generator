"""
Subscriber Behavior Profiles
=============================
Each subscriber profile defines *who* a user is and *how* they behave:

  user_type            : semantic label ("heavy_video_mobile", "gamer", …)
  apps                 : weighted scenario pool drawn from user_behavior.SCENARIOS
  session_rate_per_hour: average number of sessions this UE starts per hour
  session_duration_s   : (min, max) seconds per session
  mobility             : movement pattern → impairment characteristics
  radio_quality        : baseline signal quality → packet-loss / jitter profile
  device               : hardware class → max bitrate, codec support, UA style

Usage
-----
    from engines.subscriber_profile import get_profile, PROFILES

    p = get_profile("heavy_video_mobile")
    scenario   = p.pick_scenario()          # weighted random from p.apps
    duration   = p.session_duration()       # sampled from p.session_duration_s
    impairs    = p.impairments()            # dict: jitter_ms, loss_pct, condition
    inter_arr  = p.next_session_gap_s()     # exponential(rate) inter-arrival
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ══════════════════════════════════════════════════════════════════════════════
# Mobility → impairment mapping
# ══════════════════════════════════════════════════════════════════════════════

# (packet_loss_pct, jitter_ms, condition_label)
_MOBILITY_IMPAIRMENTS: Dict[str, Tuple[float, float, str]] = {
    "stationary": (0.0,  2.0,  "excellent"),
    "indoor":     (0.05, 4.0,  "good"),
    "pedestrian": (0.1,  8.0,  "good"),
    "urban_car":  (0.2, 12.0,  "fair"),
    "highway":    (0.5, 20.0,  "fair"),
    "variable":   (0.0,  0.0,  "variable"),   # sampled per-session below
}

# Radio quality adds on top of mobility base
_RADIO_QUALITY_OFFSET: Dict[str, Tuple[float, float]] = {
    "excellent": (0.0,   0.0),
    "good":      (0.05,  3.0),
    "fair":      (0.2,  10.0),
    "poor":      (1.0,  30.0),
    "variable":  (0.0,   0.0),   # randomised per session
}

# Device profiles: max video bitrate kbps, preferred UA class, codec tier
_DEVICE_CAPS: Dict[str, dict] = {
    "iphone_premium":   {"max_video_kbps": 8000, "ua_class": "safari",  "codec_tier": "h265"},
    "android_premium":  {"max_video_kbps": 8000, "ua_class": "chrome",  "codec_tier": "vp9"},
    "android_midrange": {"max_video_kbps": 3000, "ua_class": "chrome",  "codec_tier": "h264"},
    "android_low":      {"max_video_kbps": 1000, "ua_class": "mobile",  "codec_tier": "h264"},
    "ipad":             {"max_video_kbps": 8000, "ua_class": "safari",  "codec_tier": "h265"},
    "tablet_android":   {"max_video_kbps": 4000, "ua_class": "chrome",  "codec_tier": "h264"},
    "laptop_windows":   {"max_video_kbps": 8000, "ua_class": "edge",    "codec_tier": "h264"},
    "laptop_mac":       {"max_video_kbps": 8000, "ua_class": "safari",  "codec_tier": "h265"},
    "iot_sensor":       {"max_video_kbps": 0,    "ua_class": "none",    "codec_tier": "none"},
    "iot_camera":       {"max_video_kbps": 2000, "ua_class": "none",    "codec_tier": "h264"},
    "cpe_router":       {"max_video_kbps": 8000, "ua_class": "chrome",  "codec_tier": "h265"},
}


# ══════════════════════════════════════════════════════════════════════════════
# Data model
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class SubscriberProfile:
    """
    Defines how a subscriber class behaves over time.

    apps is a list of (scenario_name, relative_weight) tuples.
    Weights need not sum to 1 — they are normalised internally.
    """
    user_type: str
    description: str
    apps: List[Tuple[str, float]]            # (scenario_name, weight)
    session_rate_per_hour: float             # λ for Poisson session arrivals
    session_duration_s: Tuple[float, float]  # (min, max) uniform sample
    mobility: str                            # key in _MOBILITY_IMPAIRMENTS
    radio_quality: str                       # key in _RADIO_QUALITY_OFFSET
    device: str                              # key in _DEVICE_CAPS

    # ── Sampling helpers ─────────────────────────────────────────────────────

    def pick_scenario(self) -> str:
        """Weighted random scenario from this profile's app pool."""
        names, weights = zip(*self.apps)
        total = sum(weights)
        r = random.uniform(0.0, total)
        cumulative = 0.0
        for name, w in zip(names, weights):
            cumulative += w
            if r <= cumulative:
                return name
        return names[-1]

    def session_duration(self) -> float:
        """Sample a session duration (seconds) from the profile range."""
        lo, hi = self.session_duration_s
        return random.uniform(lo, hi)

    def next_session_gap_s(self) -> float:
        """
        Time until the next session (seconds).
        Exponential inter-arrival with mean = 3600 / session_rate_per_hour.
        Clipped to [1, 7200] to avoid extremes.
        """
        if self.session_rate_per_hour <= 0:
            return 3600.0
        mean_gap = 3600.0 / self.session_rate_per_hour
        gap = random.expovariate(1.0 / mean_gap)
        return max(1.0, min(gap, 7200.0))

    def impairments(self) -> dict:
        """
        Return a dict of {packet_loss_pct, jitter_ms, condition} for this UE,
        combining mobility and radio_quality contributions.
        """
        mob = self.mobility if self.mobility in _MOBILITY_IMPAIRMENTS else "stationary"
        base_loss, base_jitter, base_cond = _MOBILITY_IMPAIRMENTS[mob]
        rq_loss, rq_jitter = _RADIO_QUALITY_OFFSET.get(
            self.radio_quality, (0.0, 0.0))

        # "variable" → sample uniformly from a broad range per session
        if mob == "variable" or self.radio_quality == "variable":
            loss   = random.uniform(0.0, 1.5)
            jitter = random.uniform(0.0, 40.0)
            cond   = random.choice(["excellent", "good", "fair", "poor"])
        else:
            loss   = base_loss + rq_loss
            jitter = base_jitter + rq_jitter
            cond   = base_cond

        return {
            "packet_loss_pct": round(loss, 3),
            "jitter_ms":       round(jitter, 1),
            "condition":       cond,
        }

    def device_caps(self) -> dict:
        """Return device capabilities dict."""
        return _DEVICE_CAPS.get(self.device, _DEVICE_CAPS["android_midrange"])


# ══════════════════════════════════════════════════════════════════════════════
# Pre-built subscriber profiles
# ══════════════════════════════════════════════════════════════════════════════

_PROFILES: Dict[str, SubscriberProfile] = {}


def _reg(p: SubscriberProfile) -> SubscriberProfile:
    _PROFILES[p.user_type] = p
    return p


# ── Heavy video / social media consumer ──────────────────────────────────────
_reg(SubscriberProfile(
    user_type="heavy_video_mobile",
    description="Mobile user streaming YouTube, WhatsApp calls, Instagram",
    apps=[
        ("youtube",        3.0),
        ("netflix",        2.0),
        ("whatsapp_call",  1.5),
        ("web_browse",     1.0),
        ("spotify",        0.5),
    ],
    session_rate_per_hour=12.0,
    session_duration_s=(60.0, 1800.0),
    mobility="urban_car",
    radio_quality="variable",
    device="android_midrange",
))

# ── VoLTE-heavy voice user ────────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="volte_heavy",
    description="User making many VoLTE and WhatsApp voice calls",
    apps=[
        ("volte_call",     3.0),
        ("whatsapp_call",  2.0),
        ("web_browse",     1.0),
        ("teams_call",     0.5),
    ],
    session_rate_per_hour=6.0,
    session_duration_s=(30.0, 600.0),
    mobility="urban_car",
    radio_quality="good",
    device="iphone_premium",
))

# ── Casual home broadband user ────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="casual_browser",
    description="Light user: web browsing, occasional video, music",
    apps=[
        ("web_browse",     4.0),
        ("youtube",        2.0),
        ("spotify",        1.5),
        ("download",       0.5),
    ],
    session_rate_per_hour=4.0,
    session_duration_s=(30.0, 600.0),
    mobility="stationary",
    radio_quality="excellent",
    device="laptop_windows",
))

# ── Enterprise / WFH worker ───────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="enterprise_user",
    description="Office/WFH worker: Teams, web, enterprise apps",
    apps=[
        ("teams_call",    3.0),
        ("web_browse",    3.0),
        ("enterprise_app", 2.0),
        ("grpc_api",       1.0),
        ("file_download",  0.5),
    ],
    session_rate_per_hour=8.0,
    session_duration_s=(60.0, 3600.0),
    mobility="stationary",
    radio_quality="excellent",
    device="laptop_windows",
))

# ── Gamer ─────────────────────────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="gamer",
    description="Competitive gamer: FPS and MOBA titles, Discord voice",
    apps=[
        ("gaming_fps",  3.0),
        ("gaming_moba", 2.0),
        ("discord",     2.0),
        ("web_browse",  1.0),
    ],
    session_rate_per_hour=2.0,
    session_duration_s=(900.0, 7200.0),
    mobility="stationary",
    radio_quality="good",
    device="laptop_windows",
))

# ── Streaming tablet user ─────────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="streaming_tablet",
    description="Tablet user: Netflix, YouTube, Spotify on the go",
    apps=[
        ("netflix",  3.0),
        ("youtube",  3.0),
        ("spotify",  1.5),
        ("web_browse", 0.5),
    ],
    session_rate_per_hour=3.0,
    session_duration_s=(300.0, 7200.0),
    mobility="pedestrian",
    radio_quality="fair",
    device="ipad",
))

# ── Road warrior (exec traveling) ────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="road_warrior",
    description="Exec on the move: calls, email, light browsing",
    apps=[
        ("teams_call",  3.0),
        ("volte_call",  2.0),
        ("web_browse",  2.0),
        ("zoom_call",   1.5),
    ],
    session_rate_per_hour=8.0,
    session_duration_s=(60.0, 1800.0),
    mobility="highway",
    radio_quality="variable",
    device="iphone_premium",
))

# ── IoT smart home device ─────────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="iot_home_device",
    description="Smart home sensor: periodic MQTT telemetry",
    apps=[
        ("iot_sensor", 1.0),
    ],
    session_rate_per_hour=120.0,     # one publish session every 30s
    session_duration_s=(5.0, 60.0),
    mobility="stationary",
    radio_quality="good",
    device="iot_sensor",
))

# ── Industrial IoT / SCADA device ─────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="iot_industrial_device",
    description="Factory PLC / SCADA node: high-frequency MQTT telemetry",
    apps=[
        ("iot_industrial", 1.0),
    ],
    session_rate_per_hour=720.0,     # one publish session every 5s
    session_duration_s=(2.0, 15.0),
    mobility="stationary",
    radio_quality="good",
    device="iot_sensor",
))

# ── 5G broadband CPE ──────────────────────────────────────────────────────────
_reg(SubscriberProfile(
    user_type="5g_cpe_household",
    description="5G fixed-wireless CPE: mixed household traffic",
    apps=[
        ("netflix",      3.0),
        ("youtube",      2.5),
        ("web_browse",   2.0),
        ("gaming_fps",   1.0),
        ("teams_call",   0.5),
        ("iot_sensor",   0.5),
    ],
    session_rate_per_hour=6.0,
    session_duration_s=(120.0, 3600.0),
    mobility="stationary",
    radio_quality="excellent",
    device="cpe_router",
))


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

PROFILES = _PROFILES


def get_profile(user_type: str) -> SubscriberProfile:
    """Return the SubscriberProfile for *user_type* (case-insensitive)."""
    p = _PROFILES.get(user_type.lower())
    if p is None:
        raise ValueError(
            f"Unknown subscriber profile '{user_type}'. "
            f"Available: {sorted(_PROFILES.keys())}"
        )
    return p


def list_profiles() -> List[str]:
    return sorted(_PROFILES.keys())
