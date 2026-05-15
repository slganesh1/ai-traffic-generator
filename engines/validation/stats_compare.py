"""
Traffic Statistics Comparator  —  Enhanced Realism Scoring Engine
==================================================================

Five-layer realism scoring system:

  Layer 1 — 5 Dimension Scores (0–100 each)
  ------------------------------------------
    TIMING   : IAT mean, IAT CoV, Hurst exponent
    SIZE     : pkt size mean/std/P50, bimodality coefficient
    PROTOCOL : TCP/UDP fraction, port entropy
    FLOW     : flow duration mean/std, flow rate
    PAYLOAD  : byte efficiency, header overhead ratio

  Layer 2 — Traffic-type specific dimension weights
  -------------------------------------------------
    voip:       timing=45%, size=15%, protocol=25%, flow=10%, payload=5%
    web_browse: timing=20%, size=25%, protocol=25%, flow=20%, payload=10%
    video:      timing=25%, size=30%, protocol=20%, flow=20%, payload=5%
    file_xfer:  timing=15%, size=30%, protocol=20%, flow=25%, payload=10%
    iot:        timing=35%, size=15%, protocol=20%, flow=25%, payload=5%
    game_fps:   timing=40%, size=20%, protocol=25%, flow=10%, payload=5%

  Layer 3 — Hurst Exponent (variance-time analysis, pure Python)
  --------------------------------------------------------------
    H = 0.5 : Poisson (no memory, machine-like)
    H > 0.5 : Long-range dependent (bursty, realistic internet traffic)
    H ~ 0.7–0.9 : typical web / video traffic

  Layer 4 — Bimodality Coefficient (Pearson)
  ------------------------------------------
    BC = (skewness² + 1) / kurtosis
    BC > 0.555 : bimodal distribution
    Expected for web (ACKs ~60B + data ~1400B), TLS handshake

  Layer 5 — Anomaly Fingerprint
  -----------------------------
    Natural-language explanation of WHY traffic fails each dimension.
    Severity: critical (red) | warning (orange) | info (blue)

Comparison methods (no scipy required)
---------------------------------------
  KS test            : Kolmogorov-Smirnov statistic (pure Python)
  Wasserstein dist   : Earth-mover distance
  Z-score            : (gen - ref) / ref_std
  Gaussian score     : 100 × exp(-z²/8)  — smooth 0–100 score

Built-in reference baselines
------------------------------
  voip_g711, voip_opus, web_browse, video_stream,
  file_transfer, iot_sensor, dns_only, tls_handshake,
  quic_stream, game_fps

Usage
-----
    from engines.validation.stats_compare import StatsCompare

    sc  = StatsCompare()
    rpt = sc.compare("capture.pcap", reference="voip_opus")
    print(rpt.summary())

    # Auto-detect closest baseline
    rpt = sc.compare("capture.pcap", reference="auto")

    # Just compute stats (no comparison)
    stats = sc.compute_stats("capture.pcap")
    print(stats)
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ── Reference baseline profiles ───────────────────────────────────────────────

@dataclass
class ReferenceProfile:
    name:               str
    description:        str

    # Packet size (bytes)
    pkt_size_mean:      float
    pkt_size_std:       float
    pkt_size_p50:       float

    # Inter-arrival time (ms)
    iat_mean_ms:        float
    iat_std_ms:         float
    iat_cov:            float   # std/mean  (1=Poisson, <0.5=regular, >2=bursty)

    # Flow
    flow_dur_mean_s:    float
    flow_dur_std_s:     float

    # Protocol mix (fractions summing to 1.0)
    proto_tcp_frac:     float
    proto_udp_frac:     float

    # Byte efficiency (payload / total)
    byte_efficiency:    float   # 0.0–1.0

    # Port entropy (0–1)
    port_entropy_min:   float
    port_entropy_max:   float

    # ── NEW Layer-2 / 3 / 4 fields (all have defaults → backward compatible) ──

    # Expected Hurst exponent range [H_min, H_max]
    hurst_min:          float = 0.50
    hurst_max:          float = 0.90

    # Expected bimodality coefficient (BC > 0.555 = bimodal)
    bimodal:            bool  = False   # True = expect bimodal pkt size dist

    # Per-traffic-type dimension weights (must sum to 1.0)
    w_timing:           float = 0.25
    w_size:             float = 0.25
    w_protocol:         float = 0.25
    w_flow:             float = 0.15
    w_payload:          float = 0.10


# ── Baselines ─────────────────────────────────────────────────────────────────
# Values derived from published network traffic measurements:
#   CAIDA, MAWI, IMC papers, RFC codec specs.

_BASELINES: Dict[str, ReferenceProfile] = {

    "voip_g711": ReferenceProfile(
        name            = "voip_g711",
        description     = "G.711 VoIP (PCM, 64kbps, 20ms ptime)",
        pkt_size_mean   = 214.0,
        pkt_size_std    = 8.0,
        pkt_size_p50    = 214.0,
        iat_mean_ms     = 20.0,
        iat_std_ms      = 0.5,
        iat_cov         = 0.025,
        flow_dur_mean_s = 60.0,
        flow_dur_std_s  = 30.0,
        proto_tcp_frac  = 0.02,
        proto_udp_frac  = 0.98,
        byte_efficiency = 0.72,
        port_entropy_min= 0.1,
        port_entropy_max= 0.4,
        hurst_min       = 0.55,
        hurst_max       = 0.65,
        bimodal         = False,
        w_timing        = 0.45,
        w_size          = 0.15,
        w_protocol      = 0.25,
        w_flow          = 0.10,
        w_payload       = 0.05,
    ),

    "voip_opus": ReferenceProfile(
        name            = "voip_opus",
        description     = "Opus VoIP (variable bitrate, 20ms ptime)",
        pkt_size_mean   = 150.0,
        pkt_size_std    = 55.0,
        pkt_size_p50    = 130.0,
        iat_mean_ms     = 20.0,
        iat_std_ms      = 1.2,
        iat_cov         = 0.06,
        flow_dur_mean_s = 120.0,
        flow_dur_std_s  = 60.0,
        proto_tcp_frac  = 0.05,
        proto_udp_frac  = 0.95,
        byte_efficiency = 0.60,
        port_entropy_min= 0.1,
        port_entropy_max= 0.4,
        hurst_min       = 0.55,
        hurst_max       = 0.70,
        bimodal         = False,
        w_timing        = 0.45,
        w_size          = 0.15,
        w_protocol      = 0.25,
        w_flow          = 0.10,
        w_payload       = 0.05,
    ),

    "web_browse": ReferenceProfile(
        name            = "web_browse",
        description     = "HTTP/2 Web browsing (Chrome-like)",
        pkt_size_mean   = 820.0,
        pkt_size_std    = 580.0,
        pkt_size_p50    = 600.0,
        iat_mean_ms     = 45.0,
        iat_std_ms      = 120.0,
        iat_cov         = 2.7,
        flow_dur_mean_s = 5.0,
        flow_dur_std_s  = 8.0,
        proto_tcp_frac  = 0.85,
        proto_udp_frac  = 0.15,
        byte_efficiency = 0.82,
        port_entropy_min= 0.2,
        port_entropy_max= 0.7,
        hurst_min       = 0.72,
        hurst_max       = 0.88,
        bimodal         = True,   # ACKs ~60B + data ~1400B
        w_timing        = 0.20,
        w_size          = 0.25,
        w_protocol      = 0.25,
        w_flow          = 0.20,
        w_payload       = 0.10,
    ),

    "video_stream": ReferenceProfile(
        name            = "video_stream",
        description     = "HLS/DASH ABR video streaming (720p)",
        pkt_size_mean   = 1350.0,
        pkt_size_std    = 180.0,
        pkt_size_p50    = 1400.0,
        iat_mean_ms     = 0.8,
        iat_std_ms      = 2.5,
        iat_cov         = 3.1,
        flow_dur_mean_s = 300.0,
        flow_dur_std_s  = 180.0,
        proto_tcp_frac  = 0.60,
        proto_udp_frac  = 0.40,
        byte_efficiency = 0.95,
        port_entropy_min= 0.1,
        port_entropy_max= 0.4,
        hurst_min       = 0.70,
        hurst_max       = 0.85,
        bimodal         = False,
        w_timing        = 0.25,
        w_size          = 0.30,
        w_protocol      = 0.20,
        w_flow          = 0.20,
        w_payload       = 0.05,
    ),

    "file_transfer": ReferenceProfile(
        name            = "file_transfer",
        description     = "HTTP file download (large file, bulk TCP)",
        pkt_size_mean   = 1400.0,
        pkt_size_std    = 120.0,
        pkt_size_p50    = 1448.0,
        iat_mean_ms     = 0.2,
        iat_std_ms      = 0.5,
        iat_cov         = 2.5,
        flow_dur_mean_s = 30.0,
        flow_dur_std_s  = 20.0,
        proto_tcp_frac  = 0.99,
        proto_udp_frac  = 0.01,
        byte_efficiency = 0.96,
        port_entropy_min= 0.05,
        port_entropy_max= 0.2,
        hurst_min       = 0.65,
        hurst_max       = 0.80,
        bimodal         = False,
        w_timing        = 0.15,
        w_size          = 0.30,
        w_protocol      = 0.20,
        w_flow          = 0.25,
        w_payload       = 0.10,
    ),

    "iot_sensor": ReferenceProfile(
        name            = "iot_sensor",
        description     = "MQTT IoT sensor telemetry (periodic small messages)",
        pkt_size_mean   = 80.0,
        pkt_size_std    = 30.0,
        pkt_size_p50    = 70.0,
        iat_mean_ms     = 1000.0,
        iat_std_ms      = 50.0,
        iat_cov         = 0.05,
        flow_dur_mean_s = 3600.0,
        flow_dur_std_s  = 1800.0,
        proto_tcp_frac  = 0.80,
        proto_udp_frac  = 0.20,
        byte_efficiency = 0.55,
        port_entropy_min= 0.02,
        port_entropy_max= 0.15,
        hurst_min       = 0.50,
        hurst_max       = 0.58,
        bimodal         = False,
        w_timing        = 0.35,
        w_size          = 0.15,
        w_protocol      = 0.20,
        w_flow          = 0.25,
        w_payload       = 0.05,
    ),

    "dns_only": ReferenceProfile(
        name            = "dns_only",
        description     = "DNS query/response traffic only",
        pkt_size_mean   = 95.0,
        pkt_size_std    = 60.0,
        pkt_size_p50    = 75.0,
        iat_mean_ms     = 100.0,
        iat_std_ms      = 200.0,
        iat_cov         = 2.0,
        flow_dur_mean_s = 0.05,
        flow_dur_std_s  = 0.1,
        proto_tcp_frac  = 0.05,
        proto_udp_frac  = 0.95,
        byte_efficiency = 0.60,
        port_entropy_min= 0.05,
        port_entropy_max= 0.3,
        hurst_min       = 0.60,
        hurst_max       = 0.78,
        bimodal         = True,   # query ~60B + response ~130B
        w_timing        = 0.25,
        w_size          = 0.25,
        w_protocol      = 0.25,
        w_flow          = 0.20,
        w_payload       = 0.05,
    ),

    "tls_handshake": ReferenceProfile(
        name            = "tls_handshake",
        description     = "TLS 1.3 handshake (Chrome to HTTPS server)",
        pkt_size_mean   = 620.0,
        pkt_size_std    = 460.0,
        pkt_size_p50    = 580.0,
        iat_mean_ms     = 5.0,
        iat_std_ms      = 8.0,
        iat_cov         = 1.6,
        flow_dur_mean_s = 0.3,
        flow_dur_std_s  = 0.2,
        proto_tcp_frac  = 1.00,
        proto_udp_frac  = 0.00,
        byte_efficiency = 0.75,
        port_entropy_min= 0.02,
        port_entropy_max= 0.2,
        hurst_min       = 0.58,
        hurst_max       = 0.75,
        bimodal         = True,   # ClientHello large + ACKs small
        w_timing        = 0.25,
        w_size          = 0.25,
        w_protocol      = 0.25,
        w_flow          = 0.15,
        w_payload       = 0.10,
    ),

    "quic_stream": ReferenceProfile(
        name            = "quic_stream",
        description     = "QUIC/HTTP3 stream (Google-style)",
        pkt_size_mean   = 1250.0,
        pkt_size_std    = 220.0,
        pkt_size_p50    = 1350.0,
        iat_mean_ms     = 1.0,
        iat_std_ms      = 3.0,
        iat_cov         = 3.0,
        flow_dur_mean_s = 8.0,
        flow_dur_std_s  = 5.0,
        proto_tcp_frac  = 0.00,
        proto_udp_frac  = 1.00,
        byte_efficiency = 0.92,
        port_entropy_min= 0.05,
        port_entropy_max= 0.3,
        hurst_min       = 0.68,
        hurst_max       = 0.82,
        bimodal         = False,
        w_timing        = 0.25,
        w_size          = 0.25,
        w_protocol      = 0.25,
        w_flow          = 0.15,
        w_payload       = 0.10,
    ),

    "game_fps": ReferenceProfile(
        name            = "game_fps",
        description     = "FPS game UDP state updates (64Hz tickrate)",
        pkt_size_mean   = 120.0,
        pkt_size_std    = 40.0,
        pkt_size_p50    = 110.0,
        iat_mean_ms     = 15.6,
        iat_std_ms      = 2.0,
        iat_cov         = 0.13,
        flow_dur_mean_s = 1800.0,
        flow_dur_std_s  = 600.0,
        proto_tcp_frac  = 0.10,
        proto_udp_frac  = 0.90,
        byte_efficiency = 0.75,
        port_entropy_min= 0.05,
        port_entropy_max= 0.3,
        hurst_min       = 0.55,
        hurst_max       = 0.68,
        bimodal         = False,
        w_timing        = 0.40,
        w_size          = 0.20,
        w_protocol      = 0.25,
        w_flow          = 0.10,
        w_payload       = 0.05,
    ),
}


# ── Traffic statistics ─────────────────────────────────────────────────────────

@dataclass
class TrafficStats:
    """Statistical properties computed from a PCAP file."""
    pcap_path:        str
    total_packets:    int     = 0
    total_bytes:      int     = 0
    total_flows:      int     = 0
    duration_s:       float   = 0.0

    # Packet size distribution
    pkt_size_mean:    float   = 0.0
    pkt_size_std:     float   = 0.0
    pkt_size_min:     float   = 0.0
    pkt_size_max:     float   = 0.0
    pkt_size_p25:     float   = 0.0
    pkt_size_p50:     float   = 0.0
    pkt_size_p75:     float   = 0.0
    pkt_size_p95:     float   = 0.0

    # IAT distribution (milliseconds)
    iat_mean_ms:      float   = 0.0
    iat_std_ms:       float   = 0.0
    iat_min_ms:       float   = 0.0
    iat_max_ms:       float   = 0.0
    iat_cov:          float   = 0.0
    iat_p50_ms:       float   = 0.0
    iat_p95_ms:       float   = 0.0

    # Flow durations (seconds)
    flow_dur_mean_s:  float   = 0.0
    flow_dur_std_s:   float   = 0.0

    # Protocol mix
    proto_tcp_frac:   float   = 0.0
    proto_udp_frac:   float   = 0.0
    proto_other_frac: float   = 0.0

    # Port diversity (Shannon entropy, 0–1 normalised by log2(65536))
    port_entropy:     float   = 0.0

    # Byte efficiency (payload / frame)
    byte_efficiency:  float   = 0.0

    # ── New Layer 3/4 fields ──────────────────────────────────────────────────
    hurst_exponent:   float   = 0.0   # 0.5=Poisson, >0.5=bursty/LRD
    bimodality_coeff: float   = 0.0   # Pearson BC; >0.555 = bimodal

    # Raw sample arrays (for KS/Wasserstein tests)
    pkt_sizes:        List[float] = field(default_factory=list)
    iats_ms:          List[float] = field(default_factory=list)

    def __str__(self) -> str:
        return (
            "TrafficStats(%s)\n"
            "  packets=%d  flows=%d  duration=%.1fs\n"
            "  pkt_size  mean=%.0fB  std=%.0f  p50=%.0f  p95=%.0f\n"
            "  iat       mean=%.1fms  std=%.1f  CoV=%.2f\n"
            "  proto     TCP=%.0f%%  UDP=%.0f%%  other=%.0f%%\n"
            "  port_entropy=%.2f  byte_eff=%.2f\n"
            "  hurst=%.3f  bimodality_coeff=%.3f"
        ) % (
            os.path.basename(self.pcap_path),
            self.total_packets, self.total_flows, self.duration_s,
            self.pkt_size_mean, self.pkt_size_std, self.pkt_size_p50,
            self.pkt_size_p95,
            self.iat_mean_ms, self.iat_std_ms, self.iat_cov,
            self.proto_tcp_frac   * 100,
            self.proto_udp_frac   * 100,
            self.proto_other_frac * 100,
            self.port_entropy, self.byte_efficiency,
            self.hurst_exponent, self.bimodality_coeff,
        )

    def to_dict(self) -> dict:
        d = {k: v for k, v in vars(self).items()
             if not isinstance(v, list)}
        return d


# ── Dimension score & anomaly ─────────────────────────────────────────────────

@dataclass
class DimensionScore:
    """One of the 5 realism dimensions."""
    name:       str             # "timing" | "size" | "protocol" | "flow" | "payload"
    label:      str             # human-readable: "Timing Realism"
    score:      float           # 0.0 – 100.0
    weight:     float           # fraction of weighted total
    verdict:    str             # "EXCELLENT" | "GOOD" | "WARN" | "FAIL"
    detail:     str             # brief explanation
    sub_scores: dict = field(default_factory=dict)  # component → 0–100


@dataclass
class AnomalyFingerprint:
    """Natural-language description of a specific realism failure."""
    metric:        str    # e.g. "iat_cov"
    severity:      str    # "critical" | "warning" | "info"
    message:       str    # human-readable explanation
    generated_val: str    # what we measured
    expected_val:  str    # what we expected


# ── Comparison result ─────────────────────────────────────────────────────────

@dataclass
class MetricComparison:
    name:       str
    generated:  float
    reference:  float
    z_score:    float
    ks_stat:    float
    passed:     bool
    detail:     str


@dataclass
class CompareReport:
    pcap_path:        str
    reference_name:   str
    reference_desc:   str
    generated_stats:  TrafficStats
    reference:        ReferenceProfile
    comparisons:      List[MetricComparison]  = field(default_factory=list)
    overall_score:    float = 0.0
    overall_pass:     bool  = False
    closest_match:    str   = ""

    # ── New enhanced fields ────────────────────────────────────────────────────
    dimension_scores: List[DimensionScore]    = field(default_factory=list)
    anomalies:        List[AnomalyFingerprint]= field(default_factory=list)
    weighted_score:   float = 0.0    # weighted by traffic-type dimension weights
    hurst_exponent:   float = 0.0
    bimodality_coeff: float = 0.0

    def summary(self) -> str:
        verdict = "PASS" if self.overall_pass else "FAIL"
        lines = [
            "",
            "=" * 76,
            " Traffic Realism Report  [%s]  score=%.1f%%  weighted=%.1f%%" % (
                verdict, self.overall_score * 100, self.weighted_score * 100),
            "=" * 76,
            "  Generated  : %s" % os.path.basename(self.pcap_path),
            "  Reference  : %s  (%s)" % (self.reference_name, self.reference_desc),
            "  Closest    : %s" % self.closest_match,
            "  Hurst H    : %.3f  (0.5=Poisson  0.7-0.9=bursty/realistic)" % (
                self.hurst_exponent),
            "  Bimodality : %.3f  (%s)" % (
                self.bimodality_coeff,
                "bimodal" if self.bimodality_coeff > 0.555 else "unimodal"),
        ]

        if self.dimension_scores:
            lines += [
                "",
                "  ── Dimension Scores ──────────────────────────────────────────",
                "  %-12s  %-8s  %-7s  %-12s  %s" % (
                    "DIMENSION", "SCORE", "WEIGHT", "VERDICT", "DETAIL"),
                "  " + "-" * 62,
            ]
            for d in self.dimension_scores:
                lines.append("  %-12s  %5.1f/100  %5.0f%%   %-12s  %s" % (
                    d.label[:12], d.score, d.weight * 100, d.verdict, d.detail[:40]))

        if self.anomalies:
            crits  = [a for a in self.anomalies if a.severity == "critical"]
            warns  = [a for a in self.anomalies if a.severity == "warning"]
            if crits or warns:
                lines += ["", "  ── Anomalies ─────────────────────────────────────────────────"]
                for a in crits:
                    lines.append("  [CRITICAL] %s" % a.message)
                    lines.append("             got=%s  expected=%s" % (
                        a.generated_val, a.expected_val))
                for a in warns:
                    lines.append("  [WARNING]  %s" % a.message)
                    lines.append("             got=%s  expected=%s" % (
                        a.generated_val, a.expected_val))

        lines += [
            "",
            "  ── Per-Metric ────────────────────────────────────────────────────",
            "  %-28s  %-10s  %-10s  %s" % ("METRIC", "GENERATED", "REFERENCE", "STATUS"),
            "  " + "-" * 62,
        ]
        for c in self.comparisons:
            sym = "[PASS]" if c.passed else "[FAIL]"
            lines.append("  %-28s  %-10s  %-10s  %s  z=%.1f" % (
                c.name, _fmt(c.generated), _fmt(c.reference), sym, c.z_score))
        lines += [
            "  " + "-" * 62,
            "  OVERALL: %s  flat=%.1f%%  weighted=%.1f%%" % (
                verdict, self.overall_score * 100, self.weighted_score * 100),
            "=" * 76,
            "",
        ]
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "pcap_path":        self.pcap_path,
            "reference":        self.reference_name,
            "overall_pass":     self.overall_pass,
            "overall_score":    round(self.overall_score,    4),
            "weighted_score":   round(self.weighted_score,   4),
            "closest_match":    self.closest_match,
            "hurst_exponent":   round(self.hurst_exponent,   4),
            "bimodality_coeff": round(self.bimodality_coeff, 4),
            "dimension_scores": [
                {
                    "name":      d.name,
                    "label":     d.label,
                    "score":     round(d.score, 2),
                    "weight":    round(d.weight, 3),
                    "verdict":   d.verdict,
                    "detail":    d.detail,
                    "sub_scores":d.sub_scores,
                }
                for d in self.dimension_scores
            ],
            "anomalies": [
                {
                    "metric":        a.metric,
                    "severity":      a.severity,
                    "message":       a.message,
                    "generated_val": a.generated_val,
                    "expected_val":  a.expected_val,
                }
                for a in self.anomalies
            ],
            "comparisons": [
                {
                    "name":      c.name,
                    "generated": c.generated,
                    "reference": c.reference,
                    "z_score":   round(c.z_score,  2),
                    "ks_stat":   round(c.ks_stat,  4),
                    "passed":    c.passed,
                    "detail":    c.detail,
                }
                for c in self.comparisons
            ],
            "generated_stats": self.generated_stats.to_dict(),
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)


def _fmt(v: float) -> str:
    if v == 0:   return "0"
    if v >= 1000: return "%.0f" % v
    if v >= 10:  return "%.1f" % v
    return "%.3f" % v


# ── Statistical helpers ────────────────────────────────────────────────────────

def _mean(xs: List[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def _std(xs: List[float], mean: float = None) -> float:
    if len(xs) < 2:
        return 0.0
    m  = mean if mean is not None else _mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def _percentile(xs: List[float], p: float) -> float:
    if not xs:
        return 0.0
    s   = sorted(xs)
    idx = (len(s) - 1) * p / 100.0
    lo  = int(idx)
    hi  = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def _ks_statistic(a: List[float], b: List[float]) -> float:
    if not a or not b:
        return 1.0
    _MAX = 2000
    if len(a) > _MAX:
        step = len(a) // _MAX; a = a[::step]
    if len(b) > _MAX:
        step = len(b) // _MAX; b = b[::step]
    sa, sb = sorted(a), sorted(b)
    na, nb = len(sa), len(sb)
    all_vals = sorted(set(sa + sb))
    ia, ib   = 0, 0
    max_diff = 0.0
    for v in all_vals:
        while ia < na and sa[ia] <= v: ia += 1
        while ib < nb and sb[ib] <= v: ib += 1
        max_diff = max(max_diff, abs(ia / na - ib / nb))
    return max_diff


def _wasserstein_1d(a: List[float], b: List[float]) -> float:
    if not a or not b:
        return float("inf")
    _MAX = 2000
    if len(a) > _MAX:
        step = len(a) // _MAX; a = a[::step]
    if len(b) > _MAX:
        step = len(b) // _MAX; b = b[::step]
    sa, sb = sorted(a), sorted(b)
    na, nb = len(sa), len(sb)
    n    = max(na, nb)
    qa   = [sa[int((i / (n - 1)) * (na - 1))] for i in range(n)]
    qb   = [sb[int((i / (n - 1)) * (nb - 1))] for i in range(n)]
    return sum(abs(qa[i] - qb[i]) for i in range(n)) / n


def _shannon_entropy(counts: Dict) -> float:
    total = sum(counts.values())
    if total == 0:
        return 0.0
    probs = [v / total for v in counts.values() if v > 0]
    H     = -sum(p * math.log2(p) for p in probs)
    Hmax  = math.log2(65536)
    return H / Hmax


# ── NEW: Layer 3 — Hurst exponent (variance-time, pure Python) ────────────────

def _hurst(iats_ms: List[float], min_samples: int = 50) -> float:
    """
    Estimate the Hurst exponent via variance-time (aggregated variance) analysis.

    Returns H in [0, 1]:
      H = 0.5  → Poisson / random (no memory, machine-generated look)
      H > 0.5  → Long-range dependent, bursty (realistic internet traffic)
      H = 1.0  → perfectly self-similar (maximum burstiness)

    Algorithm
    ---------
    For each scale m = 1, 2, 4, ...:
      1. Aggregate IAT series into non-overlapping blocks of size m
      2. Compute block-mean variance V(m)
    Fit: log V(m) = (2H - 2) log(m) + const
    Solve: H = 1 + slope / 2
    """
    if len(iats_ms) < min_samples:
        return 0.5

    xs = iats_ms[:5000]   # cap for speed
    n  = len(xs)
    log_scales    = []
    log_variances = []

    m = 1
    while m <= n // 8 and len(log_scales) < 10:
        agg = []
        for i in range(0, n - m + 1, m):
            blk = xs[i: i + m]
            agg.append(sum(blk) / m)
        if len(agg) < 4:
            break
        v = _std(agg) ** 2
        if v > 1e-12:
            log_scales.append(math.log2(max(m, 1)))
            log_variances.append(math.log2(v))
        m *= 2

    if len(log_scales) < 3:
        return 0.5

    # Ordinary least-squares slope
    n_pts = len(log_scales)
    sx    = sum(log_scales)
    sy    = sum(log_variances)
    sxx   = sum(s * s for s in log_scales)
    sxy   = sum(log_scales[i] * log_variances[i] for i in range(n_pts))
    denom = n_pts * sxx - sx * sx
    if abs(denom) < 1e-12:
        return 0.5

    slope = (n_pts * sxy - sx * sy) / denom
    H     = 1.0 + slope / 2.0          # slope = 2H - 2
    return round(max(0.0, min(1.0, H)), 4)


# ── NEW: Layer 4 — Bimodality coefficient (Pearson BC) ───────────────────────

def _bimodality(xs: List[float]) -> float:
    """
    Pearson bimodality coefficient.
      BC = (skewness² + 1) / kurtosis
      BC > 0.555 → bimodal distribution
      BC < 0.555 → unimodal

    Use case: web traffic has bimodal packet sizes (ACKs ~60B + data ~1400B).
    """
    n = len(xs)
    if n < 8:
        return 0.0
    m = _mean(xs)
    s = _std(xs, m)
    if s < 1e-9:
        return 0.0

    # Central moments
    m3 = sum((x - m) ** 3 for x in xs) / n
    m4 = sum((x - m) ** 4 for x in xs) / n

    skew = m3 / (s ** 3)
    kurt = m4 / (s ** 4)
    if kurt < 1e-9:
        return 0.0

    bc = (skew ** 2 + 1.0) / kurt
    return round(bc, 4)


# ── NEW: Smooth scoring helper ────────────────────────────────────────────────

def _z_to_score(z: float) -> float:
    """
    Convert a z-score to a 0–100 score using a Gaussian decay.
      score = 100 × exp(-z² / 8)

    z=0 → 100   (perfect match)
    z=1 → 88    (excellent)
    z=2 → 61    (acceptable)
    z=3 → 33    (warning)
    z=4 → 14    (fail)
    z=5 →  4    (critical fail)
    """
    return round(100.0 * math.exp(-(z ** 2) / 8.0), 2)


def _score_verdict(score: float) -> str:
    if score >= 85:   return "EXCELLENT"
    if score >= 70:   return "GOOD"
    if score >= 50:   return "WARN"
    return "FAIL"


# ── StatsCompare ──────────────────────────────────────────────────────────────

class StatsCompare:
    """
    Parse a PCAP and compare its statistics against a reference baseline.

    Parameters
    ----------
    thresholds : dict of metric_name -> max_z_score  (default 2.5)
    """

    _DEFAULT_Z = 2.5

    def __init__(self, thresholds: Optional[Dict[str, float]] = None) -> None:
        self._z_thresholds = thresholds or {}

    def available_references(self) -> List[str]:
        return sorted(_BASELINES.keys())

    # ── Public: compute stats ─────────────────────────────────────────────────

    def compute_stats(self, pcap_path: str) -> TrafficStats:
        """Parse PCAP and return a TrafficStats object (includes Hurst + BC)."""
        from engines.ml.pcap_parser import parse_pcap, flows_from_records

        records = parse_pcap(pcap_path)
        if not records:
            return TrafficStats(pcap_path=pcap_path)

        flows  = flows_from_records(records)
        stats  = TrafficStats(
            pcap_path     = pcap_path,
            total_packets = len(records),
        )

        # Packet sizes
        sizes = [r.orig_len for r in records if r.orig_len > 0]
        if sizes:
            m = _mean(sizes)
            s = _std(sizes, m)
            stats.pkt_size_mean = round(m, 2)
            stats.pkt_size_std  = round(s, 2)
            stats.pkt_size_min  = min(sizes)
            stats.pkt_size_max  = max(sizes)
            stats.pkt_size_p25  = round(_percentile(sizes, 25), 2)
            stats.pkt_size_p50  = round(_percentile(sizes, 50), 2)
            stats.pkt_size_p75  = round(_percentile(sizes, 75), 2)
            stats.pkt_size_p95  = round(_percentile(sizes, 95), 2)
            stats.pkt_sizes     = sizes[:5000]
            stats.total_bytes   = sum(sizes)
            stats.bimodality_coeff = _bimodality(sizes[:2000])

        # IATs
        iats_ms = []
        for flow in flows:
            pkts = sorted(flow.packets, key=lambda p: p.ts_ms)
            for i in range(1, len(pkts)):
                dt = pkts[i].ts_ms - pkts[i-1].ts_ms
                if 0 < dt < 60_000:
                    iats_ms.append(dt)

        all_sorted  = sorted(records, key=lambda r: r.ts_ms)
        global_iats = []
        for i in range(1, len(all_sorted)):
            dt = all_sorted[i].ts_ms - all_sorted[i-1].ts_ms
            if 0 < dt < 60_000:
                global_iats.append(dt)

        iat_data = iats_ms if iats_ms else global_iats
        if iat_data:
            m = _mean(iat_data)
            s = _std(iat_data, m)
            stats.iat_mean_ms  = round(m, 3)
            stats.iat_std_ms   = round(s, 3)
            stats.iat_min_ms   = round(min(iat_data), 3)
            stats.iat_max_ms   = round(max(iat_data), 3)
            stats.iat_cov      = round(s / max(m, 1e-9), 3)
            stats.iat_p50_ms   = round(_percentile(iat_data, 50), 3)
            stats.iat_p95_ms   = round(_percentile(iat_data, 95), 3)
            stats.iats_ms      = iat_data[:5000]
            stats.hurst_exponent = _hurst(iat_data)

        if all_sorted:
            stats.duration_s = round(
                (all_sorted[-1].ts_ms - all_sorted[0].ts_ms) / 1000.0, 3)

        stats.total_flows = len(flows)
        flow_durs = [f.duration_ms / 1000.0 for f in flows if f.duration_ms > 0]
        if flow_durs:
            m = _mean(flow_durs)
            s = _std(flow_durs, m)
            stats.flow_dur_mean_s = round(m, 3)
            stats.flow_dur_std_s  = round(s, 3)

        tcp_pkts   = sum(1 for r in records if r.proto == "TCP")
        udp_pkts   = sum(1 for r in records if r.proto == "UDP")
        other_pkts = len(records) - tcp_pkts - udp_pkts
        n          = max(1, len(records))
        stats.proto_tcp_frac   = round(tcp_pkts   / n, 4)
        stats.proto_udp_frac   = round(udp_pkts   / n, 4)
        stats.proto_other_frac = round(other_pkts / n, 4)

        dst_ports: Dict[int, int] = {}
        for r in records:
            if r.dst_port > 0:
                dst_ports[r.dst_port] = dst_ports.get(r.dst_port, 0) + 1
        stats.port_entropy = round(_shannon_entropy(dst_ports), 4)

        payload_bytes = sum(r.payload_len for r in records)
        total_bytes   = sum(r.orig_len    for r in records)
        stats.byte_efficiency = round(payload_bytes / max(1, total_bytes), 4)

        return stats

    # ── Public: compare ────────────────────────────────────────────────────────

    def compare(self,
                pcap_path: str,
                reference: str = "auto") -> CompareReport:
        """
        Compare PCAP statistics against a named reference baseline.

        Parameters
        ----------
        pcap_path : path to the generated PCAP
        reference : baseline name  ("auto" = pick closest match automatically)

        Returns
        -------
        CompareReport with per-metric pass/fail, 5 dimension scores,
        weighted overall score, Hurst exponent, bimodality coefficient,
        and anomaly fingerprints.
        """
        stats   = self.compute_stats(pcap_path)
        closest = self._find_closest(stats)

        if reference == "auto":
            reference = closest

        if reference not in _BASELINES:
            raise ValueError("Unknown reference '%s'. Choose from: %s" % (
                reference, ", ".join(_BASELINES.keys())))

        ref    = _BASELINES[reference]
        report = CompareReport(
            pcap_path        = pcap_path,
            reference_name   = reference,
            reference_desc   = ref.description,
            generated_stats  = stats,
            reference        = ref,
            closest_match    = closest,
            hurst_exponent   = stats.hurst_exponent,
            bimodality_coeff = stats.bimodality_coeff,
        )

        # Layer 1 — legacy per-metric comparisons (preserved for UI table)
        self._compare_metric(report, stats, ref)

        # Legacy flat score
        if report.comparisons:
            scores = [1.0 - min(1.0, abs(c.z_score) / 5.0)
                      for c in report.comparisons]
            report.overall_score = round(sum(scores) / len(scores), 4)
            report.overall_pass  = all(c.passed for c in report.comparisons)

        # Layer 2–5 — dimension scores + anomalies
        dims = self._compute_dimensions(stats, ref)
        report.dimension_scores = dims

        weighted = sum(d.score * d.weight for d in dims) / 100.0
        report.weighted_score = round(weighted, 4)

        report.anomalies = self._detect_anomalies(stats, ref)

        return report

    # ── NEW: Dimension scoring ────────────────────────────────────────────────

    def _compute_dimensions(self,
                             stats: TrafficStats,
                             ref:   ReferenceProfile) -> List[DimensionScore]:
        return [
            self._dim_timing(stats,   ref),
            self._dim_size(stats,     ref),
            self._dim_protocol(stats, ref),
            self._dim_flow(stats,     ref),
            self._dim_payload(stats,  ref),
        ]

    def _dim_timing(self, stats: TrafficStats, ref: ReferenceProfile) -> DimensionScore:
        """Timing Realism — IAT mean, CoV, Hurst exponent."""
        sub = {}

        # IAT mean (40%)
        if ref.iat_mean_ms > 0:
            z_mean = abs(stats.iat_mean_ms - ref.iat_mean_ms) / max(ref.iat_mean_ms * 0.5, 1e-9)
            sub["iat_mean"] = _z_to_score(z_mean)
        else:
            sub["iat_mean"] = 100.0

        # IAT CoV — burstiness match (40%)
        if ref.iat_cov > 0:
            z_cov = abs(stats.iat_cov - ref.iat_cov) / max(ref.iat_cov * 0.6, 1e-9)
            sub["iat_cov"] = _z_to_score(z_cov)
        else:
            sub["iat_cov"] = 100.0

        # Hurst exponent (20%)
        H = stats.hurst_exponent
        if ref.hurst_min <= H <= ref.hurst_max:
            sub["hurst"] = 100.0
        else:
            gap = max(ref.hurst_min - H, H - ref.hurst_max, 0)
            sub["hurst"] = _z_to_score(gap / 0.1)   # 0.1 = 1 sigma in Hurst units

        score = (sub["iat_mean"] * 0.40
                 + sub["iat_cov"]  * 0.40
                 + sub["hurst"]    * 0.20)

        detail = "IAT=%.1fms(ref %.1f) CoV=%.2f(ref %.2f) H=%.3f[%.2f-%.2f]" % (
            stats.iat_mean_ms, ref.iat_mean_ms,
            stats.iat_cov,     ref.iat_cov,
            H, ref.hurst_min,  ref.hurst_max)

        return DimensionScore("timing", "Timing", round(score, 1),
                               ref.w_timing, _score_verdict(score), detail, sub)

    def _dim_size(self, stats: TrafficStats, ref: ReferenceProfile) -> DimensionScore:
        """Size Realism — mean, std, P50, bimodality."""
        sub = {}

        if ref.pkt_size_mean > 0:
            z_mean = abs(stats.pkt_size_mean - ref.pkt_size_mean) / max(ref.pkt_size_mean * 0.35, 1)
            sub["size_mean"] = _z_to_score(z_mean)
        else:
            sub["size_mean"] = 100.0

        if ref.pkt_size_std > 0:
            z_std = abs(stats.pkt_size_std - ref.pkt_size_std) / max(ref.pkt_size_std * 0.6, 1)
            sub["size_std"] = _z_to_score(z_std)
        else:
            sub["size_std"] = 100.0

        if ref.pkt_size_p50 > 0:
            z_p50 = abs(stats.pkt_size_p50 - ref.pkt_size_p50) / max(ref.pkt_size_p50 * 0.4, 1)
            sub["size_p50"] = _z_to_score(z_p50)
        else:
            sub["size_p50"] = 100.0

        # Bimodality (20%): expected vs actual
        if ref.bimodal:
            # We expect BC > 0.555; penalise unimodal traffic
            bc_score = 100.0 if stats.bimodality_coeff > 0.555 else (
                _z_to_score((0.555 - stats.bimodality_coeff) / 0.15))
            sub["bimodality"] = bc_score
        else:
            # We expect unimodal; penalise if bimodal
            bc_score = 100.0 if stats.bimodality_coeff <= 0.555 else (
                _z_to_score((stats.bimodality_coeff - 0.555) / 0.15))
            sub["bimodality"] = bc_score

        score = (sub["size_mean"]  * 0.35
                 + sub["size_std"] * 0.25
                 + sub["size_p50"] * 0.20
                 + sub["bimodality"] * 0.20)

        bc_tag = ("bimodal" if stats.bimodality_coeff > 0.555 else "unimodal")
        detail = "mean=%.0fB(ref %.0f) std=%.0f(ref %.0f) BC=%.3f(%s)" % (
            stats.pkt_size_mean, ref.pkt_size_mean,
            stats.pkt_size_std,  ref.pkt_size_std,
            stats.bimodality_coeff, bc_tag)

        return DimensionScore("size", "Size", round(score, 1),
                               ref.w_size, _score_verdict(score), detail, sub)

    def _dim_protocol(self, stats: TrafficStats, ref: ReferenceProfile) -> DimensionScore:
        """Protocol Realism — TCP/UDP fraction, port entropy."""
        sub = {}

        # TCP fraction
        z_tcp = abs(stats.proto_tcp_frac - ref.proto_tcp_frac) / max(ref.proto_tcp_frac * 0.3, 0.05)
        sub["tcp_frac"] = _z_to_score(z_tcp)

        # UDP fraction
        z_udp = abs(stats.proto_udp_frac - ref.proto_udp_frac) / max(ref.proto_udp_frac * 0.3, 0.05)
        sub["udp_frac"] = _z_to_score(z_udp)

        # Port entropy
        ent = stats.port_entropy
        if ref.port_entropy_min <= ent <= ref.port_entropy_max:
            sub["port_entropy"] = 100.0
        else:
            gap = max(ref.port_entropy_min - ent, ent - ref.port_entropy_max, 0)
            rng = max(ref.port_entropy_max - ref.port_entropy_min, 0.05)
            sub["port_entropy"] = _z_to_score(gap / rng)

        score = (sub["tcp_frac"]     * 0.35
                 + sub["udp_frac"]   * 0.35
                 + sub["port_entropy"] * 0.30)

        detail = "TCP=%.0f%%(ref %.0f%%) UDP=%.0f%%(ref %.0f%%) entropy=%.3f[%.2f-%.2f]" % (
            stats.proto_tcp_frac * 100, ref.proto_tcp_frac * 100,
            stats.proto_udp_frac * 100, ref.proto_udp_frac * 100,
            ent, ref.port_entropy_min, ref.port_entropy_max)

        return DimensionScore("protocol", "Protocol", round(score, 1),
                               ref.w_protocol, _score_verdict(score), detail, sub)

    def _dim_flow(self, stats: TrafficStats, ref: ReferenceProfile) -> DimensionScore:
        """Flow Realism — duration mean, std, flow count rate."""
        sub = {}

        if ref.flow_dur_mean_s > 0:
            z_dur = abs(stats.flow_dur_mean_s - ref.flow_dur_mean_s) / max(
                ref.flow_dur_mean_s * 0.5, 1e-9)
            sub["flow_dur_mean"] = _z_to_score(z_dur)
        else:
            sub["flow_dur_mean"] = 100.0

        if ref.flow_dur_std_s > 0:
            z_std = abs(stats.flow_dur_std_s - ref.flow_dur_std_s) / max(
                ref.flow_dur_std_s * 0.6, 1e-9)
            sub["flow_dur_std"] = _z_to_score(z_std)
        else:
            sub["flow_dur_std"] = 100.0

        # Flow rate (flows per second) — penalise if no flow data
        if stats.duration_s > 0 and stats.total_flows > 0:
            sub["flow_rate"] = 80.0   # present = partial credit
        elif stats.total_flows == 0:
            sub["flow_rate"] = 30.0
        else:
            sub["flow_rate"] = 80.0

        score = (sub["flow_dur_mean"] * 0.45
                 + sub["flow_dur_std"] * 0.35
                 + sub["flow_rate"]   * 0.20)

        detail = "dur_mean=%.2fs(ref %.2f) dur_std=%.2f(ref %.2f) flows=%d dur=%.1fs" % (
            stats.flow_dur_mean_s, ref.flow_dur_mean_s,
            stats.flow_dur_std_s,  ref.flow_dur_std_s,
            stats.total_flows, stats.duration_s)

        return DimensionScore("flow", "Flow", round(score, 1),
                               ref.w_flow, _score_verdict(score), detail, sub)

    def _dim_payload(self, stats: TrafficStats, ref: ReferenceProfile) -> DimensionScore:
        """Payload Realism — byte efficiency, header overhead."""
        sub = {}

        if ref.byte_efficiency > 0:
            z_eff = abs(stats.byte_efficiency - ref.byte_efficiency) / max(
                ref.byte_efficiency * 0.3, 0.01)
            sub["byte_efficiency"] = _z_to_score(z_eff)
        else:
            sub["byte_efficiency"] = 100.0

        # Header overhead: lower byte_efficiency = more headers
        # Verify it's in a plausible range (0.1–0.99)
        eff = stats.byte_efficiency
        if 0.10 <= eff <= 0.99:
            sub["overhead_plausible"] = 100.0
        else:
            sub["overhead_plausible"] = 30.0

        score = (sub["byte_efficiency"]    * 0.70
                 + sub["overhead_plausible"] * 0.30)

        detail = "byte_eff=%.0f%%(ref %.0f%%)  total=%dB" % (
            stats.byte_efficiency * 100, ref.byte_efficiency * 100,
            stats.total_bytes)

        return DimensionScore("payload", "Payload", round(score, 1),
                               ref.w_payload, _score_verdict(score), detail, sub)

    # ── NEW: Anomaly fingerprinting ────────────────────────────────────────────

    def _detect_anomalies(self,
                           stats: TrafficStats,
                           ref:   ReferenceProfile) -> List[AnomalyFingerprint]:
        """
        Generate natural-language descriptions of the most significant
        realism deviations.  Severity thresholds:
          critical : z > 4  or score < 35
          warning  : z > 2.5 or score < 55
          info     : z > 1.5 or score < 70
        """
        findings: List[AnomalyFingerprint] = []

        def _add(metric, severity, message, gen, exp):
            findings.append(AnomalyFingerprint(
                metric=metric, severity=severity,
                message=message,
                generated_val=str(gen), expected_val=str(exp)))

        # ── IAT burstiness (CoV) ─────────────────────────────────────────────
        cov_gen = stats.iat_cov
        cov_ref = ref.iat_cov
        if cov_ref > 0:
            ratio = cov_gen / max(cov_ref, 1e-9)
            if ratio < 0.1:
                _add("iat_cov", "critical",
                     "IAT too regular — traffic looks machine-generated (no burstiness)",
                     "CoV=%.3f" % cov_gen, "CoV≈%.2f" % cov_ref)
            elif ratio < 0.3:
                _add("iat_cov", "warning",
                     "IAT burstiness (CoV) well below expected — traffic lacks realistic timing variation",
                     "CoV=%.3f" % cov_gen, "CoV≈%.2f" % cov_ref)
            elif ratio > 5.0:
                _add("iat_cov", "warning",
                     "IAT highly irregular — much more bursty than expected for this traffic type",
                     "CoV=%.2f" % cov_gen, "CoV≈%.2f" % cov_ref)

        # ── Hurst exponent ────────────────────────────────────────────────────
        H = stats.hurst_exponent
        if H < ref.hurst_min - 0.10:
            _add("hurst", "critical" if H < 0.52 else "warning",
                 "Hurst exponent too low — traffic lacks long-range dependence (looks non-self-similar)",
                 "H=%.3f" % H, "H∈[%.2f, %.2f]" % (ref.hurst_min, ref.hurst_max))
        elif H > ref.hurst_max + 0.10:
            _add("hurst", "warning",
                 "Hurst exponent unusually high — more self-similar than expected",
                 "H=%.3f" % H, "H∈[%.2f, %.2f]" % (ref.hurst_min, ref.hurst_max))

        # ── Bimodality ────────────────────────────────────────────────────────
        bc = stats.bimodality_coeff
        if ref.bimodal and bc <= 0.555:
            _add("bimodality", "warning",
                 "Packet size distribution is unimodal — expected bimodal (ACK + data peaks)",
                 "BC=%.3f (unimodal)" % bc, "BC>0.555 (bimodal)")
        elif not ref.bimodal and bc > 0.700:
            _add("bimodality", "info",
                 "Unexpected bimodal packet size distribution",
                 "BC=%.3f (bimodal)" % bc, "BC<0.555 (unimodal)")

        # ── Protocol mix ─────────────────────────────────────────────────────
        tcp_gen = stats.proto_tcp_frac
        tcp_ref = ref.proto_tcp_frac
        tcp_z   = abs(tcp_gen - tcp_ref) / max(tcp_ref, 0.05)
        if tcp_z > 4.0:
            sev = "critical"
            msg = ("TCP fraction is %.0f%% vs expected %.0f%% — "
                   "wrong protocol at network layer" % (tcp_gen*100, tcp_ref*100))
            _add("tcp_fraction", sev, msg,
                 "%.0f%%" % (tcp_gen*100), "≈%.0f%%" % (tcp_ref*100))
        elif tcp_z > 2.5:
            _add("tcp_fraction", "warning",
                 "TCP fraction significantly off from expected for this traffic type",
                 "%.0f%%" % (tcp_gen*100), "≈%.0f%%" % (tcp_ref*100))

        udp_gen = stats.proto_udp_frac
        udp_ref = ref.proto_udp_frac
        udp_z   = abs(udp_gen - udp_ref) / max(udp_ref, 0.05)
        if udp_z > 4.0 and udp_ref > 0.3:
            _add("udp_fraction", "critical",
                 "UDP fraction is %.0f%% vs expected %.0f%% — "
                 "major protocol mismatch" % (udp_gen*100, udp_ref*100),
                 "%.0f%%" % (udp_gen*100), "≈%.0f%%" % (udp_ref*100))

        # ── Packet size mean ─────────────────────────────────────────────────
        sz_gen = stats.pkt_size_mean
        sz_ref = ref.pkt_size_mean
        if sz_ref > 0:
            sz_z = abs(sz_gen - sz_ref) / max(sz_ref * 0.35, 1)
            if sz_z > 5.0:
                _add("pkt_size_mean", "critical",
                     "Packet size mean is %.0fB vs expected %.0fB — "
                     "factor %.1f× off" % (sz_gen, sz_ref, max(sz_gen, sz_ref) / max(min(sz_gen, sz_ref), 1)),
                     "%.0fB" % sz_gen, "≈%.0fB" % sz_ref)
            elif sz_z > 3.0:
                _add("pkt_size_mean", "warning",
                     "Packet size mean significantly different from reference",
                     "%.0fB" % sz_gen, "≈%.0fB" % sz_ref)

        # ── IAT mean ─────────────────────────────────────────────────────────
        iat_gen = stats.iat_mean_ms
        iat_ref = ref.iat_mean_ms
        if iat_ref > 0:
            iat_z = abs(iat_gen - iat_ref) / max(iat_ref * 0.5, 1)
            if iat_z > 5.0:
                _add("iat_mean", "critical",
                     "IAT mean is %.1fms vs expected %.1fms — "
                     "traffic rate is completely wrong" % (iat_gen, iat_ref),
                     "%.1fms" % iat_gen, "≈%.1fms" % iat_ref)
            elif iat_z > 3.0:
                _add("iat_mean", "warning",
                     "IAT mean differs significantly from expected",
                     "%.1fms" % iat_gen, "≈%.1fms" % iat_ref)

        # ── Port entropy ─────────────────────────────────────────────────────
        ent = stats.port_entropy
        if ent < ref.port_entropy_min * 0.5:
            _add("port_entropy", "warning",
                 "Very low port entropy — traffic goes to too few destinations (single-target look)",
                 "entropy=%.3f" % ent, "[%.2f, %.2f]" % (ref.port_entropy_min, ref.port_entropy_max))
        elif ent > ref.port_entropy_max * 1.5:
            _add("port_entropy", "info",
                 "Very high port entropy — more destination diversity than expected",
                 "entropy=%.3f" % ent, "[%.2f, %.2f]" % (ref.port_entropy_min, ref.port_entropy_max))

        # Sort: critical first, then warning, then info
        _order = {"critical": 0, "warning": 1, "info": 2}
        findings.sort(key=lambda a: _order.get(a.severity, 3))
        return findings

    # ── Legacy per-metric comparisons (unchanged API) ─────────────────────────

    def _compare_metric(self,
                         rpt:   CompareReport,
                         stats: TrafficStats,
                         ref:   ReferenceProfile) -> None:

        def _check(name, gen_val, ref_val, ref_std_frac=0.30,
                   unit="", higher_ok=False, lower_ok=False, z_thresh=None):
            ref_std   = max(ref_val * ref_std_frac, 1e-9)
            z         = (gen_val - ref_val) / ref_std
            threshold = z_thresh or self._z_thresholds.get(name, self._DEFAULT_Z)
            ok        = abs(z) <= threshold
            if higher_ok and z > 0:  ok = True
            if lower_ok  and z < 0:  ok = True
            rpt.comparisons.append(MetricComparison(
                name      = name,
                generated = round(gen_val, 3),
                reference = round(ref_val, 3),
                z_score   = round(z, 2),
                ks_stat   = 0.0,
                passed    = ok,
                detail    = "%.3f%s vs ref %.3f%s  z=%.1f" % (
                    gen_val, unit, ref_val, unit, z),
            ))

        def _check_dist(name, gen_arr, ref_mean, ref_std_frac=0.30,
                        unit="", z_thresh=None):
            if not gen_arr:
                rpt.comparisons.append(MetricComparison(
                    name=name, generated=0, reference=ref_mean,
                    z_score=99.0, ks_stat=1.0, passed=False, detail="no data"))
                return
            gen_mean  = _mean(gen_arr)
            ref_std   = max(ref_mean * ref_std_frac, 1e-9)
            z         = (gen_mean - ref_mean) / ref_std
            threshold = z_thresh or self._z_thresholds.get(name, self._DEFAULT_Z)
            ok        = abs(z) <= threshold
            import random
            ref_std_abs = max(ref_mean * ref_std_frac, 1.0)
            ref_sample  = [max(0, ref_mean + random.gauss(0, ref_std_abs))
                           for _ in range(min(500, len(gen_arr)))]
            ks = _ks_statistic(gen_arr[:2000], ref_sample)
            rpt.comparisons.append(MetricComparison(
                name      = name,
                generated = round(gen_mean, 3),
                reference = round(ref_mean, 3),
                z_score   = round(z, 2),
                ks_stat   = round(ks, 4),
                passed    = ok and ks < 0.4,
                detail    = "mean=%.2f%s ref=%.2f%s  z=%.1f  KS=%.3f" % (
                    gen_mean, unit, ref_mean, unit, z, ks),
            ))

        _check_dist("pkt_size_mean", stats.pkt_sizes, ref.pkt_size_mean, 0.35, "B")
        _check("pkt_size_std", stats.pkt_size_std, ref.pkt_size_std, 0.60, "B")
        _check_dist("iat_mean",  stats.iats_ms, ref.iat_mean_ms, 0.50, "ms")
        _check("iat_cov", stats.iat_cov, ref.iat_cov, 0.60, z_thresh=3.0)
        _check("tcp_fraction", stats.proto_tcp_frac, ref.proto_tcp_frac,
               ref_std_frac=0.30, z_thresh=3.0)
        _check("udp_fraction", stats.proto_udp_frac, ref.proto_udp_frac,
               ref_std_frac=0.30, z_thresh=3.0)

        if ref.port_entropy_min > 0:
            ent   = stats.port_entropy
            ok    = ref.port_entropy_min <= ent <= ref.port_entropy_max
            z_ent = 0.0
            if ent < ref.port_entropy_min:
                z_ent = (ref.port_entropy_min - ent) / max(0.05, ref.port_entropy_min)
            elif ent > ref.port_entropy_max:
                z_ent = (ent - ref.port_entropy_max) / max(0.05, ref.port_entropy_max)
            rpt.comparisons.append(MetricComparison(
                name      = "port_entropy",
                generated = round(ent, 4),
                reference = round((ref.port_entropy_min + ref.port_entropy_max) / 2, 4),
                z_score   = round(z_ent, 2),
                ks_stat   = 0.0,
                passed    = ok,
                detail    = "entropy=%.3f  expected [%.2f, %.2f]" % (
                    ent, ref.port_entropy_min, ref.port_entropy_max),
            ))

        # NEW: Hurst exponent comparison
        H = stats.hurst_exponent
        h_ok = ref.hurst_min <= H <= ref.hurst_max
        h_z  = 0.0
        if H < ref.hurst_min:
            h_z = (ref.hurst_min - H) / 0.10
        elif H > ref.hurst_max:
            h_z = (H - ref.hurst_max) / 0.10
        rpt.comparisons.append(MetricComparison(
            name      = "hurst_exponent",
            generated = round(H, 4),
            reference = round((ref.hurst_min + ref.hurst_max) / 2, 4),
            z_score   = round(h_z, 2),
            ks_stat   = 0.0,
            passed    = h_ok,
            detail    = "H=%.3f  expected [%.2f, %.2f]" % (
                H, ref.hurst_min, ref.hurst_max),
        ))

        # NEW: Bimodality comparison
        bc     = stats.bimodality_coeff
        bc_ok  = (bc > 0.555) == ref.bimodal
        bc_ref = 0.65 if ref.bimodal else 0.40
        bc_z   = abs(bc - bc_ref) / 0.15
        rpt.comparisons.append(MetricComparison(
            name      = "bimodality_coeff",
            generated = round(bc, 4),
            reference = round(bc_ref, 4),
            z_score   = round(bc_z, 2),
            ks_stat   = 0.0,
            passed    = bc_ok,
            detail    = "BC=%.3f (%s)  expected %s" % (
                bc,
                "bimodal" if bc > 0.555 else "unimodal",
                "bimodal" if ref.bimodal else "unimodal"),
        ))

    # ── Auto-detection: find closest baseline ─────────────────────────────────

    def _find_closest(self, stats: TrafficStats) -> str:
        """
        Return the name of the baseline that best matches the stats.
        Uses normalised L2 distance across 7 dimensions (more than the old 5).
        """
        best_name  = "web_browse"
        best_score = float("inf")

        def d(gen, ref_val, weight=1.0):
            if ref_val == 0:
                return 0.0
            return weight * ((gen - ref_val) / ref_val) ** 2

        for name, ref in _BASELINES.items():
            score = 0.0
            score += d(stats.pkt_size_mean,   ref.pkt_size_mean,   1.0)
            score += d(stats.iat_mean_ms,      ref.iat_mean_ms,     0.8)
            score += d(stats.iat_cov,          ref.iat_cov,         0.8)
            score += d(stats.proto_tcp_frac,   ref.proto_tcp_frac,  1.2)
            score += d(stats.proto_udp_frac,   ref.proto_udp_frac,  1.2)
            score += d(stats.byte_efficiency,  ref.byte_efficiency, 0.6)
            # Hurst distance (normalised to [0,1])
            H_ref = (ref.hurst_min + ref.hurst_max) / 2
            score += d(stats.hurst_exponent,   H_ref,               0.7)

            if score < best_score:
                best_score = score
                best_name  = name

        return best_name


# ── Convenience functions ─────────────────────────────────────────────────────

def compare_pcap(pcap_path: str, reference: str = "auto") -> CompareReport:
    """One-liner: compute stats and compare against the given baseline."""
    return StatsCompare().compare(pcap_path, reference)


def compute_pcap_stats(pcap_path: str) -> TrafficStats:
    """One-liner: compute statistics for a PCAP without comparison."""
    return StatsCompare().compute_stats(pcap_path)
