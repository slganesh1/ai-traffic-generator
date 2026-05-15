"""
Session Generator — translates a BehaviorModel sample into a ready-to-run
stateful_engine config dict.

The generator knows how to map each session_type to one of the existing
protocol state machines, filling in realistic parameters sampled from the
learned distributions.

Supported session types → protocol mappings
-------------------------------------------
  voip_sip       → sip      (SIP INVITE + RTP)
  voip_rtp       → rtp      (pure RTP media stream via media_engine)
  web_browse     → http     (HTTP/1.1, selects h2/h3 if model shows it)
  video_stream   → hls/dash (ABR streaming via media_engine)
  file_transfer  → http     (large body, TCP)
  iot_sensor     → mqtt     (periodic PUBLISH)
  api_call       → grpc     (unary gRPC)
  tls_handshake  → tls      (TLS probe with learned JA3 profile)

Usage
-----
    from engines.ml.session_generator import SessionGenerator

    gen = SessionGenerator("model.json")

    # High-level natural-language style request
    cfg = gen.generate("voip_call")
    # → config dict ready for run_stateful() or router

    cfg = gen.generate("web browse")
    cfg = gen.generate("video stream 1080p")

    # Or by exact session_type key
    cfg = gen.generate_from_type("voip_rtp", target_ip="10.0.0.1")
"""

from __future__ import annotations

import math
import random
import re
from typing import Any, Dict, List, Optional, Tuple

# ── Natural language → session_type resolver ──────────────────────────────────

_NL_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"voip|voice|call|sip|invite",    re.I), "voip_sip"),
    (re.compile(r"rtp|audio|codec|amr|opus|g711", re.I), "voip_rtp"),
    (re.compile(r"video|stream|hls|dash|youtube|netflix|4k|1080|720",
                re.I),                                    "video_stream"),
    (re.compile(r"web|browse|http|https|page",    re.I), "web_browse"),
    (re.compile(r"file|upload|download|ftp|transfer", re.I), "file_transfer"),
    (re.compile(r"iot|sensor|mqtt|device|telemetry",  re.I), "iot_sensor"),
    (re.compile(r"grpc|api|rpc|service",          re.I), "api_call"),
    (re.compile(r"tls|ssl|cert|handshake|ja3",    re.I), "tls_handshake"),
]


def resolve_session_type(query: str, available: List[str]) -> str:
    """
    Resolve a natural-language query to a session_type string.

    Falls back to the closest available type or the first available.
    """
    # Exact match first
    q = query.strip().lower().replace(" ", "_")
    if q in available:
        return q

    # Regex pattern matching
    for pattern, stype in _NL_PATTERNS:
        if pattern.search(query):
            if stype in available:
                return stype
            # Try related types
            if stype == "voip_sip" and "voip_rtp" in available:
                return "voip_rtp"
            if stype == "voip_rtp" and "voip_sip" in available:
                return "voip_sip"

    # Partial substring match
    for stype in available:
        if any(tok in stype for tok in q.split("_")):
            return stype

    # Fallback: first available
    return available[0] if available else "unknown"


# ── Parameter mappers — session_type → protocol config dict ──────────────────

def _map_voip_sip(sample: dict, target_ip: str, **kw) -> dict:
    kpi   = sample.get("kpi_summary", {})
    dur_s = sample["duration_ms"] / 1000.0
    return {
        "protocol":      "sip",
        "target_ip":     target_ip,
        "port":          int(kw.get("port", 5060)),
        "call_duration": round(dur_s, 2),
        "codec":         kw.get("codec", "AMR"),
        "ptime":         int(kw.get("ptime", 20)),
        "dtx":           bool(kw.get("dtx", False)),
        "num_ues":       int(kw.get("num_ues", 1)),
        # KPI hints for post-run validation
        "_expected_mos": kpi.get("mos", 3.8),
    }


def _map_voip_rtp(sample: dict, target_ip: str, **kw) -> dict:
    kpi       = sample.get("kpi_summary", {})
    dur_s     = sample["duration_ms"] / 1000.0
    sizes     = sample.get("packet_sizes", [160])
    mean_size = sum(sizes) / len(sizes) if sizes else 160
    iats      = sample.get("iats_ms", [20.0])
    mean_iat  = sum(iats) / len(iats) if iats else 20.0

    # Infer codec from packet size
    if mean_size < 80:
        codec, pt = "AMR", 98
    elif mean_size < 200:
        codec, pt = "OPUS", 111
    else:
        codec, pt = "G711", 0

    return {
        "protocol":    "media",
        "media_type":  "rtp",
        "target_ip":   target_ip,
        "port":        int(kw.get("port", 5004)),
        "codec":       kw.get("codec", codec),
        "payload_type":pt,
        "ptime_ms":    int(round(mean_iat)),
        "duration_s":  round(dur_s, 2),
        "jitter_ms":   round(kpi.get("jitter_ms", 10.0), 1),
        "loss_pct":    round(kpi.get("loss_pct", 0.5), 2),
        "_expected_mos": kpi.get("mos", 3.8),
    }


def _map_web_browse(sample: dict, target_ip: str, **kw) -> dict:
    kpi    = sample.get("kpi_summary", {})
    sizes  = sample.get("packet_sizes", [])
    # Derive a realistic body size from payload distribution
    pays   = sample.get("packet_sizes", [1000])
    body_size = max(1, int(sum(pays) / max(1, len(pays)) * 10))

    return {
        "protocol":            "http",
        "target_ip":           target_ip,
        "port":                int(kw.get("port", 80)),
        "method":              kw.get("method", "GET"),
        "path":                kw.get("path", "/"),
        "requests_per_session":int(kw.get("requests", max(1, sample["packet_count"] // 20))),
        "timeout":             float(kw.get("timeout", 5.0)),
        "realism_ua_class":    kw.get("ua_class", "chrome"),
        "realism_url_category":kw.get("url_cat", "news"),
        "realism_size_profile":kw.get("size", "medium"),
        "_expected_ttfb_ms":   kpi.get("ttfb_ms", 120.0),
    }


def _map_video_stream(sample: dict, target_ip: str, **kw) -> dict:
    kpi    = sample.get("kpi_summary", {})
    dur_s  = sample["duration_ms"] / 1000.0
    n_segs = max(1, int(kpi.get("segments_downloaded",
                                 math.ceil(dur_s / 6))))
    avg_bw = kpi.get("avg_bitrate_kbps", 2000.0)

    # Map average bitrate to a starting rendition label
    if avg_bw >= 6000:
        start_r = "1080p"
    elif avg_bw >= 3000:
        start_r = "720p"
    elif avg_bw >= 1000:
        start_r = "480p"
    elif avg_bw >= 500:
        start_r = "360p"
    else:
        start_r = "240p"

    return {
        "protocol":       kw.get("abr", "hls"),
        "target_ip":      target_ip,
        "port":           int(kw.get("port", 80)),
        "segment_count":  int(kw.get("segments", n_segs)),
        "start_rendition":kw.get("rendition", start_r),
        "condition":      kw.get("condition", "good"),
        "simulate_only":  bool(kw.get("simulate_only", True)),
        "_expected_rebuf":kpi.get("rebuffer_count", 0),
    }


def _map_file_transfer(sample: dict, target_ip: str, **kw) -> dict:
    # Use sum of packet sizes as a proxy for transfer size
    sizes   = sample.get("packet_sizes", [])
    total_b = sum(sizes) if sizes else 1_000_000
    return {
        "protocol":    "http",
        "target_ip":   target_ip,
        "port":        int(kw.get("port", 80)),
        "method":      "GET",
        "path":        kw.get("path", "/files/data.bin"),
        "timeout":     float(kw.get("timeout", 30.0)),
        "realism_size_profile": "large",
        "_transfer_bytes": total_b,
    }


def _map_iot_sensor(sample: dict, target_ip: str, **kw) -> dict:
    kpi      = sample.get("kpi_summary", {})
    n_pub    = int(kpi.get("publishes_sent", sample["packet_count"]))
    dur_s    = sample["duration_ms"] / 1000.0
    interval = max(1, int(dur_s / max(1, n_pub)))
    return {
        "protocol":       "mqtt",
        "target_ip":      target_ip,
        "port":           int(kw.get("port", 1883)),
        "publish_count":  min(n_pub, 100),
        "publish_qos":    int(kw.get("qos", 1)),
        "keep_alive":     int(kw.get("keep_alive", 60)),
        "publish_topic":  kw.get("topic", "iot/device/{ue}/data"),
        "publish_payload":kw.get("payload", '{"t":{n},"v":{seq}}'),
        "timeout":        float(kw.get("timeout", 5.0)),
    }


def _map_api_call(sample: dict, target_ip: str, **kw) -> dict:
    kpi    = sample.get("kpi_summary", {})
    sizes  = sample.get("packet_sizes", [])
    req_b  = max(4, int(sum(sizes) / max(1, len(sizes))))
    return {
        "protocol":    "grpc",
        "target_ip":   target_ip,
        "port":        int(kw.get("port", 50051)),
        "service_path":kw.get("service", "/grpc.health.v1.Health/Check"),
        "request_bytes": kw.get("request_bytes",
                                 bytes([0x00, 0x00, 0x00, 0x00, 0x00])).hex()
                          if isinstance(kw.get("request_bytes"), bytes)
                          else "0000000000",
        "timeout_ms":  int(kw.get("timeout_ms", 5000)),
        "rpcs_per_session": int(kw.get("rpcs", max(1, kpi.get("rpcs_completed", 1)))),
    }


def _map_tls_handshake(sample: dict, target_ip: str, **kw) -> dict:
    kpi     = sample.get("kpi_summary", {})
    # Pick JA3 profile from KPI if available
    profile = kw.get("ja3_profile", "chrome_124")
    return {
        "protocol":   "tls",
        "target_ip":  target_ip,
        "port":       int(kw.get("port", 443)),
        "hostname":   kw.get("hostname", target_ip),
        "mode":       kw.get("mode", "probe"),
        "ja3_profile":profile,
        "timeout":    float(kw.get("timeout", 5.0)),
    }


_MAPPERS = {
    "voip_sip":     _map_voip_sip,
    "voip_rtp":     _map_voip_rtp,
    "web_browse":   _map_web_browse,
    "video_stream": _map_video_stream,
    "file_transfer":_map_file_transfer,
    "iot_sensor":   _map_iot_sensor,
    "api_call":     _map_api_call,
    "tls_handshake":_map_tls_handshake,
}


# ── SessionGenerator ──────────────────────────────────────────────────────────

class SessionGenerator:
    """
    Generates realistic traffic session configs from a trained BehaviorModel.

    Parameters
    ----------
    model_path : path to a saved BehaviorModel JSON (from trainer.py)
                 OR a BehaviorModel instance
    """

    def __init__(self, model_path_or_model) -> None:
        from engines.ml.behavior_model import BehaviorModel
        if isinstance(model_path_or_model, BehaviorModel):
            self._model = model_path_or_model
        else:
            self._model = BehaviorModel.load(model_path_or_model)

    @property
    def available_types(self) -> List[str]:
        return self._model.available_types()

    # ── Main generate API ─────────────────────────────────────────────────────

    def generate(
        self,
        query:     str,
        target_ip: str   = "127.0.0.1",
        **kwargs,
    ) -> dict:
        """
        Generate a session config from a natural-language query.

        Parameters
        ----------
        query      : e.g. "VoIP call", "web browse", "video stream 1080p"
        target_ip  : destination IP to embed in the config
        **kwargs   : override specific config fields (port, codec, etc.)

        Returns
        -------
        A config dict passable directly to engines.stateful_engine.run_stateful()
        or orchestrator.router.route().

        Example
        -------
        gen = SessionGenerator("model.json")
        cfg = gen.generate("Generate a realistic VoIP call session",
                           target_ip="192.168.1.10")
        from engines.stateful_engine import run_stateful
        run_stateful(cfg)
        """
        avail      = self.available_types
        session_type = resolve_session_type(query, avail)
        return self.generate_from_type(session_type, target_ip, **kwargs)

    def generate_from_type(
        self,
        session_type: str,
        target_ip:    str = "127.0.0.1",
        **kwargs,
    ) -> dict:
        """
        Generate a session config for a known session_type.

        Parameters
        ----------
        session_type : exact type key from model.available_types()
        target_ip    : destination IP
        **kwargs     : override specific config fields
        """
        sample = self._model.generate_session(session_type)
        mapper = _MAPPERS.get(session_type)

        if mapper is None:
            # Fallback: generic HTTP
            return {
                "protocol":   "http",
                "target_ip":  target_ip,
                "port":       kwargs.get("port", 80),
                "_session_type": session_type,
                "_generated_from_model": True,
            }

        cfg = mapper(sample, target_ip, **kwargs)
        cfg["_session_type"]            = session_type
        cfg["_generated_from_model"]    = True
        cfg["_model_duration_ms"]       = sample["duration_ms"]
        cfg["_model_packet_count"]      = sample["packet_count"]
        cfg["_model_state_sequence"]    = sample.get("state_sequence", [])
        return cfg

    def generate_batch(
        self,
        queries: List[str],
        target_ips: List[str] = None,
        **kwargs,
    ) -> List[dict]:
        """
        Generate multiple session configs at once.

        Parameters
        ----------
        queries    : list of query strings (or session_type keys)
        target_ips : list of target IPs (cycled if shorter than queries)
        """
        ips = target_ips or ["127.0.0.1"]
        return [
            self.generate(q, target_ip=ips[i % len(ips)], **kwargs)
            for i, q in enumerate(queries)
        ]

    def describe(self, session_type: str) -> str:
        """
        Return a human-readable description of a session_type's learned profile.
        """
        p = self._model.profile(session_type)
        if p is None:
            return f"No profile found for '{session_type}'"

        lines = [
            f"Session type : {session_type}",
            f"Samples      : {p.n_samples}",
            f"Duration     : mean={p.mean_duration_ms/1000:.1f}s",
            f"Packet size  : mean={p.mean_packet_size:.0f}B",
            f"IAT          : mean={p.mean_iat_ms:.1f}ms",
            f"Packet count : mean={p.mean_packet_count:.0f}",
        ]
        if p.kpi_summary:
            lines.append("KPI summary:")
            for k, v in sorted(p.kpi_summary.items()):
                lines.append(f"  {k:<25s} {v}")
        if p.sequence_model:
            top = p.sequence_model.top_sequences(3)
            lines.append("Top protocol transitions:")
            for prob, seq in top:
                arrow_seq = " -> ".join(seq)
                lines.append("  %-35s p=%.2f" % (arrow_seq, prob))
        return "\n".join(lines)

    def describe_all(self) -> str:
        """Print descriptions of all available session types."""
        parts = []
        for t in sorted(self.available_types):
            parts.append(self.describe(t))
            parts.append("")
        return "\n".join(parts)


# ── Quick demo helper ─────────────────────────────────────────────────────────

def demo(model_path: str = "model.json", target_ip: str = "127.0.0.1") -> None:
    """
    Quick demonstration: train on synthetic data and generate sample sessions.
    """
    from engines.ml.trainer import build_synthetic_dataset
    from engines.ml.behavior_model import BehaviorModel

    print("=== Behavior Learning Model Demo ===\n")
    print("Step 1: Building synthetic training dataset...")
    ds = build_synthetic_dataset()
    print(ds.summary())
    print()

    print("Step 2: Training BehaviorModel...")
    model = BehaviorModel()
    model.fit(ds, n_gmm_components=4, verbose=True)
    print()
    print(model.summary())
    print()

    print("Step 3: Generating sample sessions...\n")
    gen = SessionGenerator(model)

    queries = [
        "Generate a realistic VoIP call session",
        "Generate a realistic web browsing session",
        "Generate a realistic video streaming session",
        "Generate IoT sensor traffic",
        "Generate a TLS handshake with Chrome fingerprint",
    ]

    for q in queries:
        print(f"Query  : {q!r}")
        cfg = gen.generate(q, target_ip=target_ip)
        print(f"Result :")
        for k, v in cfg.items():
            if not k.startswith("_model_"):
                print(f"  {k:<30s} {v}")
        print()


if __name__ == "__main__":
    demo()
