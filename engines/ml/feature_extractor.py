"""
Feature Extractor — converts raw Flow / KPI log data into model-ready
`SessionObservation` objects.

Sources
-------
  1. PCAP flows  (from engines.ml.pcap_parser)
  2. KPI logs    (JSON-lines produced by the state machines)

Output
------
  SessionObservation — a structured snapshot of one session's statistics.
  SessionDataset     — collection of observations grouped by session type.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ── SessionObservation ────────────────────────────────────────────────────────

@dataclass
class SessionObservation:
    """
    Normalised feature vector for one session.

    All list fields carry raw sample values — the model fits distributions
    to these rather than pre-aggregated stats.
    """
    session_type:   str

    # Raw samples (for distribution fitting)
    packet_sizes:   List[int]         = field(default_factory=list)
    iats_ms:        List[float]       = field(default_factory=list)
    payload_sizes:  List[int]         = field(default_factory=list)

    # Session-level scalars
    duration_ms:    float             = 0.0
    packet_count:   int               = 0
    byte_count:     int               = 0
    protocol:       str               = ""    # "TCP" / "UDP"
    src_port:       int               = 0
    dst_port:       int               = 0

    # Protocol-specific KPIs (from KPI logs)
    kpi:            Dict[str, float]  = field(default_factory=dict)

    # Ordered protocol state sequence (e.g. ["INVITE","100","180","200","ACK"])
    state_sequence: List[str]         = field(default_factory=list)

    # Source label
    source:         str               = ""   # "pcap" / "kpi_log"

    # ── Deep-analysis features (populated by pcap_analyzer) ─────────────────
    # Burst / idle ON-OFF model
    burst_mean_ms:   float             = 0.0   # mean active-burst duration
    idle_mean_ms:    float             = 0.0   # mean idle gap between bursts
    burst_mean_pkts: float             = 1.0   # mean packets per burst
    burst_fraction:  float             = 0.0   # fraction of IATs in-burst
    # Dominant packetisation interval (modal IAT — ptime for RTP)
    ptime_ms:        float             = 0.0
    # TCP retransmission rate
    retransmit_rate: float             = 0.0
    # RTP quality (from sequence-gap analysis)
    rtp_jitter_ms:   float             = 0.0
    rtp_loss_pct:    float             = 0.0
    # DNS query rate
    dns_query_rate_per_s: float        = 0.0

    def to_dict(self) -> dict:
        return {
            "session_type":       self.session_type,
            "packet_sizes":       self.packet_sizes,
            "iats_ms":            self.iats_ms,
            "payload_sizes":      self.payload_sizes,
            "duration_ms":        self.duration_ms,
            "packet_count":       self.packet_count,
            "byte_count":         self.byte_count,
            "protocol":           self.protocol,
            "src_port":           self.src_port,
            "dst_port":           self.dst_port,
            "kpi":                self.kpi,
            "state_sequence":     self.state_sequence,
            "source":             self.source,
            "burst_mean_ms":      self.burst_mean_ms,
            "idle_mean_ms":       self.idle_mean_ms,
            "burst_mean_pkts":    self.burst_mean_pkts,
            "burst_fraction":     self.burst_fraction,
            "ptime_ms":           self.ptime_ms,
            "retransmit_rate":    self.retransmit_rate,
            "rtp_jitter_ms":      self.rtp_jitter_ms,
            "rtp_loss_pct":       self.rtp_loss_pct,
            "dns_query_rate_per_s": self.dns_query_rate_per_s,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SessionObservation":
        o = cls(session_type=d.get("session_type", "unknown"))
        for k, v in d.items():
            if hasattr(o, k):
                setattr(o, k, v)
        return o


# ── SessionDataset ─────────────────────────────────────────────────────────────

class SessionDataset:
    """
    Mutable collection of SessionObservations keyed by session_type.

    Usage
    -----
        ds = SessionDataset()
        ds.add(obs)
        ds.save("dataset.jsonl")
        ds2 = SessionDataset.load("dataset.jsonl")
    """

    def __init__(self) -> None:
        self._data: Dict[str, List[SessionObservation]] = {}

    def add(self, obs: SessionObservation) -> None:
        self._data.setdefault(obs.session_type, []).append(obs)

    def types(self) -> List[str]:
        return list(self._data.keys())

    def get(self, session_type: str) -> List[SessionObservation]:
        return self._data.get(session_type, [])

    def all(self) -> List[SessionObservation]:
        out = []
        for lst in self._data.values():
            out.extend(lst)
        return out

    def count(self, session_type: str = "") -> int:
        if session_type:
            return len(self._data.get(session_type, []))
        return sum(len(v) for v in self._data.values())

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            for obs in self.all():
                fh.write(json.dumps(obs.to_dict()) + "\n")

    @classmethod
    def load(cls, path: str) -> "SessionDataset":
        ds = cls()
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obs = SessionObservation.from_dict(json.loads(line))
                    ds.add(obs)
                except (json.JSONDecodeError, KeyError):
                    continue
        return ds

    def summary(self) -> str:
        lines = ["SessionDataset summary:"]
        for t, lst in sorted(self._data.items()):
            lines.append(f"  {t:<20s} {len(lst):>5d} sessions")
        lines.append(f"  {'TOTAL':<20s} {self.count():>5d}")
        return "\n".join(lines)


# ── PCAP → observations ────────────────────────────────────────────────────────

def observations_from_flows(flows) -> SessionDataset:
    """
    Convert a list of Flow objects (from pcap_parser) into a SessionDataset.

    Filters out:
      - flows with < 3 packets (too short to be meaningful)
      - DNS flows (port 53)

    Each observation is enriched with deep-analysis features:
      ptime_ms, burst_mean_ms, idle_mean_ms, retransmit_rate, rtp_jitter_ms,
      rtp_loss_pct — computed inline from the flow's packets and iats.
    """
    from engines.ml.pcap_analyzer import (
        _burst_profile_from_iats, _analyze_rtp_flow, _retransmit_rate,
        _mode_ms,
    )
    ds = SessionDataset()
    for flow in flows:
        if flow.packet_count < 3:
            continue
        stype = flow.session_type_hint()
        if stype == "dns":
            continue

        # Burst / idle profile from IAT series
        bp = _burst_profile_from_iats(flow.iats_ms)

        # ptime = modal IAT (meaningful for CBR streams)
        ptime = _mode_ms(flow.iats_ms)

        # TCP retransmission proxy
        retx = _retransmit_rate(flow)

        # RTP jitter / loss for UDP flows
        rtp_jitter = 0.0
        rtp_loss   = 0.0
        rtp = _analyze_rtp_flow(flow)
        if rtp:
            rtp_jitter = rtp.jitter_ms
            rtp_loss   = rtp.loss_pct
            if ptime == 0.0:
                ptime = rtp.ptime_ms

        obs = SessionObservation(
            session_type    = stype,
            packet_sizes    = flow.packet_sizes[:],
            iats_ms         = flow.iats_ms[:],
            payload_sizes   = [p.payload_len for p in flow.packets],
            duration_ms     = flow.duration_ms,
            packet_count    = flow.packet_count,
            byte_count      = flow.byte_count,
            protocol        = flow.proto,
            src_port        = flow.src_port,
            dst_port        = flow.dst_port,
            source          = "pcap",
            # Deep-analysis features
            burst_mean_ms   = bp.burst_mean_ms,
            idle_mean_ms    = bp.idle_mean_ms,
            burst_mean_pkts = bp.burst_mean_packets,
            burst_fraction  = bp.burst_fraction,
            ptime_ms        = ptime,
            retransmit_rate = retx,
            rtp_jitter_ms   = rtp_jitter,
            rtp_loss_pct    = rtp_loss,
        )
        ds.add(obs)
    return ds


# ── KPI log → observations ────────────────────────────────────────────────────

# Maps KPI dict keys to session_type strings
_KPI_SESSION_TYPE_MAP = {
    # SIP / VoIP
    "sip_method":   "voip_sip",
    "call_duration":"voip_rtp",
    "mos":          "voip_rtp",
    "r_factor":     "voip_rtp",
    "jitter_ms":    "voip_rtp",
    # HTTP
    "ttfb_ms":      "web_browse",
    "http_status":  "web_browse",
    # HTTP/2
    "streams_opened": "web_browse",
    # gRPC
    "grpc_status":  "api_call",
    "rpcs_completed":"api_call",
    # TLS
    "ja3_hash":     "tls_handshake",
    "cipher_suite": "tls_handshake",
    # HLS/DASH
    "segments_downloaded": "video_stream",
    "rebuffer_count":      "video_stream",
    # MQTT
    "publishes_sent": "iot_sensor",
    # GTP
    "bearer_count": "mobile_data",
}

def _infer_session_type_from_kpi(kpi: dict) -> str:
    """Guess session_type from the keys present in a KPI dict."""
    for key, stype in _KPI_SESSION_TYPE_MAP.items():
        if key in kpi:
            return stype
    # Protocol field
    proto = str(kpi.get("protocol", kpi.get("proto", ""))).lower()
    if proto in ("sip", "voip"):
        return "voip_sip"
    if proto in ("rtp", "rtcp"):
        return "voip_rtp"
    if proto in ("http", "http2", "h2", "http3", "h3"):
        return "web_browse"
    if proto in ("grpc",):
        return "api_call"
    if proto in ("hls", "dash", "media"):
        return "video_stream"
    if proto in ("mqtt",):
        return "iot_sensor"
    if proto in ("tls", "ssl"):
        return "tls_handshake"
    return "unknown"


def _state_sequence_from_kpi(kpi: dict) -> List[str]:
    """
    Extract an ordered state/event sequence from a KPI dict.
    Used to train the Markov chain.
    """
    seq = []
    # SIP call sequence heuristic
    if "sip_method" in kpi:
        seq = ["INVITE", "100", "180", "200_OK", "ACK", "RTP_START",
               "BYE", "200_BYE"]
    # HTTP: method + status
    if "http_status" in kpi:
        method = kpi.get("method", "GET")
        status = str(kpi.get("http_status", "200"))
        seq = [method, status]
    # gRPC
    if "grpc_status" in kpi:
        seq = ["HEADERS", "DATA", "TRAILERS",
               "GRPC_" + str(kpi.get("grpc_status", "0"))]
    # TLS
    if "ja3_hash" in kpi:
        ver = kpi.get("tls_version", "TLS 1.3")
        seq = ["ClientHello", "ServerHello", "Certificate",
               "Finished", ver.replace(" ", "_")]
    return seq


def observations_from_kpi_log(path: str) -> SessionDataset:
    """
    Parse a JSON-lines KPI log file and build a SessionDataset.

    Each line must be a JSON object containing at least some KPI fields.
    The session_type is inferred from the keys present.
    """
    ds = SessionDataset()
    with open(path, encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, 1):
            raw = raw.strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                kpi = json.loads(raw)
            except json.JSONDecodeError:
                continue

            if not isinstance(kpi, dict):
                continue

            stype = _infer_session_type_from_kpi(kpi)
            dur   = float(kpi.get("total_ms",
                          kpi.get("duration_ms",
                          kpi.get("call_duration_s", 0.0) * 1000)))

            obs = SessionObservation(
                session_type  = stype,
                duration_ms   = dur,
                packet_count  = int(kpi.get("packets_sent", kpi.get("streams_opened", 0))),
                byte_count    = int(kpi.get("bytes_received", kpi.get("bytes_sent", 0))),
                kpi           = {k: v for k, v in kpi.items()
                                 if isinstance(v, (int, float, str))},
                state_sequence= _state_sequence_from_kpi(kpi),
                source        = "kpi_log",
            )
            ds.add(obs)
    return ds


def observations_from_kpi_dir(log_dir: str) -> SessionDataset:
    """
    Scan a directory for .jsonl / .log / .json files and load all KPI logs.
    """
    ds = SessionDataset()
    for fname in sorted(os.listdir(log_dir)):
        if not fname.endswith((".jsonl", ".log", ".json")):
            continue
        path = os.path.join(log_dir, fname)
        try:
            sub = observations_from_kpi_log(path)
            for obs in sub.all():
                ds.add(obs)
        except (OSError, UnicodeDecodeError):
            continue
    return ds


# ── Merge datasets ────────────────────────────────────────────────────────────

def merge_datasets(*datasets: SessionDataset) -> SessionDataset:
    merged = SessionDataset()
    for ds in datasets:
        for obs in ds.all():
            merged.add(obs)
    return merged
