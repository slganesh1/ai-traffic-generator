"""
AI Flow Planner
===============

Translates a natural-language application description into an ordered list
of network protocol steps and executes them end-to-end.

Usage
-----
    from engines.ml.flow_planner import FlowPlanner

    planner = FlowPlanner()

    # Plan only — see the steps
    plan = planner.plan("simulate WhatsApp call")
    print(plan)
    # Flow plan: WhatsApp Voice Call
    #   [1] DNS query
    #   [2] TLS handshake
    #   [3] QUIC stream
    #   [4] media packets

    # Plan + execute
    results = planner.run("simulate WhatsApp call", target_ip="10.0.0.1")

    # Or as the 'FLOW' protocol via the router
    route({"protocol": "FLOW",
           "query": "simulate WhatsApp call",
           "target": "10.0.0.1"}, session_mgr)

Supported application types
----------------------------
  Messaging & calling  : whatsapp_call, whatsapp_video, signal_call,
                         zoom_meeting, teams_meeting, facetime
  Web & HTTP           : web_browse, https_page, api_rest
  Streaming            : youtube_stream, netflix_stream, twitch_stream
  Telephony            : sip_call, voip_g711, voip_opus
  IoT                  : iot_sensor, smart_home
  Security             : tls_probe, tls_mutual
  Gaming               : fps_game, moba_game
  Enterprise           : email_client, ldap_auth, radius_auth, grpc_service
  File transfer        : http_download, ftp_transfer

CLI
---
    python -m engines.ml.flow_planner --query "simulate WhatsApp call" \\
        --target-ip 10.0.0.1
    python -m engines.ml.flow_planner --list-apps
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from orchestrator.logger import log


# ── FlowStep ──────────────────────────────────────────────────────────────────

@dataclass
class FlowStep:
    """A single protocol step within a multi-step application flow."""
    name:        str           # Human-readable: "DNS query", "TLS handshake"
    protocol:    str           # Engine key: "dns", "tls", "quic", "rtp", ...
    config:      dict          # Ready-to-run config dict for the engine
    description: str = ""      # Optional detail line
    parallel:    bool = False  # Can be run in parallel with previous step
    optional:    bool = False  # Skip on failure without failing the whole plan


# ── FlowPlan ─────────────────────────────────────────────────────────────────

@dataclass
class FlowPlan:
    """Ordered sequence of FlowSteps for one application simulation."""
    query:     str
    app_type:  str
    app_label: str
    steps:     List[FlowStep] = field(default_factory=list)
    target_ip: str = "127.0.0.1"
    metadata:  Dict[str, Any] = field(default_factory=dict)

    def step_names(self) -> List[str]:
        return [s.name for s in self.steps]

    def __str__(self) -> str:
        lines = [
            "",
            "Flow plan: %s" % self.app_label,
            "  Query    : %s" % self.query,
            "  Target   : %s" % self.target_ip,
            "  Steps    : %d" % len(self.steps),
            "",
        ]
        for i, s in enumerate(self.steps, 1):
            parallel_tag = " (parallel)" if s.parallel else ""
            optional_tag = " [optional]" if s.optional else ""
            lines.append("  [%d] %-22s  %s%s%s" % (
                i, s.name, s.protocol.upper(), parallel_tag, optional_tag))
            if s.description:
                lines.append("       %s" % s.description)
        lines.append("")
        return "\n".join(lines)


# ── NL patterns ──────────────────────────────────────────────────────────────

# (regex_pattern, app_type)
_NL_PATTERNS: List[Tuple[str, str]] = [
    # Messaging apps
    (r"whatsapp.*call|wha.*voice",              "whatsapp_call"),
    (r"whatsapp.*video|whatsapp.*cam",          "whatsapp_video"),
    (r"signal.*call|signal.*voice",             "signal_call"),
    (r"telegram.*call",                         "whatsapp_call"),
    (r"facetime",                               "facetime"),
    (r"imessage|imsg",                          "web_browse"),

    # Video conferencing
    (r"zoom.*meet|zoom.*call|zoom.*conf",       "zoom_meeting"),
    (r"teams.*meet|teams.*call|ms.*teams",      "teams_meeting"),
    (r"google.*meet|gmeet|hangout",             "zoom_meeting"),
    (r"webex|skype",                            "zoom_meeting"),

    # Streaming
    (r"youtube|yt\b",                           "youtube_stream"),
    (r"netflix|nflx",                           "netflix_stream"),
    (r"twitch|game.*stream",                    "twitch_stream"),
    (r"hulu|disney|prime.*video",               "netflix_stream"),
    (r"spotify|podcast|audio.*stream|music.*stream",
                                                "spotify_stream"),

    # Gaming
    (r"fps|first.*person|counter.*strike|cs:?go|valorant|battlefield",
                                                "fps_game"),
    (r"moba|league.*legend|dota|lol\b",         "moba_game"),

    # Web / HTTP
    (r"web.*brows|http.*page|open.*url|load.*page|chrome|firefox",
                                                "web_browse"),
    (r"https|tls.*web|secure.*web",             "https_page"),
    (r"rest.*api|api.*call|json.*request",      "api_rest"),

    # Telephony / VoIP
    (r"volte|ims.*call|4g.*voice|lte.*voice|amr.wb",
                                                "volte_call"),
    (r"voip|sip.*call|sip.*invite|voice.*call|phone.*call",
                                                "sip_call"),
    (r"g\.?711|pcm.*call",                      "voip_g711"),
    (r"opus.*call|opus.*voice",                 "voip_opus"),

    # IoT
    (r"industrial.*iot|scada|modbus|plc|factory.*sensor",
                                                "iot_industrial"),
    (r"iot|sensor|mqtt|smart.*home|telemetr",   "iot_sensor"),
    (r"smart.*home|home.*auto|zigbee|zwave",    "smart_home"),

    # Messaging (Discord)
    (r"discord",                                "discord"),

    # Security / TLS
    (r"tls.*probe|tls.*scan|ja3|ssl.*probe",    "tls_probe"),
    (r"mutual.*tls|mtls|client.*cert",          "tls_mutual"),

    # Enterprise
    (r"email|smtp|imap|pop3",                   "email_client"),
    (r"ldap|directory|active.*dir",             "ldap_auth"),
    (r"radius|aaa.*auth",                       "radius_auth"),
    (r"grpc|protobuf|microserv",                "grpc_service"),

    # File transfer
    (r"download|file.*transfer|large.*file",    "http_download"),
    (r"ftp.*transfer",                          "ftp_transfer"),
]


def _resolve_app_type(query: str) -> str:
    """Match NL query → app_type key."""
    import re
    q = query.strip()
    for pattern, app_type in _NL_PATTERNS:
        if re.search(pattern, q, re.I):
            return app_type
    # Fallback: generic web browse
    return "web_browse"


# ── Step helper functions ─────────────────────────────────────────────────────
# Each returns a single FlowStep with config ready for the execution engine.
# Parameters are pulled from AppPayloadProfile where possible so steps are
# data-backed rather than hardcoded guesses.

def _dns_step(target_ip: str, hostname: str, port: int = 53,
              extra_domains: list | None = None) -> FlowStep:
    """DNS query step — resolves hostname (plus optional extra_domains list)."""
    import struct
    hostname_clean = (hostname or "example.com").replace("_", "").lower()
    labels = hostname_clean.split(".")
    qname  = b""
    for lbl in labels:
        enc = lbl.encode()
        qname += bytes([len(enc)]) + enc
    qname += b"\x00"
    dns_payload = (
        struct.pack("!HHHHHH", 0xAB12, 0x0100, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)          # Type=A, Class=IN
    )
    domains = [hostname_clean] + (extra_domains or [])
    desc = "Resolve %s via UDP/53" % ", ".join(domains[:3])
    return FlowStep(
        name        = "DNS query",
        protocol    = "dns",
        description = desc,
        config      = {
            "protocol":       "UDP",
            "target":         target_ip,
            "port":           port,
            "count":          1,
            "payload":        dns_payload.hex(),
            "_dns_hostname":  hostname_clean,  # fallback for direct DNS SM use
            "domains":        domains,          # consumed by _run_dns_ue
        },
    )


def _tls_step(target_ip: str, port: int = 443,
              hostname: str = "",
              profile: str = "chrome_124",
              description: str = "") -> FlowStep:
    """TLS 1.3 handshake with the specified JA3 browser profile."""
    return FlowStep(
        name        = "TLS handshake",
        protocol    = "tls",
        description = description or "TLS 1.3 → %s:%d  JA3:%s" % (
                                      target_ip, port, profile),
        config      = {
            "protocol":    "tls",
            "target_ip":   target_ip,
            "port":        port,
            "hostname":    hostname or target_ip,
            "mode":        "probe",
            "ja3_profile": profile,
            "timeout":     5.0,
        },
    )


def _stun_step(target_ip: str, port: int = 3478,
               description: str = "") -> FlowStep:
    """
    STUN Binding Request (RFC 5389) for NAT traversal.
    Used by WhatsApp, Zoom, Teams, Discord, Signal, FaceTime — any
    WebRTC-style media path needs ICE/STUN before RTP can flow.
    """
    # STUN Binding Request: magic cookie 0x2112A442, 12-byte txn id
    import os
    txn = os.urandom(12)
    stun_payload = (
        b"\x00\x01"          # Binding Request
        + b"\x00\x00"        # message length (no attributes)
        + b"\x21\x12\xa4\x42"  # magic cookie
        + txn
    )
    return FlowStep(
        name        = "STUN binding",
        protocol    = "udp_raw",
        description = description or "STUN Binding Request → %s:%d  (ICE NAT probe)" % (
                                      target_ip, port),
        config      = {
            "protocol": "UDP",
            "target":   target_ip,
            "port":     port,
            "count":    4,              # ICE typically sends a few checks
            "payload":  stun_payload.hex(),
            "_stun_port": port,
        },
    )


def _turn_step(target_ip: str, port: int = 3478,
               description: str = "") -> FlowStep:
    """
    TURN Allocate Request (RFC 5766) for media relay.
    Falls back to TURN when STUN direct path fails (symmetric NAT, firewalls).
    """
    import os
    txn = os.urandom(12)
    # TURN Allocate Request (type 0x0003)
    turn_payload = (
        b"\x00\x03"
        + b"\x00\x00"
        + b"\x21\x12\xa4\x42"
        + txn
    )
    return FlowStep(
        name        = "TURN allocate",
        protocol    = "udp_raw",
        description = description or "TURN Allocate → %s:%d  (relay candidate)" % (
                                      target_ip, port),
        optional    = True,
        config      = {
            "protocol": "UDP",
            "target":   target_ip,
            "port":     port,
            "count":    2,
            "payload":  turn_payload.hex(),
        },
    )


def _quic_step(target_ip: str, port: int = 443,
               description: str = "") -> FlowStep:
    """QUIC / HTTP3 persistent stream."""
    return FlowStep(
        name        = "QUIC stream",
        protocol    = "quic",
        description = description or "QUIC/HTTP3 → %s:%d" % (target_ip, port),
        config      = {
            "protocol":  "quic",
            "target_ip": target_ip,
            "port":      port,
            "timeout":   5.0,
        },
    )


def _http2_step(target_ip: str, port: int = 443,
                path: str = "/", method: str = "GET",
                description: str = "",
                extra_headers: dict | None = None) -> FlowStep:
    """HTTP/2 request with optional custom headers."""
    return FlowStep(
        name        = "HTTP/2 request",
        protocol    = "http2",
        description = description or "HTTP/2 %s %s → %s:%d" % (
                                      method, path, target_ip, port),
        config      = {
            "protocol":       "http2",
            "target_ip":      target_ip,
            "port":           port,
            "path":           path,
            "method":         method,
            "extra_headers":  extra_headers or {},
            "timeout":        5.0,
        },
    )


def _rtp_step(target_ip: str, port: int = 5004,
              codec: str = "opus", duration_s: float = 30.0,
              description: str = "",
              ptime_ms: int = 20,
              payload_size: int = 0,
              parallel: bool = False) -> FlowStep:
    """
    RTP media stream step.

    ptime_ms and payload_size are pulled from AppPayloadProfile.rtp_audio_config()
    when the caller has the profile — they override the default 20ms/160B values.
    """
    packets = max(10, int(duration_s * 1000 / ptime_ms))
    size    = payload_size or (8 * ptime_ms)     # G.711 default fallback
    desc    = description or "%s RTP → %s:%d  %.0fs  %dms ptime  %dB/pkt" % (
                              codec.upper(), target_ip, port,
                              duration_s, ptime_ms, size)
    return FlowStep(
        name        = "RTP stream",
        protocol    = "media",
        description = desc,
        parallel    = parallel,
        config      = {
            "protocol":     "media",
            "media_type":   "rtp",
            "target_ip":    target_ip,
            "port":         port,
            "codec":        codec,
            "packets":      packets,
            "ptime_ms":     ptime_ms,
            "payload_size": size,
            "condition":    "good",
        },
    )


def _rtcp_step(target_ip: str, port: int = 5005,
               description: str = "") -> FlowStep:
    """
    RTCP compound packet step (RFC 3550).
    Runs parallel to the RTP stream — carries SR/RR quality reports,
    SDES source description, and optional BYE at session end.
    RTCP port = RTP port + 1 by convention (RFC 3550 §11).
    """
    # RTCP SR (200) minimal compound: {SR}{SDES}
    rtcp_sr = (
        b"\x80\xc8\x00\x06"          # V=2 P=0 RC=0 PT=SR len=6
        + b"\x00\x00\x00\x01"        # SSRC
        + b"\x00" * 20               # NTP ts + RTP ts + pkt count + octet count
        + b"\x81\xca\x00\x04"        # SDES CNAME item
        + b"\x00\x00\x00\x01"        # SSRC
        + b"\x01\x09" + b"user@host" + b"\x00\x00"
    )
    return FlowStep(
        name        = "RTCP reports",
        protocol    = "udp_raw",
        description = description or "RTCP SR/RR quality feedback → %s:%d" % (
                                      target_ip, port),
        parallel    = True,
        optional    = True,
        config      = {
            "protocol": "UDP",
            "target":   target_ip,
            "port":     port,
            "count":    5,            # ~5 RTCP SR/RR during a typical call
            "payload":  rtcp_sr.hex(),
            "_rtcp_port": port,
        },
    )


def _sip_step(target_ip: str, port: int = 5060,
              codec: str = "AMR-WB", duration_s: float = 30.0,
              user_agent: str = "",
              p_headers: dict | None = None,
              sdp_codecs: list | None = None,
              description: str = "") -> FlowStep:
    """
    SIP INVITE → 100/180/200 → ACK → BYE dialog.
    p_headers and sdp_codecs are passed from AppPayloadProfile for app-accurate SDP.
    """
    desc = description or "SIP INVITE + %s RTP  %.0fs  port %d" % (
                           codec, duration_s, port)
    return FlowStep(
        name        = "SIP call",
        protocol    = "sip",
        description = desc,
        config      = {
            "protocol":      "sip",
            "target_ip":     target_ip,
            "port":          port,
            "codec":         codec,
            "call_duration": round(duration_s, 1),
            "num_ues":       1,
            "user_agent":    user_agent,
            "p_headers":     p_headers or {},
            "sdp_codecs":    sdp_codecs or [],
        },
    )


def _hls_step(target_ip: str, port: int = 443,
              rendition: str = "720p", segments: int = 5,
              description: str = "",
              segment_size_bytes: int = 0) -> FlowStep:
    """HLS/DASH adaptive bitrate segment delivery."""
    desc = description or "ABR %s  %d segments" % (rendition, segments)
    if segment_size_bytes:
        desc += "  ~%dKB/seg" % (segment_size_bytes // 1024)
    return FlowStep(
        name        = "HLS/DASH segments",
        protocol    = "hls",
        description = desc,
        config      = {
            "protocol":           "hls",
            "target_ip":          target_ip,
            "port":               port,
            "segment_count":      segments,
            "start_rendition":    rendition,
            "segment_size_bytes": segment_size_bytes,
            "condition":          "good",
            "simulate_only":      True,
        },
    )


def _http_step(target_ip: str, port: int = 80,
               path: str = "/", method: str = "GET",
               description: str = "") -> FlowStep:
    return FlowStep(
        name        = "HTTP request",
        protocol    = "http",
        description = description or "HTTP %s %s → %s:%d" % (
                                      method, path, target_ip, port),
        config      = {
            "protocol":  "http",
            "target_ip": target_ip,
            "port":      port,
            "method":    method,
            "path":      path,
        },
    )


def _mqtt_step(target_ip: str, port: int = 1883,
               publishes: int = 10,
               topic: str = "iot/device/flow/data",
               qos: int = 1,
               description: str = "") -> FlowStep:
    """MQTT CONNECT + N × PUBLISH with app-specific topic."""
    return FlowStep(
        name        = "MQTT publish",
        protocol    = "mqtt",
        description = description or "MQTT CONNECT + %d × PUBLISH  %s  QoS%d" % (
                                      publishes, topic, qos),
        config      = {
            "protocol":        "mqtt",
            "target_ip":       target_ip,
            "port":            port,
            "publish_count":   publishes,
            "publish_qos":     qos,
            "keep_alive":      60,
            "publish_topic":   topic,
            "publish_payload": '{"seq":{seq},"ts":{n}}',
            "timeout":         5.0,
        },
    )


def _grpc_step(target_ip: str, port: int = 50051,
               rpcs: int = 3,
               service_path: str = "/grpc.health.v1.Health/Check",
               user_agent: str = "grpc-python/1.62.1",
               description: str = "") -> FlowStep:
    """gRPC unary RPC with protobuf-framed messages."""
    return FlowStep(
        name        = "gRPC call",
        protocol    = "grpc",
        description = description or "gRPC %s  x%d → %s:%d" % (
                                      service_path.split("/")[-1],
                                      rpcs, target_ip, port),
        config      = {
            "protocol":         "grpc",
            "target_ip":        target_ip,
            "port":             port,
            "service_path":     service_path,
            "request_bytes":    "0000000000",
            "timeout_ms":       5000,
            "rpcs_per_session": rpcs,
            "user_agent":       user_agent,
        },
    )


def _udp_data_step(target_ip: str, port: int, count: int = 50,
                   name: str = "UDP data",
                   payload_size: int = 120,
                   description: str = "") -> FlowStep:
    """Fire-and-forget UDP packets (game state, real-time telemetry)."""
    import os
    payload = os.urandom(min(payload_size, 1400)).hex()
    return FlowStep(
        name        = name,
        protocol    = "udp_raw",
        description = description or "UDP x%d  ~%dB/pkt → %s:%d" % (
                                      count, payload_size, target_ip, port),
        config      = {
            "protocol":     "UDP",
            "target":       target_ip,
            "port":         port,
            "count":        count,
            "payload":      payload,
            "payload_size": payload_size,
        },
    )


# ── Flow template builder functions ──────────────────────────────────────────
# Every builder imports the relevant AppPayloadProfile to get accurate:
#   codec, ptime, payload size, JA3, DNS domains, SIP headers, SDP codecs.
# "data-backed" means the step parameters come from measured real-app behaviour,
# not hardcoded guesses.

def _build_whatsapp_call(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    WhatsApp Voice Call
    DNS → TLS → QUIC signaling → STUN/ICE → RTP/RTCP Opus

    WhatsApp-specific:
      - 60 ms Opus frames at 16 kHz (not generic 20 ms)
      - JA3 profile: chrome_124 (Chrome-based UA)
      - DNS resolves v.whatsapp.net, media.whatsapp.net, mmg.whatsapp.net
      - STUN on port 3478 for NAT traversal before media flows
    """
    from engines.app_profiles import WHATSAPP as P
    dur     = float(cfg.get("duration_s", 30))
    rtp_cfg = P.rtp_audio_config()
    return "WhatsApp Voice Call", [
        _dns_step(target_ip, "v.whatsapp.net",
                  extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "whatsapp.net", P.ja3_profile,
                  "E2E encrypted signalling (WhatsApp Signal protocol over TLS 1.3)"),
        _quic_step(target_ip, 443,
                   "QUIC persistent conn — call setup + media relay auth"),
        _stun_step(target_ip, 3478,
                   "STUN Binding → NAT traversal for Opus media path"),
        _rtp_step(target_ip, 5004,
                  codec       = rtp_cfg["codec"],
                  duration_s  = dur,
                  ptime_ms    = P.audio_ptime_ms,          # 60 ms
                  payload_size= rtp_cfg["payload_size"],
                  description = "Opus voice  %dkHz  %dms ptime  ~%dkbps" % (
                      P.audio_sample_rate_hz // 1000,
                      P.audio_ptime_ms,
                      rtp_cfg["bitrate_kbps"])),
        _rtcp_step(target_ip, 5005, "RTCP SR/RR alongside voice stream"),
    ]


def _build_whatsapp_video(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    WhatsApp Video Call
    DNS → TLS → QUIC → STUN → RTP Opus audio + RTP H.264 video + RTCP×2
    Video: H.264 at 15 fps 360p (WhatsApp mobile default)
    """
    from engines.app_profiles import WHATSAPP as P
    dur     = float(cfg.get("duration_s", 60))
    a_cfg   = P.rtp_audio_config()
    v_cfg   = P.rtp_video_config()
    return "WhatsApp Video Call", [
        _dns_step(target_ip, "v.whatsapp.net",
                  extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "whatsapp.net", P.ja3_profile),
        _quic_step(target_ip, 443, "QUIC — call signalling + ICE exchange"),
        _stun_step(target_ip, 3478, "STUN/ICE NAT traversal"),
        _rtp_step(target_ip, 5004,
                  codec=a_cfg["codec"], duration_s=dur,
                  ptime_ms=P.audio_ptime_ms,
                  payload_size=a_cfg["payload_size"],
                  description="Opus audio  %dms ptime  %dkHz" % (
                      P.audio_ptime_ms, P.audio_sample_rate_hz // 1000)),
        _rtcp_step(target_ip, 5005, "RTCP audio feedback"),
        _rtp_step(target_ip, 5006,
                  codec=v_cfg["codec"], duration_s=dur,
                  ptime_ms=int(1000 / P.video_fps),
                  payload_size=random.randint(800, 1400),
                  parallel=True,
                  description="H.264 video  %s  %dfps  %d–%dkbps" % (
                      P.video_resolution, P.video_fps,
                      P.video_bitrate_kbps[0], P.video_bitrate_kbps[1])),
        _rtcp_step(target_ip, 5007, "RTCP video feedback"),
    ]


def _build_signal_call(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Signal Voice Call
    DNS → TLS (Firefox JA3) → QUIC → STUN → RTP/RTCP Opus 48 kHz

    Signal uses WebRTC-compatible media path (ICE/STUN) and Opus at 48 kHz
    stereo, unlike WhatsApp which down-samples to 16 kHz.
    """
    dur = float(cfg.get("duration_s", 30))
    return "Signal Voice Call", [
        _dns_step(target_ip, "signal.org",
                  extra_domains=["sfu.voip.signal.org", "chat.signal.org"]),
        _tls_step(target_ip, 443, "sfu.voip.signal.org", "firefox_125",
                  "Signal WebRTC media relay over TLS 1.3"),
        _quic_step(target_ip, 443, "QUIC — SRTP key exchange channel"),
        _stun_step(target_ip, 3478,
                   "STUN Binding — Signal ICE NAT traversal (coturn relay)"),
        _rtp_step(target_ip, 5004, "opus", dur,
                  ptime_ms=20, payload_size=60,
                  description="Opus 48kHz stereo  20ms ptime  ~32kbps"),
        _rtcp_step(target_ip, 5005),
    ]


def _build_facetime(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    FaceTime Call (Apple)
    DNS → TLS (Safari JA3) → QUIC via Apple relay → STUN → AAC-LD audio + H.265 video

    Apple routes FaceTime through relay.apple.com; STUN via nat64.apple.com.
    """
    dur = float(cfg.get("duration_s", 60))
    return "FaceTime Call", [
        _dns_step(target_ip, "relay.apple.com",
                  extra_domains=["na.relay.apple.com", "nat64.apple.com"]),
        _tls_step(target_ip, 443, "relay.apple.com", "safari_17",
                  "Apple FaceTime relay — TLS 1.3 + ALPN h2"),
        _quic_step(target_ip, 443, "QUIC — FaceTime media relay (Apple CDN)"),
        _stun_step(target_ip, 3478,
                   "STUN via nat64.apple.com — ICE connectivity check"),
        _rtp_step(target_ip, 5004, "opus", dur,
                  ptime_ms=20, payload_size=80,
                  description="AAC-LD audio (simulated as Opus)  20ms  48kHz"),
        _rtcp_step(target_ip, 5005),
        _rtp_step(target_ip, 5006, "h264", dur,
                  ptime_ms=33, payload_size=random.randint(1000, 1400),
                  parallel=True,
                  description="H.265 video 1080p30 (H.264 packetization)"),
        _rtcp_step(target_ip, 5007, "RTCP video SR/RR"),
    ]


def _build_zoom_meeting(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Zoom Meeting
    DNS → TLS (Chrome) → HTTP/2 join API → QUIC UDP 8801
        → STUN (3478) → TURN relay → RTP Opus + RTP H.264 + RTCP×2

    Zoom's proprietary QUIC runs on UDP 8801 for video and 8802 for audio.
    STUN servers: stun.zoom.us:3478.
    """
    from engines.app_profiles import ZOOM as P
    dur   = float(cfg.get("duration_s", 1800))
    a_cfg = P.rtp_audio_config()
    v_cfg = P.rtp_video_config()
    return "Zoom Meeting", [
        _dns_step(target_ip, "zoom.us", extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "zoom.us", P.ja3_profile,
                  "Zoom TLS 1.3 session establishment"),
        _http2_step(target_ip, 443, "/v2/meetings",
                    description="Zoom REST join API  (HTTP/2)",
                    extra_headers=P.default_headers),
        _quic_step(target_ip, 8801,
                   "Zoom proprietary QUIC  UDP/8801  media transport"),
        _stun_step(target_ip, 3478,
                   "STUN → stun.zoom.us:3478  ICE connectivity"),
        _turn_step(target_ip, 3478,
                   "TURN relay fallback (symmetric NAT / firewall)"),
        _rtp_step(target_ip, 8802,
                  codec=a_cfg["codec"], duration_s=dur,
                  ptime_ms=P.audio_ptime_ms,
                  payload_size=a_cfg["payload_size"],
                  description="Opus audio  %dms ptime  48kHz  %d–%dkbps" % (
                      P.audio_ptime_ms,
                      P.audio_bitrate_kbps[0], P.audio_bitrate_kbps[1])),
        _rtcp_step(target_ip, 8803, "RTCP audio reports"),
        _rtp_step(target_ip, 8804,
                  codec=v_cfg["codec"], duration_s=dur,
                  ptime_ms=int(1000 / P.video_fps),
                  payload_size=random.randint(1000, 1400),
                  parallel=True,
                  description="H.264 video  %s  %dfps" % (
                      P.video_resolution, P.video_fps)),
        _rtcp_step(target_ip, 8805, "RTCP video reports"),
    ]


def _build_teams_meeting(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Microsoft Teams Meeting
    DNS → TLS Edge → HTTP/2 presence + join → STUN/TURN relay
        → RTP Opus 60ms + RTP H.264 + RTCP×2

    Teams routes media through stun.relay.teams.microsoft.com:3478.
    Audio uses 60ms ptime (Teams optimisation for packet-loss resilience).
    """
    from engines.app_profiles import TEAMS as P
    dur   = float(cfg.get("duration_s", 1800))
    a_cfg = P.rtp_audio_config()
    v_cfg = P.rtp_video_config()
    return "Microsoft Teams Meeting", [
        _dns_step(target_ip, "teams.microsoft.com",
                  extra_domains=P.dns_domains[:4]),
        _tls_step(target_ip, 443, "teams.microsoft.com", P.ja3_profile,
                  "Teams TLS 1.3  Edge JA3 fingerprint"),
        _http2_step(target_ip, 443, "/v1/me/presence",
                    description="Teams presence check  (HTTP/2)",
                    extra_headers=P.default_headers),
        _http2_step(target_ip, 443, "/beta/communications/calls",
                    method="POST",
                    description="Teams call join via Graph API  (HTTP/2)",
                    extra_headers=P.default_headers),
        _stun_step(target_ip, 3478,
                   "STUN → stun.relay.teams.microsoft.com:3478"),
        _turn_step(target_ip, 3478,
                   "TURN allocate → relay.teams.microsoft.com"),
        _rtp_step(target_ip, 5004,
                  codec=a_cfg["codec"], duration_s=dur,
                  ptime_ms=P.audio_ptime_ms,           # 60 ms — Teams default
                  payload_size=a_cfg["payload_size"],
                  description="Opus audio  %dms ptime  48kHz  SILK fallback" % (
                      P.audio_ptime_ms)),
        _rtcp_step(target_ip, 5005),
        _rtp_step(target_ip, 5006,
                  codec=v_cfg["codec"], duration_s=dur,
                  ptime_ms=int(1000 / P.video_fps),
                  payload_size=random.randint(1000, 1400),
                  parallel=True,
                  description="H.264 video  %s  %dfps" % (
                      P.video_resolution, P.video_fps)),
        _rtcp_step(target_ip, 5007),
    ]


def _build_discord_session(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Discord Session (text + voice)
    DNS → TLS → HTTP/2 gateway → WebSocket (gateway events)
        → STUN → RTP Opus 20ms 48kHz 64–128kbps + RTCP

    Discord uses a WebSocket JSON gateway for events; media goes over
    UDP with Opus at higher bitrate than WhatsApp (64–128 kbps).
    """
    from engines.app_profiles import DISCORD as P
    dur       = float(cfg.get("duration_s", 300))
    a_cfg     = P.rtp_audio_config()
    messages  = int(cfg.get("gateway_messages", 15))
    return "Discord Session", [
        _dns_step(target_ip, "discord.com", extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "discord.com", P.ja3_profile,
                  "Discord TLS 1.3  Electron/Chrome JA3"),
        _http2_step(target_ip, 443, "/api/v10/gateway",
                    description="Discord gateway URL fetch",
                    extra_headers=P.default_headers),
        FlowStep(
            name        = "WebSocket gateway",
            protocol    = "websocket",
            description = "WebSocket → gateway.discord.gg  Opcode 2 IDENTIFY  %d events" % messages,
            config      = {
                "protocol":   "websocket",
                "target_ip":  target_ip,
                "port":       443,
                "path":       "/?v=10&encoding=json",
                "messages":   messages,
                "msg_size":   [50, 512],
                "timeout":    10.0,
            },
        ),
        _stun_step(target_ip, 3478,
                   "STUN — voice channel NAT probe (Discord uses WebRTC ICE)"),
        _rtp_step(target_ip, 50000,
                  codec=a_cfg["codec"], duration_s=dur,
                  ptime_ms=P.audio_ptime_ms,
                  payload_size=a_cfg["payload_size"],
                  description="Opus voice  20ms ptime  48kHz  %d–%dkbps" % (
                      P.audio_bitrate_kbps[0], P.audio_bitrate_kbps[1])),
        _rtcp_step(target_ip, 50001),
    ]


def _build_youtube_stream(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    YouTube Video Stream
    DNS (googlevideo CDN) → TLS → QUIC/HTTP3 → DASH/HLS ABR segments

    YouTube serves video over QUIC (GQUIC / IETF QUIC).
    Segment sizes: 144p≈50KB, 360p≈200KB, 720p≈1MB, 1080p≈2MB.
    """
    from engines.app_profiles import YOUTUBE as P
    quality  = cfg.get("quality", "1080p")
    segments = int(cfg.get("segments", 12))
    seg_size = {"144p": 51200, "360p": 204800, "480p": 512000,
                "720p": 1048576, "1080p": 2097152}.get(quality, 1048576)
    return "YouTube Video Stream", [
        _dns_step(target_ip, "rr1.sn-p5qlsnr6.googlevideo.com",
                  extra_domains=P.dns_domains[:4]),
        _tls_step(target_ip, 443, "www.youtube.com", P.ja3_profile,
                  "HTTPS session to YouTube CDN  Chrome JA3"),
        _http2_step(target_ip, 443, "/youtubei/v1/player",
                    method="POST",
                    description="YouTube InnerTube player API  (video metadata)",
                    extra_headers=P.default_headers),
        _quic_step(target_ip, 443,
                   "QUIC/HTTP3 — video segment delivery  ~%dKB/seg  %s" % (
                       seg_size // 1024, quality)),
        _hls_step(target_ip, 443, quality, segments,
                  segment_size_bytes=seg_size,
                  description="DASH ABR  %s  %d segments  ~%dKB each" % (
                      quality, segments, seg_size // 1024)),
        _http2_step(target_ip, 443, "/api/stats/watchtime",
                    method="POST",
                    description="YouTube watchtime analytics beacon (optional)",
                    extra_headers=P.default_headers),
    ]


def _build_netflix_stream(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Netflix Video Stream
    DNS → TLS → HTTP/2 Shakti API bootstrap → HTTP/2 MSL manifest
        → CMAF/DASH segments (Widevine DRM encrypted)

    Segments are 5–30s CMAF chunks served over HTTP/2 (not QUIC).
    Typical sizes: 720p≈3MB/chunk, 1080p≈6MB/chunk.
    """
    from engines.app_profiles import NETFLIX as P
    quality  = cfg.get("quality", "1080p")
    segments = int(cfg.get("segments", 10))
    seg_size = {"480p": 1048576, "720p": 3145728, "1080p": 6291456,
                "4k": 12582912}.get(quality, 3145728)
    return "Netflix Video Stream", [
        _dns_step(target_ip, "www.netflix.com",
                  extra_domains=P.dns_domains[:4]),
        _tls_step(target_ip, 443, "www.netflix.com", P.ja3_profile,
                  "TLS 1.3 + OCSP stapling  (Netflix pinned cert)"),
        _http2_step(target_ip, 443, "/api/shakti/mre/bootstrap",
                    method="POST",
                    description="Netflix Shakti API — bootstrap + user context",
                    extra_headers=P.default_headers),
        _http2_step(target_ip, 443, "/msl/1/cadmium/manifest",
                    method="POST",
                    description="MSL manifest request  (Widevine license + DASH MPD)"),
        _hls_step(target_ip, 443, quality, segments,
                  segment_size_bytes=seg_size,
                  description="CMAF/DASH  %s  Widevine-encrypted  %d chunks  ~%dMB each" % (
                      quality, segments, seg_size // 1048576)),
        _http2_step(target_ip, 443, "/api/shakti/mre/viewingactivity",
                    method="POST",
                    description="Netflix viewing activity heartbeat (telemetry)"),
    ]


def _build_twitch_stream(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Twitch Live Stream
    DNS → TLS → QUIC (low-latency HLS) → HLS 2s segments 720p
    """
    return "Twitch Live Stream", [
        _dns_step(target_ip, "twitch.tv",
                  extra_domains=["usher.twitchapps.com", "video-edge-5a71a1.sea01.abs.hls.twitchsvc.net"]),
        _tls_step(target_ip, 443, "twitch.tv", "chrome_124",
                  "Twitch TLS 1.3 + ALPN h2"),
        _http2_step(target_ip, 443, "/api/playlist/stream.m3u8",
                    description="HLS playlist fetch (access token embedded)"),
        _quic_step(target_ip, 443, "QUIC — low-latency HLS delivery"),
        _hls_step(target_ip, 443, "720p", 8,
                  segment_size_bytes=716800,  # ~700KB / 2s at 2.8Mbps
                  description="HLS live stream  720p  2s segments  low-latency mode"),
    ]


def _build_spotify_stream(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Spotify Music Stream
    DNS → TLS → HTTP/2 /v1/me → HTTP/2 track metadata → HTTPS audio chunks

    Audio: AAC 128kbps or Ogg Vorbis 160kbps served as HTTPS byte-range.
    ~16KB/s → 80KB per 5s chunk.
    """
    from engines.app_profiles import SPOTIFY as P
    n_chunks = int(cfg.get("n_chunks", 6))
    return "Spotify Music Stream", [
        _dns_step(target_ip, "api.spotify.com",
                  extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "api.spotify.com", P.ja3_profile,
                  "TLS 1.3  Spotify app UA"),
        _http2_step(target_ip, 443, "/v1/me",
                    description="Spotify user profile auth check",
                    extra_headers=P.default_headers),
        _http2_step(target_ip, 443, "/v1/tracks/{id}",
                    description="Track metadata + CDN URL resolution"),
        _http2_step(target_ip, 443, "/v1/me/player/play",
                    method="PUT",
                    description="Playback start command"),
    ] + [
        _http2_step(target_ip, 443,
                    "/stream/%s" % _rand_hex(10),
                    description="Ogg/AAC audio chunk %d  ~80KB  5s window" % (i + 1))
        for i in range(n_chunks)
    ]


def _build_volte_call(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    VoLTE Call (3GPP IMS)
    DNS (P-CSCF) → SIP REGISTER → SIP INVITE (IMS P-headers, AMR-WB SDP)
        → RTP AMR-WB 20ms + RTCP

    AMR-WB: 61 bytes/frame @ 23.85kbps, 20ms ptime, PT=97.
    IMS P-headers: P-Access-Network-Info, P-Preferred-Identity, P-Visited-Network-ID.
    """
    from engines.app_profiles import VOLTE as P
    dur     = float(cfg.get("duration_s", 60))
    rtp_cfg = P.rtp_audio_config()
    return "VoLTE Call (3GPP IMS)", [
        _dns_step(target_ip, "pcscf.ims.mnc001.mcc310.3gppnetwork.org",
                  extra_domains=P.dns_domains),
        _sip_step(target_ip, 5060,
                  codec       = "AMR-WB",
                  duration_s  = dur,
                  user_agent  = P.sip_user_agent,
                  p_headers   = P.sip_p_headers,
                  sdp_codecs  = P.sdp_audio_codecs,
                  description = "SIP REGISTER + INVITE  IMS P-headers  AMR-WB SDP"),
        _rtp_step(target_ip, 20000,
                  codec       = rtp_cfg["codec"],
                  duration_s  = dur,
                  ptime_ms    = rtp_cfg["ptime_ms"],       # 20 ms
                  payload_size= rtp_cfg["payload_size"],   # 61 bytes AMR-WB
                  description = "AMR-WB  PT=97  20ms ptime  61B/frame  23.85kbps"),
        _rtcp_step(target_ip, 20001,
                   "RTCP SR — IMS MOS / jitter reporting"),
    ]


def _build_web_browse(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Web Browse (HTTP/2)
    DNS → TLS → HTTP/2 main HTML → parallel resource fetches (JS, CSS, images)
    """
    return "Web Browse (HTTP/2)", [
        _dns_step(target_ip, "example.com"),
        _tls_step(target_ip, 443, "example.com", "chrome_124"),
        _http2_step(target_ip, 443, "/", description="Main page HTML"),
        FlowStep(
            name        = "resource loads",
            protocol    = "http2",
            description = "CSS/JS/images parallel fetch (subresource waterfall)",
            parallel    = True,
            config      = {
                "protocol":  "http2",
                "target_ip": target_ip,
                "port":      443,
                "path":      "/static/main.js",
                "timeout":   5.0,
            },
        ),
    ]


def _build_https_page(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "HTTPS Page Load", [
        _dns_step(target_ip, "example.com"),
        _tls_step(target_ip, 443, "example.com", "chrome_124"),
        _http2_step(target_ip, 443, "/"),
    ]


def _build_api_rest(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    port = int(cfg.get("port", 8080))
    return "REST API Session", [
        _dns_step(target_ip, "api.example.com"),
        _tls_step(target_ip, port, "api.example.com", "python_requests",
                  "Bearer token auth  TLS 1.3"),
        _http2_step(target_ip, port, "/api/v1/health"),
        _http2_step(target_ip, port, "/api/v1/data"),
        _http2_step(target_ip, port, "/api/v1/events", method="POST"),
    ]


def _build_sip_call(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """Generic SIP/RTP voice call with AMR-NB + RTCP."""
    dur = float(cfg.get("duration_s", 60))
    return "SIP/RTP Voice Call", [
        _dns_step(target_ip, "sip.example.com"),
        _sip_step(target_ip, 5060, "AMR-NB", dur,
                  description="SIP INVITE → 180 Ringing → 200 OK → ACK → BYE"),
        _rtp_step(target_ip, 5004, "amr_nb", dur,
                  ptime_ms=20, payload_size=20,
                  description="AMR-NB  PT=96  20ms  12.2kbps"),
        _rtcp_step(target_ip, 5005),
    ]


def _build_voip_g711(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """G.711 µ-law PSTN call (64kbps, 20ms, 160B/frame)."""
    dur = float(cfg.get("duration_s", 60))
    return "VoIP G.711 Call", [
        _dns_step(target_ip, "sip.carrier.net"),
        _sip_step(target_ip, 5060, "PCMU", dur,
                  sdp_codecs=["PCMU/8000", "PCMA/8000"],
                  description="G.711 µ-law PSTN trunk call"),
        _rtp_step(target_ip, 5004, "g711", dur,
                  ptime_ms=20, payload_size=160,
                  description="G.711 PCMU  PT=0  20ms  160B/frame  64kbps"),
        _rtcp_step(target_ip, 5005),
    ]


def _build_voip_opus(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """Opus wideband VoIP call (48kHz, 20ms, ~60B/frame)."""
    dur = float(cfg.get("duration_s", 60))
    return "VoIP Opus Call", [
        _dns_step(target_ip, "sip.voip.net"),
        _sip_step(target_ip, 5060, "opus", dur,
                  sdp_codecs=["opus/48000/2"],
                  description="Opus wideband SIP call"),
        _rtp_step(target_ip, 5004, "opus", dur,
                  ptime_ms=20, payload_size=60,
                  description="Opus 48kHz  20ms  ~32kbps"),
        _rtcp_step(target_ip, 5005),
    ]


def _build_iot_sensor(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    IoT Smart Home Sensor
    DNS → MQTT CONNECT + SUBSCRIBE + N × PUBLISH (home/*/temperature topics)
    """
    from engines.app_profiles import IOT_SMART_HOME as P
    publishes = int(cfg.get("publishes", 20))
    topic     = cfg.get("topic") or P.pick_mqtt_topic()
    return "IoT Sensor Session", [
        _dns_step(target_ip, P.pick_dns_domain()),
        _mqtt_step(target_ip, 1883, publishes,
                   topic=topic, qos=P.mqtt_qos,
                   description="MQTT CONNECT + %d × PUBLISH  %s  QoS%d  retain=%s" % (
                       publishes, topic, P.mqtt_qos, P.mqtt_retain)),
    ]


def _build_smart_home(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Smart Home MQTT over TLS (port 8883)
    DNS → TLS → MQTT/TLS CONNECT + telemetry PUBLISH
    """
    from engines.app_profiles import IOT_SMART_HOME as P
    topic = cfg.get("topic") or P.pick_mqtt_topic()
    return "Smart Home Device Session", [
        _dns_step(target_ip, "homeassistant.local",
                  extra_domains=["broker.hivemq.com"]),
        _tls_step(target_ip, 8883, "homeassistant.local", "python_requests",
                  "MQTT over TLS 1.3  port 8883  Let's Encrypt cert"),
        _mqtt_step(target_ip, 8883, 15,
                   topic=topic, qos=1,
                   description="MQTT/TLS sensor telemetry x15  %s" % topic),
    ]


def _build_iot_industrial(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    Industrial IoT / SCADA
    DNS → MQTT CONNECT + high-frequency PUBLISH (factory/plant topics, 1-5s interval)
    """
    from engines.app_profiles import IOT_INDUSTRIAL as P
    publishes = int(cfg.get("publishes", 60))
    topic     = cfg.get("topic") or P.pick_mqtt_topic()
    return "Industrial IoT / SCADA", [
        _dns_step(target_ip, P.pick_dns_domain()),
        _mqtt_step(target_ip, 1883, publishes,
                   topic=topic, qos=P.mqtt_qos,
                   description="MQTT CONNECT + %d × PUBLISH  %s  1–5s interval" % (
                       publishes, topic)),
    ]


def _build_tls_probe(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    profile = cfg.get("ja3_profile", "chrome_124")
    return "TLS Fingerprint Probe", [
        _dns_step(target_ip, target_ip),
        _tls_step(target_ip, 443, target_ip, profile,
                  "TLS probe — cert extraction + JA3/JA3S hash"),
    ]


def _build_tls_mutual(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "Mutual TLS Session", [
        _dns_step(target_ip, "mtls.example.com"),
        _tls_step(target_ip, 8443, "mtls.example.com", "python_requests",
                  "mTLS — client certificate + server cert validation"),
        _http2_step(target_ip, 8443, "/api/secure",
                    description="Authenticated API over mTLS"),
    ]


def _build_fps_game(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    FPS Game Session (Valorant / CS2 style)
    DNS (auth + game servers) → HTTPS auth/matchmaking
        → UDP game state (50–200B at 64–128Hz tickrate)
        + optional Opus in-game voice chat

    Tick rate: 128 Hz for competitive servers (CS2), 64 Hz for casual.
    """
    from engines.app_profiles import GAMING_FPS as P
    tick_rate = int(cfg.get("tick_rate", 128))
    duration  = float(cfg.get("duration_s", 600))
    pkt_count = min(int(duration * tick_rate), 10000)
    pkt_size  = random.choice(P.typical_packet_sizes)   # 50–200B
    return "FPS Game Session", [
        _dns_step(target_ip, "na1.api.riotgames.com",
                  extra_domains=P.dns_domains[:4]),
        _tls_step(target_ip, 443, "auth.riotgames.com", P.ja3_profile,
                  "Launcher auth + matchmaking HTTPS  (Riot/Valve)"),
        _http2_step(target_ip, 443, P.pick_endpoint(),
                    description="Matchmaking API + game session token",
                    extra_headers=P.default_headers),
        _udp_data_step(target_ip, 27015,
                       count       = pkt_count,
                       name        = "game state UDP",
                       payload_size= pkt_size,
                       description = "CS2/Valorant UDP  ~%dB/pkt  %dHz tickrate" % (
                           pkt_size, tick_rate)),
        _rtp_step(target_ip, 5004, "opus", duration,
                  ptime_ms=20, payload_size=60,
                  parallel=True,
                  description="In-game Opus voice chat  16kHz  20ms  (optional)"),
    ]


def _build_moba_game(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    MOBA Game Session (LoL / Dota 2 style)
    DNS → HTTPS lobby/matchmaking → UDP game state (80–450B at 20–30Hz)
    """
    from engines.app_profiles import GAMING_MOBA as P
    tick_rate = int(cfg.get("tick_rate", 30))
    duration  = float(cfg.get("duration_s", 2400))
    pkt_count = min(int(duration * tick_rate), 10000)
    pkt_size  = random.choice(P.typical_packet_sizes)
    return "MOBA Game Session", [
        _dns_step(target_ip, "na1.api.riotgames.com",
                  extra_domains=P.dns_domains[:3]),
        _tls_step(target_ip, 443, "pvp.net", P.ja3_profile,
                  "Client login + champion select HTTPS"),
        _http2_step(target_ip, 443, P.pick_endpoint(),
                    description="Matchmaking queue + lobby API"),
        _udp_data_step(target_ip, 5000,
                       count       = pkt_count,
                       name        = "game state UDP",
                       payload_size= pkt_size,
                       description = "LoL/Dota2 UDP  ~%dB/pkt  %dHz game state" % (
                           pkt_size, tick_rate)),
    ]


def _build_email_client(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "Email Client Session", [
        _dns_step(target_ip, "mail.example.com"),
        _tls_step(target_ip, 993, "mail.example.com", "python_requests",
                  "IMAP over TLS (implicit TLS port 993)"),
        _http2_step(target_ip, 443, "/api/mail/inbox",
                    description="Webmail REST inbox fetch"),
        FlowStep(
            name        = "SMTP send",
            protocol    = "http",
            description = "SMTP/TLS submission port 587 (simulated)",
            optional    = True,
            config      = {
                "protocol":  "http",
                "target_ip": target_ip,
                "port":      587,
                "method":    "POST",
                "path":      "/smtp/send",
            },
        ),
    ]


def _build_ldap_auth(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "LDAP Directory Auth", [
        _dns_step(target_ip, "ldap.corp.local"),
        FlowStep(
            name        = "LDAP bind",
            protocol    = "ldap",
            description = "LDAP v3 SASL bind + SearchRequest + Unbind",
            config      = {
                "protocol":  "ldap",
                "target_ip": target_ip,
                "port":      389,
                "base_dn":   "dc=corp,dc=local",
                "bind_dn":   "cn=svc_bind,dc=corp,dc=local",
                "num_ues":   1,
            },
        ),
    ]


def _build_radius_auth(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "RADIUS AAA Session", [
        _dns_step(target_ip, "radius.corp.local"),
        FlowStep(
            name        = "RADIUS Access-Request",
            protocol    = "radius",
            description = "RADIUS Access-Request / Access-Accept (EAP-TTLS)",
            config      = {
                "protocol":  "radius",
                "target_ip": target_ip,
                "port":      1812,
                "num_ues":   1,
            },
        ),
    ]


def _build_grpc_service(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    """
    gRPC Microservice Session
    DNS → TLS (Go JA3) → HTTP/2 gRPC with protobuf-framed messages
    """
    from engines.app_profiles import GRPC_API as P
    rpcs = int(cfg.get("rpcs", 5))
    method = cfg.get("method") or random.choice(P.grpc_methods)
    return "gRPC Microservice Session", [
        _dns_step(target_ip, "grpc.example.com",
                  extra_domains=P.dns_domains),
        _tls_step(target_ip, 443, "grpc.example.com", P.ja3_profile,
                  "gRPC TLS 1.3 + HTTP/2 ALPN negotiation  Go JA3"),
        _grpc_step(target_ip, 443, rpcs,
                   service_path = method,
                   user_agent   = P.pick_user_agent(),
                   description  = "gRPC %s  x%d unary RPC  protobuf framing" % (
                                   method.split("/")[-1], rpcs)),
    ]


def _build_http_download(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "HTTP File Download", [
        _dns_step(target_ip, "cdn.example.com"),
        _tls_step(target_ip, 443, "cdn.example.com", "curl_8",
                  "TLS for secure file download"),
        FlowStep(
            name        = "file download",
            protocol    = "http",
            description = "HTTP/2 GET large file  Range requests (chunked)",
            config      = {
                "protocol":   "http",
                "target_ip":  target_ip,
                "port":       443,
                "method":     "GET",
                "path":       "/files/data.bin",
                "realism_size_profile": "large",
            },
        ),
    ]


def _build_ftp_transfer(target_ip: str, cfg: dict) -> Tuple[str, List[FlowStep]]:
    return "FTP File Transfer", [
        _dns_step(target_ip, "ftp.example.com"),
        _tls_step(target_ip, 990, "ftp.example.com", "python_requests",
                  "FTPS implicit TLS port 990"),
        _udp_data_step(target_ip, 21, 5, "FTP control",
                       payload_size=128,
                       description="FTP LIST + RETR control commands"),
        _udp_data_step(target_ip, 20, 50, "FTP data",
                       payload_size=1400,
                       description="FTP data channel  MTU-sized frames"),
    ]


def _rand_hex(n: int) -> str:
    import os
    return os.urandom(n // 2).hex()


# ── Registry ──────────────────────────────────────────────────────────────────

_APP_BUILDERS: Dict[str, Any] = {
    # ── Messaging / calling ────────────────────────────────────────────────
    "whatsapp_call":  _build_whatsapp_call,
    "whatsapp_video": _build_whatsapp_video,
    "signal_call":    _build_signal_call,
    "facetime":       _build_facetime,
    "zoom_meeting":   _build_zoom_meeting,
    "teams_meeting":  _build_teams_meeting,
    "discord":        _build_discord_session,
    # ── Streaming ──────────────────────────────────────────────────────────
    "youtube_stream": _build_youtube_stream,
    "netflix_stream": _build_netflix_stream,
    "twitch_stream":  _build_twitch_stream,
    "spotify_stream": _build_spotify_stream,
    # ── Web / HTTP ─────────────────────────────────────────────────────────
    "web_browse":     _build_web_browse,
    "https_page":     _build_https_page,
    "api_rest":       _build_api_rest,
    # ── Telephony / VoIP ───────────────────────────────────────────────────
    "volte_call":     _build_volte_call,
    "sip_call":       _build_sip_call,
    "voip_g711":      _build_voip_g711,
    "voip_opus":      _build_voip_opus,
    # ── IoT ────────────────────────────────────────────────────────────────
    "iot_sensor":     _build_iot_sensor,
    "smart_home":     _build_smart_home,
    "iot_industrial": _build_iot_industrial,
    # ── Security / TLS ────────────────────────────────────────────────────
    "tls_probe":      _build_tls_probe,
    "tls_mutual":     _build_tls_mutual,
    # ── Gaming ─────────────────────────────────────────────────────────────
    "fps_game":       _build_fps_game,
    "moba_game":      _build_moba_game,
    # ── Enterprise ─────────────────────────────────────────────────────────
    "email_client":   _build_email_client,
    "ldap_auth":      _build_ldap_auth,
    "radius_auth":    _build_radius_auth,
    "grpc_service":   _build_grpc_service,
    # ── File transfer ──────────────────────────────────────────────────────
    "http_download":  _build_http_download,
    "ftp_transfer":   _build_ftp_transfer,
}

_FLOW_TIMING_PROFILES: Dict[str, Dict[str, Any]] = {
    "web_browse": {
        "step_delay_ms": {"dns": (15, 80), "tls": (40, 180), "http": (120, 650), "default": (50, 250)},
        "step_defaults": {"http": {"timing_model": "pareto", "mean_ms": 12, "pareto_shape": 1.35}},
    },
    "https_page": {
        "step_delay_ms": {"dns": (15, 80), "tls": (40, 180), "http": (120, 650), "default": (50, 250)},
        "step_defaults": {"http": {"timing_model": "pareto", "mean_ms": 12, "pareto_shape": 1.35}},
    },
    "api_rest": {
        "step_delay_ms": {"dns": (10, 50), "tls": (20, 90), "http": (40, 160), "default": (25, 100)},
        "step_defaults": {"http": {"timing_model": "poisson", "mean_ms": 8, "max_ms": 120}},
    },
    "whatsapp_call": {
        "step_delay_ms": {"dns": (20, 90), "tls": (60, 220), "quic": (120, 600), "media": (80, 250), "default": (40, 180)},
        "step_defaults": {"media": {"jitter_ms": 5, "condition": "good"}},
    },
    "whatsapp_video": {
        "step_delay_ms": {"dns": (20, 90), "tls": (60, 220), "quic": (120, 600), "media": (80, 250), "rtp": (80, 250), "default": (40, 180)},
        "step_defaults": {"media": {"jitter_ms": 8, "condition": "good"}, "rtp": {"jitter_ms": 10, "condition": "good"}},
    },
    "zoom_meeting": {
        "step_delay_ms": {"dns": (20, 100), "tls": (80, 300), "quic": (150, 700), "media": (100, 350), "rtp": (100, 350), "default": (50, 250)},
        "step_defaults": {"media": {"jitter_ms": 10, "condition": "good"}, "rtp": {"jitter_ms": 12, "condition": "good"}},
    },
    "teams_meeting": {
        "step_delay_ms": {"dns": (20, 100), "tls": (80, 300), "quic": (150, 700), "media": (100, 350), "rtp": (100, 350), "default": (50, 250)},
        "step_defaults": {"media": {"jitter_ms": 10, "condition": "good"}, "rtp": {"jitter_ms": 12, "condition": "good"}},
    },
    "youtube_stream": {
        "step_delay_ms": {"dns": (20, 90), "tls": (60, 220), "http2": (120, 450), "hls": (250, 1200), "dash": (250, 1200), "default": (70, 300)},
        "step_defaults": {"hls": {"timing_model": "burst", "burst_size": 8, "burst_gap_ms": 80}, "dash": {"timing_model": "burst", "burst_size": 8, "burst_gap_ms": 80}},
    },
    "netflix_stream": {
        "step_delay_ms": {"dns": (20, 90), "tls": (60, 220), "http2": (120, 450), "hls": (250, 1200), "dash": (250, 1200), "default": (70, 300)},
        "step_defaults": {"hls": {"timing_model": "burst", "burst_size": 10, "burst_gap_ms": 120}, "dash": {"timing_model": "burst", "burst_size": 10, "burst_gap_ms": 120}},
    },
    "sip_call": {
        "step_delay_ms": {"dns": (10, 60), "sip": (100, 500), "media": (60, 200), "default": (40, 180)},
        "step_defaults": {"sip": {"jitter_ms": 5, "condition": "good"}},
    },
    "iot_sensor": {
        "step_delay_ms": {"dns": (20, 150), "mqtt": (300, 2500), "default": (150, 1000)},
        "step_defaults": {"mqtt": {"timing_model": "onoff", "mean_ms": 1000, "on_mean_ms": 200, "off_mean_ms": 5000}},
    },
}


# ── FlowPlanner ───────────────────────────────────────────────────────────────

class FlowPlanner:
    """
    AI-driven multi-step flow planner and executor.

    Translates a natural language query into an ordered list of protocol
    steps and executes them sequentially using the appropriate engines.

    Parameters
    ----------
    model_path : optional path to a trained BehaviorModel JSON.
                 When provided, step parameters (duration, packet count,
                 packet size) are tuned using the learned distributions.
    """

    # Maps FlowStep.protocol to the execution method
    _EXEC_DISPATCH: Dict[str, str] = {
        # Handled by stateful_engine.run_stateful()
        "tls":      "stateful",
        "http":     "stateful",
        "http2":    "stateful",
        "h2":       "stateful",
        "quic":     "stateful",
        "http3":    "stateful",
        "h3":       "stateful",
        "websocket":"stateful",
        "ws":       "stateful",
        "grpc":     "stateful",
        "sip":      "stateful",
        "mqtt":     "stateful",
        "ldap":     "stateful",
        "radius":   "stateful",
        # Handled by media_engine.run_media()
        "rtp":      "media",
        "media":    "media",
        "hls":      "media",
        "dash":     "media",
        # Handled by socket_engine.run_socket() — fire-and-forget UDP/TCP
        "dns":      "stateful",
        "udp_raw":  "socket",
        "tcp_raw":  "socket",
    }

    def __init__(self, model_path: Optional[str] = None) -> None:
        self._model_path = model_path
        self._model      = None
        if model_path:
            try:
                from engines.ml.behavior_model import BehaviorModel
                self._model = BehaviorModel.load(model_path)
                log("INFO", "FlowPlanner",
                    "BehaviorModel loaded from %s" % model_path)
            except Exception as exc:
                log("WARNING", "FlowPlanner",
                    "Could not load BehaviorModel (%s) — using defaults" % exc)

    # ── Public API ──────────────────────────────────────────────────────────

    def plan(self, query: str, target_ip: str = "127.0.0.1",
             **overrides) -> FlowPlan:
        """
        Translate a natural-language query into a FlowPlan.

        Parameters
        ----------
        query      : e.g. "simulate WhatsApp call", "YouTube 1080p stream"
        target_ip  : destination IP embedded in each step config
        **overrides: forwarded to the builder (e.g. duration_s=60, quality="720p")

        Returns
        -------
        FlowPlan with step_names() → ["DNS query", "TLS handshake", ...]
        """
        app_type = _resolve_app_type(query)
        builder  = _APP_BUILDERS.get(app_type, _build_web_browse)

        label, steps = builder(target_ip, overrides)

        # Optionally tune parameters using learned BehaviorModel distributions
        if self._model:
            steps = self._tune_from_model(steps, app_type)
        self._apply_flow_timing(steps, app_type, overrides)

        return FlowPlan(
            query     = query,
            app_type  = app_type,
            app_label = label,
            steps     = steps,
            target_ip = target_ip,
            metadata  = {"model_used": self._model_path or "none"},
        )

    def run(self, query: str, target_ip: str = "127.0.0.1",
            verbose: bool = True, session_contexts: list | None = None,
            session_manager=None, **overrides) -> dict:
        """
        Plan + execute: generate the flow and run all steps.

        Returns a summary dict with per-step results and overall pass/fail.
        """
        plan = self.plan(query, target_ip, **overrides)
        return self.execute(
            plan,
            verbose=verbose,
            session_contexts=session_contexts,
            session_manager=session_manager,
        )

    def execute(self, plan: FlowPlan, verbose: bool = True,
                session_contexts: list | None = None,
                session_manager=None) -> dict:
        """
        Execute a FlowPlan step by step.

        Returns
        -------
        {
          "query":        str,
          "app_type":     str,
          "app_label":    str,
          "target_ip":    str,
          "steps":        [ {"name", "protocol", "ok", "elapsed_s", ...} ],
          "overall_pass": bool,
          "total_s":      float,
        }
        """
        if verbose:
            print(str(plan))

        results = []
        t_total_start = time.monotonic()
        runtime = {
            "_session_contexts": session_contexts or [],
            "_session_manager": session_manager,
            "_flow_plan": {
                "query": plan.query,
                "app_type": plan.app_type,
                "app_label": plan.app_label,
                "target_ip": plan.target_ip,
                "steps": plan.step_names(),
            },
        }
        self._mark_flow_contexts(runtime, "FLOW_START")

        for i, step in enumerate(plan.steps, 1):
            if verbose:
                print("[%d/%d] Executing: %s  (%s)" % (
                    i, len(plan.steps), step.name, step.protocol.upper()))
                if step.description:
                    print("       %s" % step.description)

            t0  = time.monotonic()
            res = self._execute_step(step, verbose=verbose,
                                     runtime=runtime, step_index=i)
            elapsed = time.monotonic() - t0

            status = "PASS" if res.get("ok", False) else "FAIL"
            if step.optional and not res.get("ok"):
                status = "SKIP"

            if verbose:
                print("       [%s]  %.2fs\n" % (status, elapsed))

            results.append({
                "name":      step.name,
                "protocol":  step.protocol,
                "ok":        res.get("ok", False),
                "optional":  step.optional,
                "elapsed_s": round(elapsed, 3),
                "detail":    res.get("detail", ""),
            })
            self._mark_flow_contexts(
                runtime,
                "FLOW_STEP_DONE" if res.get("ok", False) else "FLOW_STEP_ERROR",
                step=step,
                step_index=i,
                elapsed_s=round(elapsed, 3),
                ok=res.get("ok", False),
            )
            if i < len(plan.steps):
                self._sleep_after_step(step, runtime, i)

        total_s     = time.monotonic() - t_total_start
        # Plan passes if all non-optional steps pass
        required    = [r for r in results if not r["optional"]]
        overall_ok  = bool(required) and all(r["ok"] for r in required)

        verdict = "PASS" if overall_ok else "FAIL"
        if verbose:
            print("=" * 60)
            print("Flow result: %s  (%.2fs)" % (verdict, total_s))
            for r in results:
                sym = "[PASS]" if r["ok"] else ("[SKIP]" if r["optional"] else "[FAIL]")
                print("  %s  %-22s  %.2fs" % (sym, r["name"], r["elapsed_s"]))
            print("=" * 60)

        self._mark_flow_contexts(runtime, "FLOW_DONE", overall_pass=overall_ok,
                                 total_s=round(total_s, 3))

        return {
            "query":        plan.query,
            "app_type":     plan.app_type,
            "app_label":    plan.app_label,
            "target_ip":    plan.target_ip,
            "steps":        results,
            "overall_pass": overall_ok,
            "total_s":      round(total_s, 3),
        }

    def available_apps(self) -> List[str]:
        return sorted(_APP_BUILDERS.keys())

    def list_apps(self) -> str:
        lines = [
            "",
            "Available application flow templates (%d)" % len(_APP_BUILDERS),
            "-" * 50,
        ]
        groups = [
            ("Messaging / Calling",
             ["whatsapp_call", "whatsapp_video", "signal_call",
              "facetime", "zoom_meeting", "teams_meeting"]),
            ("Streaming",
             ["youtube_stream", "netflix_stream", "twitch_stream"]),
            ("Web / HTTP",
             ["web_browse", "https_page", "api_rest", "http_download"]),
            ("Telephony / VoIP",
             ["sip_call", "voip_g711", "voip_opus"]),
            ("IoT",
             ["iot_sensor", "smart_home"]),
            ("Security / TLS",
             ["tls_probe", "tls_mutual"]),
            ("Gaming",
             ["fps_game", "moba_game"]),
            ("Enterprise",
             ["email_client", "ldap_auth", "radius_auth",
              "grpc_service", "ftp_transfer"]),
        ]
        for group_name, apps in groups:
            lines.append("\n  %s:" % group_name)
            for app in apps:
                builder = _APP_BUILDERS.get(app)
                if builder:
                    try:
                        label, steps = builder("X.X.X.X", {})
                        lines.append("    %-20s  %s  (%d steps)" % (
                            app, label, len(steps)))
                    except Exception:
                        lines.append("    %s" % app)
        lines.append("")
        return "\n".join(lines)

    # ── Step execution ──────────────────────────────────────────────────────

    def _execute_step(self, step: FlowStep, verbose: bool = True,
                      runtime: dict | None = None,
                      step_index: int = 0) -> dict:
        """Route a single FlowStep to the appropriate engine."""
        dispatch = self._EXEC_DISPATCH.get(step.protocol.lower(), "socket")
        cfg      = dict(step.config)
        runtime  = runtime or {}
        contexts = runtime.get("_session_contexts") or []
        cfg["protocol"] = step.protocol.lower()
        cfg.setdefault(
            "target",
            cfg.get("target_ip", runtime.get("_flow_plan", {}).get("target_ip", "127.0.0.1")),
        )
        cfg.setdefault("target_ip", cfg.get("target", "127.0.0.1"))
        if contexts:
            cfg.setdefault("ue_count", len(contexts))
        cfg.update({
            "_session_contexts": contexts,
            "_session_manager": runtime.get("_session_manager"),
            "_flow_plan": runtime.get("_flow_plan", {}),
            "_flow_step": {
                "index": step_index,
                "name": step.name,
                "protocol": step.protocol,
                "description": step.description,
            },
        })

        try:
            if dispatch == "stateful":
                return self._exec_stateful(cfg)
            elif dispatch == "media":
                return self._exec_media(cfg)
            else:
                return self._exec_socket(cfg)
        except Exception as exc:
            log("WARNING", "FlowPlanner",
                "Step '%s' failed: %s" % (step.name, exc))
            return {"ok": False, "detail": str(exc)}

    def _exec_stateful(self, cfg: dict) -> dict:
        from engines.stateful_engine import run_stateful
        try:
            results = run_stateful(cfg)
            ok = True
            if isinstance(results, list) and results:
                ok = all(r.get("ok", False) for r in results if isinstance(r, dict))
            return {"ok": ok, "results": results}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _exec_media(self, cfg: dict) -> dict:
        from engines.media_engine import run_media
        try:
            contexts = cfg.get("_session_contexts") or []
            if not contexts:
                return {"ok": True, "results": [run_media(cfg)]}
            results = []
            for ctx in contexts:
                results.append(run_media({**cfg, "_session_context": ctx}))
            return {"ok": True, "results": results}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _exec_socket(self, cfg: dict) -> dict:
        from engines.socket_engine import run_socket
        # Build a socket_engine-compatible payload from hex if present
        if "payload" in cfg and isinstance(cfg["payload"], str):
            try:
                cfg["raw"] = bytes.fromhex(cfg["payload"])
            except ValueError:
                pass
        try:
            run_socket(cfg)
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _apply_flow_timing(self, steps: List[FlowStep],
                           app_type: str, overrides: dict) -> None:
        """Attach realistic app think-times and per-step timing defaults."""
        if overrides.get("flow_timing") is False:
            return
        profile = _FLOW_TIMING_PROFILES.get(app_type, {})
        delay_map = profile.get("step_delay_ms", {})
        defaults = profile.get("step_defaults", {})
        scale = float(overrides.get("flow_timing_scale", 1.0))

        for step in steps:
            proto = step.protocol.lower()
            for key, value in defaults.get(proto, {}).items():
                step.config.setdefault(key, value)
            lo, hi = delay_map.get(proto, delay_map.get("default", (25, 150)))
            lo = max(0.0, float(lo) * scale)
            hi = max(lo, float(hi) * scale)
            step.config.setdefault("_flow_think_after_ms", [round(lo, 3), round(hi, 3)])
            step.config.setdefault("_flow_timing_profile", app_type)

    def _sleep_after_step(self, step: FlowStep, runtime: dict, step_index: int) -> float:
        """Sleep for the planned inter-step think time and record it."""
        bounds = step.config.get("_flow_think_after_ms", [0, 0])
        try:
            lo, hi = float(bounds[0]), float(bounds[1])
        except Exception:
            lo, hi = 0.0, 0.0
        delay_ms = random.uniform(lo, hi) if hi > 0 else 0.0
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        self._mark_flow_contexts(
            runtime,
            "FLOW_THINK_TIME",
            step=step,
            step_index=step_index,
            think_time_ms=round(delay_ms, 3),
        )
        return delay_ms

    def _mark_flow_contexts(self, runtime: dict, state: str, **values) -> None:
        """Record AI flow intent and step progress in each canonical session."""
        session_mgr = runtime.get("_session_manager")
        contexts = runtime.get("_session_contexts") or []
        flow_plan = runtime.get("_flow_plan") or {}
        if not session_mgr:
            return
        for ctx in contexts:
            ue_id = ctx.get("ue_id")
            if not ue_id:
                continue
            try:
                session_mgr.update_state(ue_id, state)
                metadata = {
                    "flow_query": flow_plan.get("query", ""),
                    "flow_app_type": flow_plan.get("app_type", ""),
                    "flow_app_label": flow_plan.get("app_label", ""),
                }
                metadata.update({k: v for k, v in values.items() if k != "step"})
                session_mgr.update_context(ue_id, metadata=metadata)
                step = values.get("step")
                if step is not None:
                    session_mgr.set_layer(
                        ue_id,
                        "flow",
                        last_step=step.name,
                        last_protocol=step.protocol,
                        last_ok=values.get("ok"),
                        last_elapsed_s=values.get("elapsed_s"),
                    )
            except Exception:
                pass

    # ── BehaviorModel parameter tuning ──────────────────────────────────────

    # App type → BehaviorModel session type mapping
    _APP_TO_SESSION: Dict[str, str] = {
        "whatsapp_call":  "voip_rtp",
        "whatsapp_video": "voip_rtp",
        "signal_call":    "voip_rtp",
        "facetime":       "voip_rtp",
        "zoom_meeting":   "voip_rtp",
        "teams_meeting":  "voip_rtp",
        "discord":        "voip_rtp",
        "youtube_stream": "video_stream",
        "netflix_stream": "video_stream",
        "twitch_stream":  "video_stream",
        "spotify_stream": "web_browse",
        "web_browse":     "web_browse",
        "https_page":     "web_browse",
        "api_rest":       "api_call",
        "volte_call":     "voip_sip",
        "sip_call":       "voip_sip",
        "voip_g711":      "voip_sip",
        "voip_opus":      "voip_rtp",
        "iot_sensor":     "iot_sensor",
        "smart_home":     "iot_sensor",
        "iot_industrial": "iot_sensor",
        "tls_probe":      "tls_handshake",
        "tls_mutual":     "tls_handshake",
        "grpc_service":   "api_call",
        "http_download":  "file_transfer",
        "fps_game":       "file_transfer",
        "moba_game":      "file_transfer",
        "email_client":   "web_browse",
    }

    def _tune_from_model(self, steps: List[FlowStep],
                          app_type: str) -> List[FlowStep]:
        """
        Tune all step parameters using distributions learned from real PCAPs.

        Injects into step configs:
          media/rtp  : packets (from duration), ptime_ms, payload_size,
                       jitter_ms, loss_pct
          hls/dash   : segment_count, segment_gap_ms (from burst idle model)
          mqtt       : publish_count, interval derived from idle_mean_ms
          dns        : queries_per_session from dns_query_rate
          udp_raw    : payload_size from pkt_p50

        Falls back gracefully when fields are 0 (old model without deep features).
        """
        if not self._model:
            return steps

        session_type = self._APP_TO_SESSION.get(app_type)
        if not session_type:
            return steps

        avail = self._model.available_types()
        if session_type not in avail:
            return steps

        try:
            sample  = self._model.generate_session(session_type)
            profile = self._model._profiles.get(session_type)
            dur_s   = sample.get("duration_ms", 30000) / 1000.0
            n_pkts  = max(1, sample.get("packet_count", 50))
        except Exception:
            return steps

        for step in steps:
            proto = step.protocol.lower()

            # ── RTP / media streams ───────────────────────────────────────────
            if proto in ("media", "rtp"):
                # ptime: use learned modal IAT if available, else keep current
                if profile and profile.ptime_ms > 0:
                    ptime = profile.ptime_ms
                    step.config["ptime_ms"] = round(ptime, 1)
                else:
                    ptime = float(step.config.get("ptime_ms", 20.0))

                step.config["packets"] = max(10, int(dur_s * 1000 / max(1.0, ptime)))

                # payload size: learned P50 packet size
                if profile and profile.pkt_p50 > 0:
                    step.config["payload_size"] = max(
                        20, int(profile.pkt_p50))

                # jitter: learned RTP jitter (if present)
                if profile and profile.rtp_jitter_ms > 0:
                    step.config["jitter_ms"] = round(profile.rtp_jitter_ms, 2)

                # loss: learned retransmit/loss rate
                if profile and profile.rtp_loss_pct > 0:
                    step.config["loss_pct"] = round(profile.rtp_loss_pct, 4)
                elif profile and profile.retransmit_rate > 0:
                    step.config["loss_pct"] = round(
                        profile.retransmit_rate * 100, 4)

            # ── HLS / DASH adaptive streaming ────────────────────────────────
            elif proto in ("hls", "dash"):
                step.config["segment_count"] = max(2, int(dur_s / 6))
                # idle_mean_ms from burst model ≈ time between segment fetches
                if profile and profile.idle_mean_ms > 0:
                    step.config["segment_gap_ms"] = round(profile.idle_mean_ms, 0)

            # ── MQTT IoT publishes ────────────────────────────────────────────
            elif proto == "mqtt":
                if profile and profile.idle_mean_ms > 0:
                    # idle_mean_ms is the inter-publish interval
                    interval_s = profile.idle_mean_ms / 1000.0
                    step.config["publish_count"] = max(
                        5, min(int(dur_s / max(0.5, interval_s)), 200))
                else:
                    step.config["publish_count"] = max(5, min(n_pkts, 100))

            # ── DNS queries ───────────────────────────────────────────────────
            elif proto == "dns":
                if profile and profile.dns_query_rate > 0:
                    n_queries = max(1, int(dur_s * profile.dns_query_rate))
                    step.config["queries_per_session"] = n_queries

            # ── UDP game / telemetry blasts ───────────────────────────────────
            elif proto == "udp_raw":
                if "STUN" in step.name or "TURN" in step.name or "RTCP" in step.name:
                    pass   # don't touch signalling steps
                elif profile and profile.pkt_p50 > 0:
                    step.config["payload_size"] = max(
                        20, int(profile.pkt_p50))

        return steps


# ── CLI ───────────────────────────────────────────────────────────────────────

def _main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "AI Flow Planner\n\n"
            "Examples:\n"
            "  Plan only:    python -m engines.ml.flow_planner"
            " --query \"simulate WhatsApp call\"\n"
            "  Run:          python -m engines.ml.flow_planner"
            " --query \"YouTube 1080p\" --target-ip 10.0.0.1 --run\n"
            "  List apps:    python -m engines.ml.flow_planner --list-apps\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--query",     "-q", default="",
                        help="Natural language flow request")
    parser.add_argument("--target-ip", "-t", default="127.0.0.1",
                        help="Target IP address (default 127.0.0.1)")
    parser.add_argument("--run",       action="store_true",
                        help="Execute the flow (default: plan only)")
    parser.add_argument("--model",     default="",
                        help="Path to trained BehaviorModel JSON")
    parser.add_argument("--list-apps", action="store_true",
                        help="List all available application types and exit")
    parser.add_argument("--duration",  type=float, default=0.0,
                        help="Override call/stream duration in seconds")
    args = parser.parse_args()

    planner = FlowPlanner(model_path=args.model or None)

    if args.list_apps:
        print(planner.list_apps())
        sys.exit(0)

    if not args.query:
        parser.print_help()
        sys.exit(0)

    overrides = {}
    if args.duration:
        overrides["duration_s"] = args.duration

    plan = planner.plan(args.query, target_ip=args.target_ip, **overrides)
    print(plan)

    if args.run:
        results = planner.execute(plan, verbose=True)
        sys.exit(0 if results["overall_pass"] else 1)
    else:
        print("  (Use --run to execute the flow)")
        print()
        print("  Step configs:")
        for step in plan.steps:
            print("    %s:" % step.name)
            for k, v in step.config.items():
                if not k.startswith("_"):
                    print("      %-22s %s" % (k, v))
            print()


if __name__ == "__main__":
    _main()
