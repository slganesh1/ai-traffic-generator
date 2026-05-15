"""
Per-application payload profiles.

Each profile captures the protocol-level fingerprints that distinguish WhatsApp
from Zoom, Netflix from Spotify, VoLTE from gaming traffic:

  - HTTP User-Agent strings and custom headers
  - TLS ALPN / JA3 profile selection
  - DNS domain pools queried by that app
  - RTP codec configuration (codec, ptime, bitrate, payload size)
  - SIP User-Agent and P-header set
  - MQTT topic pools and payload size ranges
  - gRPC service / method paths
  - Representative packet size distributions

Usage
-----
    from engines.app_profiles import get_app_profile, list_profiles

    p = get_app_profile("zoom")
    ua   = p.pick_user_agent()
    hdrs = p.http_headers()
    rtp_cfg = p.rtp_audio_config()
    mqtt_payload = p.mqtt_payload(topic="factory/line1/temp")
    grpc_frame   = p.grpc_message()
"""

from __future__ import annotations

import json
import os
import random
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ══════════════════════════════════════════════════════════════════════════════
# Data model
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class AppPayloadProfile:
    """All payload-level fingerprints for a specific application."""

    name: str

    # ── HTTP / HTTPS ─────────────────────────────────────────────────────────
    user_agents: List[str] = field(default_factory=list)
    http_version: str = "2"                  # "1.1" | "2" | "3"
    default_headers: Dict[str, str] = field(default_factory=dict)
    endpoints: List[str] = field(default_factory=list)
    host_domains: List[str] = field(default_factory=list)
    auth_header_style: str = "bearer"        # "bearer"|"basic"|"none"|"custom"

    # ── TLS ──────────────────────────────────────────────────────────────────
    ja3_profile: str = "chrome_124"
    alpn: List[str] = field(default_factory=lambda: ["h2", "http/1.1"])

    # ── DNS ──────────────────────────────────────────────────────────────────
    dns_domains: List[str] = field(default_factory=list)
    # Weights for query type selection (must sum to 1.0 conceptually)
    dns_query_mix: Dict[str, float] = field(
        default_factory=lambda: {"A": 0.7, "AAAA": 0.3}
    )

    # ── RTP audio ────────────────────────────────────────────────────────────
    audio_codec: Optional[str] = None        # "opus"|"amr_nb"|"amr_wb"|"g711"|None
    audio_ptime_ms: int = 20
    audio_bitrate_kbps: Tuple[int, int] = (16, 32)
    audio_sample_rate_hz: int = 48000

    # ── RTP video ────────────────────────────────────────────────────────────
    video_codec: Optional[str] = None        # "h264"|"vp8"|"vp9"|None
    video_fps: int = 30
    video_bitrate_kbps: Tuple[int, int] = (500, 3000)
    video_resolution: str = "720p"           # "240p"|"360p"|"480p"|"720p"|"1080p"

    # ── SIP / SDP ────────────────────────────────────────────────────────────
    sip_user_agent: Optional[str] = None
    sip_p_headers: Dict[str, str] = field(default_factory=dict)
    sdp_audio_codecs: List[str] = field(default_factory=list)
    sdp_video_codecs: List[str] = field(default_factory=list)

    # ── MQTT ─────────────────────────────────────────────────────────────────
    mqtt_client_id_prefix: str = "device"
    mqtt_topics: List[str] = field(default_factory=list)
    mqtt_payload_bytes: Tuple[int, int] = (20, 200)
    mqtt_publish_interval_s: Tuple[float, float] = (5.0, 30.0)
    mqtt_qos: int = 1
    mqtt_retain: bool = False

    # ── gRPC ─────────────────────────────────────────────────────────────────
    grpc_service: Optional[str] = None
    grpc_methods: List[str] = field(default_factory=list)
    grpc_request_bytes: Tuple[int, int] = (20, 256)

    # ── Packet size distribution ─────────────────────────────────────────────
    typical_packet_sizes: List[int] = field(
        default_factory=lambda: [64, 128, 512, 1400]
    )
    burst_pattern: bool = False              # True = bursty, False ≈ CBR

    # ── Convenience methods ──────────────────────────────────────────────────

    def pick_user_agent(self) -> str:
        """Return a random User-Agent from this app's pool."""
        if not self.user_agents:
            return "traffic-gen/1.0"
        return random.choice(self.user_agents)

    def pick_endpoint(self) -> str:
        """Return a random endpoint path, substituting template variables."""
        if not self.endpoints:
            return "/"
        path = random.choice(self.endpoints)
        return _expand_path(path)

    def pick_dns_domain(self) -> str:
        """Return a random DNS domain from this app's pool."""
        if not self.dns_domains:
            return "example.com"
        return random.choice(self.dns_domains)

    def pick_mqtt_topic(self) -> str:
        """Return a random MQTT topic with substituted placeholders."""
        if not self.mqtt_topics:
            return "sensors/telemetry"
        topic = random.choice(self.mqtt_topics)
        return _expand_path(topic)

    def http_headers(self, host: str = "") -> Dict[str, str]:
        """Build HTTP request headers for this application."""
        hdrs: Dict[str, str] = {}
        if host:
            hdrs["Host"] = host
        if self.user_agents:
            hdrs["User-Agent"] = self.pick_user_agent()
        hdrs.update(self.default_headers)
        return hdrs

    def rtp_audio_config(self) -> dict:
        """Return rtp step config dict for audio (empty if no audio codec)."""
        if not self.audio_codec:
            return {}
        return {
            "codec":        self.audio_codec,
            "ptime_ms":     self.audio_ptime_ms,
            "payload_size": _rtp_audio_payload_size(
                self.audio_codec, self.audio_ptime_ms
            ),
            "bitrate_kbps": random.randint(*self.audio_bitrate_kbps),
        }

    def rtp_video_config(self) -> dict:
        """Return rtp step config dict for video (empty if no video codec)."""
        if not self.video_codec:
            return {}
        return {
            "codec":        self.video_codec,
            "fps":          self.video_fps,
            "resolution":   self.video_resolution,
            "bitrate_kbps": random.randint(*self.video_bitrate_kbps),
        }

    def mqtt_payload(self, topic: str = "") -> bytes:
        """Return a realistic MQTT payload for the given topic."""
        return _mqtt_payload_for_topic(topic, self.mqtt_payload_bytes)

    def grpc_message(self) -> bytes:
        """Return a gRPC length-prefixed message with synthetic protobuf body."""
        lo, hi = self.grpc_request_bytes
        payload = _synthetic_protobuf(random.randint(lo, hi))
        return struct.pack(">BI", 0, len(payload)) + payload

    def dns_step_config(self, n_queries: int = 2) -> dict:
        """Build a DNS step config with app-specific domain pool.

        Uses the 'domains' key consumed by _run_dns_ue in stateful_engine.
        """
        pool = random.sample(
            self.dns_domains,
            min(n_queries, len(self.dns_domains))
        ) if self.dns_domains else []
        return {
            "port":                53,
            "queries_per_session": n_queries,
            "domains":             pool,        # consumed by _run_dns_ue
        }


# ══════════════════════════════════════════════════════════════════════════════
# Internal helpers
# ══════════════════════════════════════════════════════════════════════════════

_PATH_VARS = {
    "{id}":         lambda: os.urandom(6).hex(),
    "{chat_id}":    lambda: os.urandom(6).hex(),
    "{group_id}":   lambda: os.urandom(6).hex(),
    "{meetingId}":  lambda: str(random.randint(10000000, 99999999)),
    "{accountId}":  lambda: os.urandom(5).hex(),
    "{channelId}":  lambda: str(random.randint(100000000000000000,
                                                999999999999999999)),
    "{guildId}":    lambda: str(random.randint(100000000000000000,
                                                999999999999999999)),
    "{userId}":     lambda: os.urandom(6).hex(),
    "{teamId}":     lambda: os.urandom(6).hex(),
    "{callId}":     lambda: os.urandom(8).hex(),
    "{tenantId}":   lambda: f"{os.urandom(4).hex()}-{os.urandom(2).hex()}"
                            f"-{os.urandom(2).hex()}-{os.urandom(2).hex()}"
                            f"-{os.urandom(6).hex()}",
    "{webinarId}":  lambda: str(random.randint(10000000, 99999999)),
    "{esn}":        lambda: "NFANDROID2-PRV-" + os.urandom(6).hex().upper(),
    "{n}":          lambda: str(random.randint(0, 999)),
    "{file_id}":    lambda: os.urandom(10).hex(),
    "{zone}":       lambda: str(random.randint(1, 16)),
    "{device}":     lambda: "dev-" + os.urandom(4).hex(),
}


def _expand_path(path: str) -> str:
    for placeholder, fn in _PATH_VARS.items():
        if placeholder in path:
            path = path.replace(placeholder, fn(), 1)
    return path


def _rtp_audio_payload_size(codec: str, ptime_ms: int) -> int:
    """Typical RTP audio payload size in bytes for given codec + ptime."""
    frames = max(1, ptime_ms // 20)
    table = {
        "amr_nb":  20 * frames,     # AMR-NB 12.2 kbps → 244 bits/20ms ≈ 32B incl. header
        "amr_wb":  61 * frames,     # AMR-WB 23.85 kbps → 477 bits/20ms ≈ 61B
        "g711":    8 * ptime_ms,    # G.711 64 kbps → 8 bytes/ms
        "opus":    random.randint(40, 80) * frames,
    }
    return table.get(codec.lower(), 160)


def _synthetic_protobuf(target_bytes: int) -> bytes:
    """
    Build a blob that follows protobuf wire-encoding structure.
    Field tags use (field_number << 3 | wire_type) varint encoding.
    """
    buf = bytearray()
    field_num = 1
    while len(buf) < target_bytes:
        wire_type = random.choice([0, 2])   # 0=varint, 2=length-delimited
        tag = (field_num << 3) | wire_type
        # encode tag as varint
        v = tag
        while v > 0x7F:
            buf.append((v & 0x7F) | 0x80)
            v >>= 7
        buf.append(v & 0x7F)

        if wire_type == 0:
            val = random.randint(0, 1 << 20)
            v = val
            while v > 0x7F:
                buf.append((v & 0x7F) | 0x80)
                v >>= 7
            buf.append(v & 0x7F)
        else:
            remaining = target_bytes - len(buf) - 2
            chunk_len = max(1, min(random.randint(4, 32), remaining))
            buf.append(chunk_len)
            buf.extend(os.urandom(chunk_len))
        field_num += 1
    return bytes(buf[:target_bytes])


def _mqtt_payload_for_topic(topic: str, size_range: Tuple[int, int]) -> bytes:
    """Return a realistic MQTT PUBLISH payload matched to the topic semantics."""
    lo, hi = size_range
    target = random.randint(lo, hi)
    t = topic.lower()

    if any(kw in t for kw in ("temperature", "temp", "humidity", "pressure")):
        sensor = t.split("/")[-1]
        obj = {sensor: round(random.uniform(15.0, 40.0), 2),
               "ts": int(time.time()), "id": os.urandom(4).hex()}
        return json.dumps(obj, separators=(",", ":")).encode()

    if any(kw in t for kw in ("status", "heartbeat", "state", "power")):
        obj = {"status": random.choice(["online", "idle", "active", "off"]),
               "uptime": random.randint(0, 864000), "ts": int(time.time())}
        return json.dumps(obj, separators=(",", ":")).encode()

    if any(kw in t for kw in ("motion", "door", "alarm", "alert", "event")):
        obj = {"event": random.choice(["detected", "cleared"]),
               "zone": random.randint(1, 8), "ts": int(time.time())}
        return json.dumps(obj, separators=(",", ":")).encode()

    if any(kw in t for kw in ("speed", "flow", "current", "voltage", "vibration")):
        # Industrial numeric telemetry — compact binary-like JSON
        obj = {"v": round(random.uniform(0.0, 1000.0), 3),
               "unit": random.choice(["rpm", "A", "V", "l/min", "mm/s"]),
               "ts": int(time.time())}
        return json.dumps(obj, separators=(",", ":")).encode()

    # Generic / binary payload
    return os.urandom(target)


# ══════════════════════════════════════════════════════════════════════════════
# Application profile registry
# ══════════════════════════════════════════════════════════════════════════════

_PROFILES: Dict[str, AppPayloadProfile] = {}


def _reg(p: AppPayloadProfile) -> AppPayloadProfile:
    _PROFILES[p.name] = p
    return p


# ── WhatsApp ──────────────────────────────────────────────────────────────────

WHATSAPP = _reg(AppPayloadProfile(
    name="whatsapp",
    user_agents=[
        "WhatsApp/2.24.6.75 A",
        "WhatsApp/24.6.75 iOS/17.4.1",
        "WhatsApp/2.24.5.16 A",
        "WhatsApp/24.5.16 iOS/17.3.1",
        "WhatsApp/2.24.8.12 A",
    ],
    http_version="2",
    default_headers={
        "Content-Type":        "application/json",
        "Accept":              "application/vnd.whatsapp+json",
        "X-WA-Client-Version": "2.24.6.75",
        "X-WA-Platform":       "android",
    },
    endpoints=[
        "/v1/contacts",
        "/v1/messages",
        "/v1/presence",
        "/v1/settings/profile",
        "/v1/media/upload",
        "/v1/chats/{chat_id}/messages",
        "/v1/groups/{group_id}",
        "/v1/status",
        "/v1/push/register",
        "/v1/auth/two_step",
        "/v1/chats",
    ],
    host_domains=["v.whatsapp.net", "web.whatsapp.com"],
    auth_header_style="custom",
    ja3_profile="chrome_124",
    alpn=["h2"],
    dns_domains=[
        "v.whatsapp.net",
        "media.whatsapp.net",
        "mmg.whatsapp.net",
        "web.whatsapp.com",
        "static.whatsapp.net",
        "pps.whatsapp.net",
        "e2.whatsapp.net",
    ],
    dns_query_mix={"A": 0.6, "AAAA": 0.4},
    audio_codec="opus",
    audio_ptime_ms=60,               # WhatsApp uses 60 ms Opus frames
    audio_bitrate_kbps=(16, 32),
    audio_sample_rate_hz=16000,
    video_codec="h264",
    video_fps=15,
    video_bitrate_kbps=(200, 800),
    video_resolution="360p",
    sip_user_agent="WhatsApp/2.24.6.75",
    sdp_audio_codecs=["opus/16000", "PCMU/8000"],
    sdp_video_codecs=["H264/90000"],
    typical_packet_sizes=[120, 200, 400, 800, 1200],
    burst_pattern=False,
))

# ── Zoom ──────────────────────────────────────────────────────────────────────

ZOOM = _reg(AppPayloadProfile(
    name="zoom",
    user_agents=[
        "ZoomWebClient/5.17.1.3127 (Windows; x86_64)",
        "Zoom/5.17.0.17485 (Mac OS X; x86_64)",
        "Zoom/5.17.1.3127 (Linux; x86_64)",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) ZoomWebClient/5.17.1 Chrome/118.0.5993.159 "
        "Safari/537.36",
    ],
    http_version="2",
    default_headers={
        "Content-Type":   "application/json",
        "Accept":         "application/json",
        "X-Zoom-Version": "5.17.1.3127",
    },
    endpoints=[
        "/v2/meetings",
        "/v2/users/me",
        "/v1/videosdk/join",
        "/v1/phone/sessions",
        "/v2/meetings/{meetingId}/participants",
        "/v2/recordings",
        "/v2/accounts/{accountId}/settings",
        "/v2/report/meetings/{meetingId}",
    ],
    host_domains=["zoom.us", "api.zoom.us"],
    auth_header_style="bearer",
    ja3_profile="chrome_124",
    alpn=["h2", "http/1.1"],
    dns_domains=[
        "zoom.us",
        "api.zoom.us",
        "wmx.zoom.us",
        "cwc.zoom.us",
        "acs.zoom.us",
        "zoomgov.com",
        "stun.zoom.us",
        "us04web.zoom.us",
    ],
    dns_query_mix={"A": 0.65, "AAAA": 0.35},
    audio_codec="opus",
    audio_ptime_ms=20,
    audio_bitrate_kbps=(32, 48),
    audio_sample_rate_hz=48000,
    video_codec="h264",
    video_fps=30,
    video_bitrate_kbps=(600, 3000),
    video_resolution="720p",
    sip_user_agent="Zoom/5.17.1 SIP",
    sdp_audio_codecs=["opus/48000/2", "PCMU/8000", "PCMA/8000"],
    sdp_video_codecs=["H264/90000", "VP8/90000", "VP9/90000"],
    typical_packet_sizes=[200, 300, 1000, 1200, 1400],
    burst_pattern=True,
))

# ── YouTube ───────────────────────────────────────────────────────────────────

YOUTUBE = _reg(AppPayloadProfile(
    name="youtube",
    user_agents=[
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "com.google.ios.youtube/19.12.2 (iPhone; iOS 17.3.1; Scale/3.00)",
        "com.google.android.youtube/19.12.34 (Linux; U; Android 14; Pixel 8) gzip",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    ],
    http_version="3",                # YouTube serves video over QUIC/H3
    default_headers={
        "Accept":                    "application/json, text/plain, */*",
        "X-Youtube-Client-Name":     "1",
        "X-Youtube-Client-Version":  "2.20240501.03.00",
        "X-Goog-AuthUser":           "0",
    },
    endpoints=[
        "/watch",
        "/videoplayback",
        "/youtubei/v1/player",
        "/youtubei/v1/browse",
        "/youtubei/v1/search",
        "/api/stats/watchtime",
        "/api/stats/qoe",
        "/videoplayback/seg{n}.m4s",
        "/videoplayback/init.mp4",
    ],
    host_domains=["www.youtube.com", "rr1.sn-googlevideo.com"],
    auth_header_style="bearer",
    ja3_profile="chrome_124",
    alpn=["h3", "h2"],
    dns_domains=[
        "www.youtube.com",
        "youtu.be",
        "rr1.sn-p5qlsnr6.googlevideo.com",
        "rr2.sn-p5qlsnr7.googlevideo.com",
        "i.ytimg.com",
        "yt3.ggpht.com",
        "static.doubleclick.net",
        "yt-s3.googlevideo.com",
    ],
    dns_query_mix={"A": 0.55, "AAAA": 0.45},
    audio_codec=None,
    video_codec=None,                # ABR segment sizes vary by resolution
    typical_packet_sizes=[64, 1400, 4096, 65536, 204800, 2097152],
    burst_pattern=True,
))

# ── Netflix ───────────────────────────────────────────────────────────────────

NETFLIX = _reg(AppPayloadProfile(
    name="netflix",
    user_agents=[
        "Netflix/8.116.0 CFNetwork/1494.0.7 Darwin/23.4.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 NF/6.0.0.2",
        "Netflix/8.116.0 (iOS; iPhone12,1)",
        "com.netflix.ninja/8.116.0 (Linux; U; Android 14; Pixel 8)",
    ],
    http_version="2",
    default_headers={
        "Accept":               "application/json, text/plain, */*",
        "X-Netflix-Request-Id": "placeholder",
        "X-Netflix-UI-Version": "6.0.0",
    },
    endpoints=[
        "/api/shakti/mre/bootstrap",
        "/api/shakti/mre/browse",
        "/api/shakti/mre/title",
        "/msl/1/{esn}/cadmium/manifest",
        "/msl/1/{esn}/cadmium/license",
        "/api/shakti/mre/viewingactivity",
        "/api/shakti/mre/search",
        "/api/shakti/mre/queue",
        "/nq/website/mbrcg/v2/ranker",
    ],
    host_domains=["www.netflix.com", "nflxvideo.net", "assets.nflxext.com"],
    auth_header_style="custom",
    ja3_profile="chrome_124",
    alpn=["h2", "http/1.1"],
    dns_domains=[
        "www.netflix.com",
        "api.netflix.com",
        "nflxvideo.net",
        "assets.nflxext.com",
        "ichnaea.netflix.com",
        "playback.ftl.netflix.com",
        "cdn.nflximg.net",
    ],
    dns_query_mix={"A": 0.6, "AAAA": 0.4},
    audio_codec=None,
    video_codec=None,                # MSL-encrypted DASH segments
    typical_packet_sizes=[256, 1400, 4096, 32768, 3145728],
    burst_pattern=True,
))

# ── Spotify ───────────────────────────────────────────────────────────────────

SPOTIFY = _reg(AppPayloadProfile(
    name="spotify",
    user_agents=[
        "Spotify/8.7.78.359 iOS/17.3.1 (iPhone12,1)",
        "Spotify/8.7.78.359 Android/14 (Pixel 8)",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Spotify/1.2.30.1135 Chrome/116.0.0.0 "
        "Safari/537.36",
        "Spotify/1.2.30.1135 Win32/NT 10.0.19045 WD",
    ],
    http_version="2",
    default_headers={
        "Accept":          "application/json",
        "Accept-Language": "en",
        "X-Spotify-Appid": "spotify",
    },
    endpoints=[
        "/v1/me",
        "/v1/tracks/{id}",
        "/v1/albums/{id}",
        "/v1/playlists/{id}",
        "/v1/recommendations",
        "/stream/{file_id}",
        "/v1/audio-features/{id}",
        "/v1/search",
        "/v1/me/player",
        "/v1/me/player/play",
        "/v1/me/tracks",
    ],
    host_domains=["api.spotify.com", "audio-fa.scdn.co"],
    auth_header_style="bearer",
    ja3_profile="chrome_124",
    alpn=["h2"],
    dns_domains=[
        "api.spotify.com",
        "spclient.wg.spotify.com",
        "audio-fa.scdn.co",
        "audio4-fa.scdn.co",
        "apresolve.spotify.com",
        "gae2-dealer.spotify.com",
        "push.spotify.com",
    ],
    dns_query_mix={"A": 0.7, "AAAA": 0.3},
    audio_codec=None,                # Ogg Vorbis/AAC delivered over HTTPS
    typical_packet_sizes=[200, 800, 1400, 8192, 16384],
    burst_pattern=False,
))

# ── Microsoft Teams ───────────────────────────────────────────────────────────

TEAMS = _reg(AppPayloadProfile(
    name="teams",
    user_agents=[
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Teams/1.6.00.36474 Chrome/118.0.5993.159 "
        "Electron/27.3.11 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Teams/1.6.00.36474 Chrome/118.0.5993.159 "
        "Electron/27.3.11 Safari/537.36",
    ],
    http_version="2",
    default_headers={
        "Accept":             "application/json, text/plain, */*",
        "X-MS-ClientVersion": "27/1.6.00.36474",
    },
    endpoints=[
        "/v1/users/{userId}/conversations",
        "/v1/chats/{chat_id}/messages",
        "/v2beta1/teams/{teamId}/channels",
        "/v1/me/presence",
        "/beta/communications/calls",
        "/v1/tenants/{tenantId}/serviceDiscovery",
        "/v1/calling/{callId}/participants",
    ],
    host_domains=["teams.microsoft.com", "api.spaces.skype.com"],
    auth_header_style="bearer",
    ja3_profile="edge_124",
    alpn=["h2", "http/1.1"],
    dns_domains=[
        "teams.microsoft.com",
        "api.spaces.skype.com",
        "trouter.teams.microsoft.com",
        "stun.relay.teams.microsoft.com",
        "turn.relay.teams.microsoft.com",
        "config.teams.microsoft.com",
        "presence.teams.microsoft.com",
        "ic3.teams.microsoft.com",
    ],
    dns_query_mix={"A": 0.55, "AAAA": 0.45},
    audio_codec="opus",
    audio_ptime_ms=20,
    audio_bitrate_kbps=(24, 48),
    audio_sample_rate_hz=48000,
    video_codec="h264",
    video_fps=30,
    video_bitrate_kbps=(500, 2500),
    video_resolution="720p",
    sip_user_agent="Microsoft-SkypeForBusiness/15.0.4420.1017",
    sdp_audio_codecs=["opus/48000/2", "SILK/16000", "SILK/8000"],
    sdp_video_codecs=["H264/90000", "VP8/90000"],
    typical_packet_sizes=[200, 400, 1000, 1400],
    burst_pattern=True,
))

# ── Discord ───────────────────────────────────────────────────────────────────

DISCORD = _reg(AppPayloadProfile(
    name="discord",
    user_agents=[
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) discord/0.0.291 Chrome/116.0.5845.228 "
        "Electron/27.3.10 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 "
        "(KHTML, like Gecko) discord/0.0.291 Chrome/116.0.5845.228 "
        "Electron/27.3.10 Safari/537.36",
        "DiscordBot (https://discord.com, 10)",
    ],
    http_version="2",
    default_headers={
        "Accept":             "application/json",
        "X-Discord-Locale":   "en-US",
        # base64({"os":"Windows","browser":"Discord"})
        "X-Super-Properties": "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiRGlzY29yZCJ9",
    },
    endpoints=[
        "/api/v10/gateway",
        "/api/v10/gateway/bot",
        "/api/v10/channels/{channelId}/messages",
        "/api/v10/guilds/{guildId}",
        "/api/v10/users/@me",
        "/api/v10/users/@me/guilds",
        "/api/v10/channels/{channelId}/typing",
        "/api/v10/voice/regions",
        "/api/v10/auth/login",
    ],
    host_domains=["discord.com", "cdn.discordapp.com"],
    auth_header_style="custom",
    ja3_profile="chrome_124",
    alpn=["h2"],
    dns_domains=[
        "discord.com",
        "gateway.discord.gg",
        "cdn.discordapp.com",
        "media.discordapp.net",
        "discordapp.com",
        "client-analytics.discord.com",
    ],
    dns_query_mix={"A": 0.65, "AAAA": 0.35},
    audio_codec="opus",
    audio_ptime_ms=20,
    audio_bitrate_kbps=(64, 128),    # Discord uses higher Opus bitrates
    audio_sample_rate_hz=48000,
    video_codec="h264",
    video_fps=30,
    video_bitrate_kbps=(500, 2500),
    video_resolution="720p",
    sdp_audio_codecs=["opus/48000/2"],
    sdp_video_codecs=["H264/90000", "VP8/90000"],
    typical_packet_sizes=[150, 300, 800, 1400],
    burst_pattern=False,
))

# ── VoLTE (3GPP IMS) ─────────────────────────────────────────────────────────

VOLTE = _reg(AppPayloadProfile(
    name="volte",
    user_agents=[
        "3GPP-gm/Release-14",
        "Android/14.0 Samsung/SM-S918B",
        "iOS/17.4.1 Apple/iPhone16,1",
    ],
    http_version="1.1",
    default_headers={"Content-Type": "application/sdp"},
    endpoints=[],
    host_domains=[],
    auth_header_style="none",
    ja3_profile="python_requests",
    alpn=["sip"],
    dns_domains=[
        "pcscf.ims.mnc001.mcc310.3gppnetwork.org",
        "scscf.ims.mnc001.mcc310.3gppnetwork.org",
        "ims.mnc001.mcc310.3gppnetwork.org",
    ],
    dns_query_mix={"A": 0.5, "AAAA": 0.5},
    audio_codec="amr_wb",
    audio_ptime_ms=20,
    audio_bitrate_kbps=(12, 24),     # AMR-WB 12.65–23.85 kbps
    audio_sample_rate_hz=16000,
    video_codec=None,
    sip_user_agent="3GPP-gm/Release-14",
    sip_p_headers={
        "P-Access-Network-Info": "3GPP-NR; utran-cell-id-3gpp=310012XXXXXXXX",
        "P-Preferred-Identity":  "tel:+15551234567",
        "P-Visited-Network-ID":  "mnc001.mcc310.3gppnetwork.org",
    },
    sdp_audio_codecs=["AMR-WB/16000", "AMR/8000", "telephone-event/8000"],
    sdp_video_codecs=[],
    typical_packet_sizes=[61, 122, 40, 80],  # AMR-WB payload sizes at 20/40 ms
    burst_pattern=False,
))

# ── IoT Smart Home (Tuya / HomeAssistant / Zigbee2MQTT style) ────────────────

IOT_SMART_HOME = _reg(AppPayloadProfile(
    name="iot_smart_home",
    user_agents=[],
    http_version="1.1",
    default_headers={},
    endpoints=[],
    host_domains=[],
    auth_header_style="none",
    ja3_profile="python_requests",
    alpn=[],
    dns_domains=[
        "mqtt.example.com",
        "broker.hivemq.com",
        "home.local",
        "homeassistant.local",
    ],
    dns_query_mix={"A": 1.0},
    mqtt_client_id_prefix="home",
    mqtt_topics=[
        "home/bedroom/temperature",
        "home/bedroom/humidity",
        "home/livingroom/temperature",
        "home/livingroom/motion",
        "home/kitchen/humidity",
        "home/garage/door",
        "home/front_door/motion",
        "home/lights/livingroom/state",
        "home/thermostat/setpoint",
        "homeassistant/sensor/{device}/state",
        "zigbee2mqtt/{device}/state",
        "stat/{device}/POWER",
        "tele/{device}/SENSOR",
    ],
    mqtt_payload_bytes=(20, 80),
    mqtt_publish_interval_s=(30.0, 120.0),
    mqtt_qos=0,
    mqtt_retain=True,
    typical_packet_sizes=[20, 40, 60, 80, 120],
    burst_pattern=False,
))

# ── IoT Industrial / SCADA ────────────────────────────────────────────────────

IOT_INDUSTRIAL = _reg(AppPayloadProfile(
    name="iot_industrial",
    user_agents=[],
    http_version="1.1",
    default_headers={},
    endpoints=[],
    host_domains=[],
    auth_header_style="none",
    ja3_profile="python_requests",
    alpn=[],
    dns_domains=[
        "scada.factory.local",
        "mqtt.industrial.example.com",
        "broker.factory.local",
    ],
    dns_query_mix={"A": 1.0},
    mqtt_client_id_prefix="plc",
    mqtt_topics=[
        "factory/line1/conveyor/speed",
        "factory/line1/motor/current",
        "factory/line2/press/pressure",
        "plant/reactor/temperature",
        "plant/reactor/pressure",
        "plant/pump1/flow_rate",
        "plant/valve{n}/position",
        "scada/alarms/{zone}",
        "scada/heartbeat",
        "sensors/vibration/bearing{n}",
        "sensors/current/motor{n}",
    ],
    mqtt_payload_bytes=(12, 100),
    mqtt_publish_interval_s=(1.0, 5.0),
    mqtt_qos=1,
    mqtt_retain=False,
    typical_packet_sizes=[12, 24, 50, 100],
    burst_pattern=False,
))

# ── Gaming FPS (Valorant / CS2 / Overwatch style) ─────────────────────────────

GAMING_FPS = _reg(AppPayloadProfile(
    name="gaming_fps",
    user_agents=[
        "RiotGamesAPI/2.0 (Windows NT 10.0; Win64; x64)",
        "Riot Client/v85.0.2.3-11-public (rso-auth)",
        "CS2/1.1.0.0 (Windows NT 10.0; Win64; x64)",
    ],
    http_version="1.1",
    default_headers={
        "Accept":       "application/json",
        "X-Riot-Token": "RGAPI-placeholder",
    },
    endpoints=[
        "/lol-summoner/v1/current-summoner",
        "/lol-lobby/v2/lobby",
        "/valorant/v1/content",
        "/riot/v1/account/me",
        "/social/v1/friends",
        "/store/v1/offers",
    ],
    host_domains=["na.api.riotgames.com"],
    auth_header_style="custom",
    ja3_profile="chrome_124",
    alpn=["h2"],
    dns_domains=[
        "na1.api.riotgames.com",
        "valorant.playvalorant.com",
        "auth.riotgames.com",
        "playerpreferences.riotgames.com",
        "cs2.valve.net",
        "api.steampowered.com",
        "steamcommunity.com",
        "gamesessionrelay.valve.net",
    ],
    dns_query_mix={"A": 0.8, "AAAA": 0.2},
    # Game state UDP packets: 64–200 B at 60–128 Hz
    typical_packet_sizes=[50, 80, 120, 160, 200],
    burst_pattern=True,             # burst on shooting/action events
))

# ── Gaming MOBA (LoL / Dota 2 style) ─────────────────────────────────────────

GAMING_MOBA = _reg(AppPayloadProfile(
    name="gaming_moba",
    user_agents=[
        "LeagueOfLegendsClient/14.8.1 (Windows NT 10.0; Win64; x64)",
        "Dota 2/7.35c (Windows NT 10.0; Win64; x64)",
    ],
    http_version="1.1",
    default_headers={"Accept": "application/json"},
    endpoints=[
        "/lol-summoner/v1/current-summoner",
        "/lol-champ-select/v1/session",
        "/lol-game-data/assets/v1/champions/{id}.json",
        "/lol-matchmaking/v1/search",
        "/dota2/v1/match/{id}",
    ],
    host_domains=["na1.api.riotgames.com"],
    auth_header_style="bearer",
    ja3_profile="chrome_124",
    alpn=["h2"],
    dns_domains=[
        "na1.api.riotgames.com",
        "leagueoflegends.com",
        "lol.secure.dyn.riotcdn.net",
        "steamgames.com",
        "steamcommunity.com",
        "steampowered.com",
    ],
    dns_query_mix={"A": 0.8, "AAAA": 0.2},
    # Game state TCP/UDP packets: 80–450 B at 20–30 Hz
    typical_packet_sizes=[80, 150, 280, 350, 450],
    burst_pattern=False,
))

# ── gRPC API ──────────────────────────────────────────────────────────────────

GRPC_API = _reg(AppPayloadProfile(
    name="grpc_api",
    user_agents=[
        "grpc-go/1.62.1",
        "grpc-java/1.62.2",
        "grpc-python/1.62.1",
        "grpc-node/1.10.9",
    ],
    http_version="2",
    default_headers={
        "Content-Type":         "application/grpc+proto",
        "grpc-encoding":        "identity",
        "grpc-accept-encoding": "identity,deflate,gzip",
        "te":                   "trailers",
    },
    endpoints=[
        "/helloworld.Greeter/SayHello",
        "/telemetry.MetricsService/RecordMetric",
        "/telemetry.MetricsService/StreamMetrics",
        "/inventory.InventoryService/GetItem",
        "/inventory.InventoryService/UpdateStock",
        "/auth.AuthService/ValidateToken",
        "/auth.AuthService/RefreshToken",
        "/notification.NotificationService/Send",
        "/geo.LocationService/GetNearby",
    ],
    host_domains=["grpc.example.com"],
    auth_header_style="bearer",
    ja3_profile="go_net_http",
    alpn=["h2"],
    dns_domains=["grpc.example.com", "api.example.com"],
    dns_query_mix={"A": 0.7, "AAAA": 0.3},
    grpc_service="telemetry.MetricsService",
    grpc_methods=[
        "/helloworld.Greeter/SayHello",
        "/telemetry.MetricsService/RecordMetric",
        "/inventory.InventoryService/GetItem",
        "/auth.AuthService/ValidateToken",
        "/geo.LocationService/GetNearby",
    ],
    grpc_request_bytes=(20, 256),
    typical_packet_sizes=[50, 100, 200, 512, 1024],
    burst_pattern=False,
))


# ══════════════════════════════════════════════════════════════════════════════
# Public API
# ══════════════════════════════════════════════════════════════════════════════

APP_PROFILES = _PROFILES


def get_app_profile(name: str) -> AppPayloadProfile:
    """Return the AppPayloadProfile for *name* (case-insensitive)."""
    p = _PROFILES.get(name.lower())
    if p is None:
        raise ValueError(
            f"Unknown app profile '{name}'. "
            f"Available: {sorted(_PROFILES.keys())}"
        )
    return p


def list_profiles() -> List[str]:
    """Return all registered application profile names."""
    return sorted(_PROFILES.keys())
