"""
User Behavior Model
===================

High-level user scenarios that chain multiple protocols together into
realistic end-to-end flows.

Every scenario follows the principle:

    User → App → Protocols → Packets

Pre-built scenarios
-------------------
  web_browse      DNS → HTTPS (main page) → DNS × N + HTTPS × N (subresources)
  youtube         DNS → HTTPS (manifest) → QUIC/H3 (video chunks) × N
  volte_call      SIP (REGISTER+INVITE+BYE) + RTP (AMR-NB voice stream)
  whatsapp_call   DNS → HTTPS (presence/push) → SIP + Opus RTP
  iot_sensor      MQTT (CONNECT + PUBLISH × N + DISCONNECT)
  mobile_attach   5G NAS (registration) → GTP (session) → DNS + HTTPS
  enterprise_app  DNS → HTTPS (login) → LDAP (auth) → HTTPS (API calls) × N
  file_download   DNS → HTTPS (HEAD) → HTTPS (GET range) × N
  email_fetch     DNS → HTTPS (IMAP/JMAP stub)
  video_call      SIP (INVITE) + RTP (H.264) bidirectional

Usage
-----
    from engines.user_behavior import run_user_scenario, SCENARIOS

    # Run 10 concurrent YouTube streaming users
    run_user_scenario("youtube", target_ip="8.8.8.8", ue_count=10)

    # List available scenarios
    print(list(SCENARIOS.keys()))
"""

from __future__ import annotations

import random
import threading
import time
from typing import Any, Dict, List, Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from engines.session_chain import (SessionChain, extract_cookie,
                                    extract_http_status, extract_dns_ip,
                                    make_dns_resolver)
from engines.payload_realism import pick_url_path
from engines.app_profiles import (
    get_app_profile,
    WHATSAPP, ZOOM, YOUTUBE, NETFLIX, SPOTIFY,
    TEAMS, DISCORD, VOLTE,
    IOT_SMART_HOME, IOT_INDUSTRIAL,
    GAMING_FPS, GAMING_MOBA, GRPC_API,
)


# ── Scenario builders ─────────────────────────────────────────────────────────

def _make_web_browse(target_ip: str, config: dict) -> SessionChain:
    """
    Typical web page load:
      1. DNS query for the domain (A + AAAA)
      2. HTTPS GET / (main HTML)
      3. DNS queries for 2–4 sub-resource domains (CDN, fonts, scripts)
      4. HTTPS GET for each sub-resource (parallel in reality, sequential here)
      5. Optional keep-alive additional page
    """
    n_resources = config.get("n_resources", random.randint(3, 6))
    think_ms    = config.get("think_ms", (200, 2000))

    chain = SessionChain("web_browse", target_ip,
                         base_config={"timeout": 5.0,
                                      "tls": True, "port": 443})
    # Primary DNS lookup — resolve target and forward IP to subsequent steps
    chain.step("dns",   config={"port": 53, "queries_per_session": 2},
               think_time_ms=(20, 80), label="DNS-Primary",
               context_fn=extract_dns_ip)

    # Main page — randomised web path
    chain.step("https", config={"port": 443,
                                "path": pick_url_path("web"),
                                "requests_per_session": 1,
                                "method": "GET"},
               think_time_ms=(30, 100), label="HTTPS-Main",
               context_fn=extract_http_status)

    # Sub-resource DNS + fetch (CDN assets, fonts, scripts)
    for i in range(n_resources):
        chain.step("dns", config={"port": 53, "queries_per_session": 1},
                   think_time_ms=(5, 20), label="DNS-CDN-%d" % (i + 1),
                   skip_on_error=True)
        chain.step("https", config={
                       "port": 443,
                       "path": pick_url_path("cdn"),
                       "method": "GET",
                   },
                   think_time_ms=(10, 50), label="HTTPS-Asset-%d" % (i + 1),
                   skip_on_error=True)

    # User reads the page (think time)
    chain.step("dns", config={"port": 53, "queries_per_session": 1},
               think_time_ms=think_ms, label="DNS-Interaction",
               skip_on_error=True)

    return chain


def _make_youtube(target_ip: str, config: dict) -> SessionChain:
    """
    YouTube-like video streaming:
      DNS (YouTube CDN domains) → HTTPS manifest → QUIC/H3 video chunks × N → analytics
    """
    n_chunks = config.get("n_chunks", random.randint(4, 10))
    p = YOUTUBE
    chain = SessionChain("youtube_stream", target_ip, base_config={"timeout": 8.0})

    chain.step("dns", config={**p.dns_step_config(3)},
               think_time_ms=(10, 50), label="DNS-YT")

    chain.step("https", config={
                   "port": 443, "path": "/youtubei/v1/player",
                   "method": "POST", "tls": True,
                   "requests_per_session": 1,
                   "user_agent": p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(50, 200), label="HTTPS-Manifest")

    # ABR video chunks: segment size grows with quality (360p→1080p range)
    segment_sizes = [204800, 512000, 1048576, 2097152]  # 200KB–2MB
    for i in range(n_chunks):
        seg_size = random.choice(segment_sizes)
        chain.step("http3", config={
                       "port": 443,
                       "path": "/videoplayback/seg%03d.m4s" % i,
                       "method": "GET",
                       "response_size_hint": seg_size,
                       "user_agent": p.pick_user_agent(),
                   },
                   think_time_ms=(1800, 2200),
                   label="QUIC-Chunk-%d" % (i + 1),
                   skip_on_error=True)

    chain.step("https", config={
                   "port": 443, "path": "/api/stats/watchtime",
                   "method": "POST", "tls": True,
                   "body": b'{"event":"heartbeat","pos":120,"cpn":"abcdef"}',
                   "user_agent": p.pick_user_agent(),
               },
               think_time_ms=(0, 100), label="HTTPS-Stats",
               skip_on_error=True)

    return chain


def _make_volte_call(target_ip: str, config: dict) -> SessionChain:
    """
    VoLTE call (3GPP IMS):
      DNS (P-CSCF) → SIP REGISTER → SIP INVITE → RTP AMR-WB stream → SIP BYE
    Uses 3GPP IMS P-headers and AMR-WB codec (HD voice, 16 kHz).
    """
    call_duration_s = config.get("call_duration_s", random.uniform(15, 120))
    p = VOLTE
    rtp_packets = max(10, int(call_duration_s / (p.audio_ptime_ms / 1000.0)))

    chain = SessionChain("volte_call", target_ip, base_config={"timeout": 5.0})

    chain.step("dns", config={**p.dns_step_config(2)},
               think_time_ms=(10, 50), label="DNS-PCSCF",
               context_fn=extract_dns_ip)

    chain.step("sip", config={
                   "domain":        config.get("domain", target_ip),
                   "call_duration": call_duration_s,
                   "skip_register": False,
                   "user_agent":    p.sip_user_agent,
                   "p_headers":     p.sip_p_headers,
                   "sdp_codecs":    p.sdp_audio_codecs,
               },
               think_time_ms=(0, 100), label="SIP-Dialog")

    rtp_cfg = p.rtp_audio_config()
    chain.step("rtp", config={
                   "port":      config.get("rtp_port", 20000),
                   "codec":     rtp_cfg.get("codec", "amr_wb"),
                   "ptime_ms":  rtp_cfg.get("ptime_ms", 20),
                   "packets":   rtp_packets,
                   "condition": config.get("rtp_condition", "good"),
                   "dtx":       True,
               },
               think_time_ms=(0, 50), label="RTP-AMR-WB",
               skip_on_error=True)

    return chain


def _make_iot_sensor(target_ip: str, config: dict) -> SessionChain:
    """
    IoT smart-home sensor: MQTT CONNECT → periodic PUBLISH × N → DISCONNECT.
    Uses realistic topic trees (home/bedroom/temperature, zigbee2mqtt/…, etc.)
    and small JSON payloads matching topic semantics.
    """
    n_publishes = config.get("n_publishes", random.randint(5, 20))
    p = IOT_SMART_HOME
    client_id = "%s-%04d" % (p.mqtt_client_id_prefix, random.randint(1000, 9999))
    topic = config.get("topic") or p.pick_mqtt_topic()

    chain = SessionChain("iot_sensor", target_ip, base_config={"timeout": 10.0})

    chain.step("dns", config={**p.dns_step_config(1)},
               think_time_ms=(10, 30), label="DNS-Broker",
               skip_on_error=True)

    chain.step("mqtt", config={
                   "port":         config.get("port", 1883),
                   "client_id":    client_id,
                   "topic":        topic,
                   "publishes":    n_publishes,
                   "qos":          config.get("qos", p.mqtt_qos),
                   "retain":       p.mqtt_retain,
                   "payload":      p.mqtt_payload(topic),
               },
               think_time_ms=(0, 100), label="MQTT-Session")

    return chain


def _make_mobile_attach(target_ip: str, config: dict) -> SessionChain:
    """
    5G mobile attach then data session:
      5G NAS (Registration + PDU Session) → GTP (session) → DNS → HTTPS
    """
    chain = SessionChain("mobile_attach", target_ip,
                         base_config={"timeout": 5.0})

    # 5G NAS registration
    chain.step("5g", config={
                   "mode":     "sim",
                   "scenario": "attach",
                   "ue_count": 1,
               },
               think_time_ms=(100, 300), label="5G-NAS")

    # GTP-C session setup
    chain.step("gtpv2", config={
                   "apn": config.get("apn", "internet"),
               },
               think_time_ms=(50, 150), label="GTP-Session",
               skip_on_error=True)

    # DNS over the PDN connection
    chain.step("dns", config={"port": 53, "queries_per_session": 3},
               think_time_ms=(20, 80), label="DNS-Data")

    # Data traffic
    chain.step("https", config={
                   "port":   443, "path": "/",
                   "tls":    True,
                   "method": "GET",
               },
               think_time_ms=(100, 500), label="HTTPS-Data",
               skip_on_error=True)

    return chain


def _make_enterprise_app(target_ip: str, config: dict) -> SessionChain:
    """
    Enterprise app:
      DNS → HTTPS (login) → LDAP (auth) → HTTPS (API calls) × N → HTTPS (logout)
    """
    n_api_calls = config.get("n_api_calls", random.randint(3, 8))
    chain = SessionChain("enterprise_app", target_ip,
                         base_config={"timeout": 5.0})

    chain.step("dns", config={"port": 53, "queries_per_session": 2},
               think_time_ms=(10, 50), label="DNS-App",
               context_fn=extract_dns_ip)

    chain.step("https", config={
                   "port": 443, "path": pick_url_path("web"),
                   "method": "POST", "tls": True,
                   "body": b'{"user":"testuser","pass":"test123"}',
               },
               think_time_ms=(300, 800), label="HTTPS-Login",
               context_fn=extract_cookie)

    chain.step("ldap", config={
                   "port": 389,
                   "base_dn": config.get("base_dn", "dc=example,dc=com"),
               },
               think_time_ms=(50, 200), label="LDAP-Auth",
               skip_on_error=True)

    for i in range(n_api_calls):
        chain.step("https", config={
                       "port": 443,
                       "path": pick_url_path("api"),
                       "method": random.choice(["GET", "GET", "GET", "POST"]),
                       "tls": True,
                   },
                   think_time_ms=(200, 1500), label="HTTPS-API-%d" % (i + 1),
                   skip_on_error=True)

    chain.step("https", config={
                   "port": 443, "path": pick_url_path("web"),
                   "method": "POST", "tls": True,
               },
               think_time_ms=(0, 100), label="HTTPS-Logout")

    return chain


def _make_file_download(target_ip: str, config: dict) -> SessionChain:
    """
    Progressive file download with range requests:
      DNS → HTTPS HEAD → HTTPS GET(range) × N chunks
    """
    n_chunks = config.get("n_chunks", random.randint(4, 12))
    chain = SessionChain("file_download", target_ip,
                         base_config={"timeout": 10.0, "tls": True, "port": 443})

    _media_path = config.get("file_path") or pick_url_path("media")
    chain.step("dns", config={"port": 53, "queries_per_session": 2},
               think_time_ms=(10, 50), label="DNS-CDN",
               context_fn=extract_dns_ip)

    chain.step("https", config={
                   "method": "HEAD",
                   "path":   _media_path,
               },
               think_time_ms=(50, 150), label="HTTPS-HEAD")

    for i in range(n_chunks):
        chain.step("https", config={
                       "method": "GET",
                       "path":   _media_path,
                       "extra_headers": {
                           "Range": "bytes=%d-%d" % (
                               i * 1_000_000, (i + 1) * 1_000_000 - 1)
                       },
                   },
                   think_time_ms=(10, 100), label="HTTPS-Range-%d" % (i + 1))

    return chain


def _make_whatsapp_call(target_ip: str, config: dict) -> SessionChain:
    """
    WhatsApp voice call:
      DNS (WhatsApp CDN domains) → HTTPS signaling (WhatsApp UA + custom headers)
      → RTP Opus 60 ms frames 16 kHz → HTTPS call-end beacon
    """
    call_duration_s = config.get("call_duration_s", random.uniform(10, 60))
    p = WHATSAPP
    rtp_cfg = p.rtp_audio_config()
    rtp_packets = max(10, int(call_duration_s / (p.audio_ptime_ms / 1000.0)))

    chain = SessionChain("whatsapp_call", target_ip, base_config={"timeout": 5.0})

    chain.step("dns", config={**p.dns_step_config(2)},
               think_time_ms=(10, 50), label="DNS-Signaling")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/v1/calls",
                   "method":        "POST",
                   "tls":           True,
                   "body":          b'{"type":"voice","codec":"opus","ptime":60}',
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(100, 300), label="HTTPS-CallSetup")

    chain.step("rtp", config={
                   "port":      config.get("rtp_port", 20002),
                   "codec":     rtp_cfg.get("codec", "opus"),
                   "ptime_ms":  rtp_cfg.get("ptime_ms", 60),
                   "packets":   rtp_packets,
                   "condition": config.get("rtp_condition", "good"),
               },
               think_time_ms=(0, 50), label="RTP-Opus-60ms",
               skip_on_error=True)

    chain.step("https", config={
                   "port":          443,
                   "path":          "/v1/calls/end",
                   "method":        "POST",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(0, 50), label="HTTPS-CallEnd")

    return chain


def _make_video_call(target_ip: str, config: dict) -> SessionChain:
    """
    Video call (WebRTC-like):
      DNS → HTTPS (TURN/STUN setup) → SIP (INVITE+SDP) → RTP(H.264) + RTP(Opus)
    """
    call_duration_s = config.get("call_duration_s", random.uniform(30, 180))
    rtp_packets     = max(20, int(call_duration_s / 0.033))  # 30fps H.264

    chain = SessionChain("video_call", target_ip,
                         base_config={"timeout": 5.0})

    chain.step("dns", config={"port": 53, "queries_per_session": 3},
               think_time_ms=(10, 50), label="DNS-Signaling")

    chain.step("https", config={
                   "port": 443, "path": "/v1/turn/credentials",
                   "method": "POST", "tls": True,
               },
               think_time_ms=(100, 300), label="HTTPS-TURN")

    chain.step("sip", config={
                   "call_duration": call_duration_s,
                   "skip_register": True,   # app-level signaling
               },
               think_time_ms=(0, 50), label="SIP-VideoINVITE")

    # Video (H.264) + Audio (Opus) streams
    chain.step("rtp", config={
                   "port":    config.get("video_rtp_port", 20010),
                   "codec":   "h264",
                   "packets": rtp_packets,
               },
               think_time_ms=(0, 30), label="RTP-H264",
               skip_on_error=True)

    chain.step("rtp", config={
                   "port":    config.get("audio_rtp_port", 20012),
                   "codec":   "opus",
                   "packets": max(10, int(call_duration_s / 0.02)),
               },
               think_time_ms=(0, 50), label="RTP-Opus",
               skip_on_error=True)

    return chain


# ── New application-specific scenario builders ────────────────────────────────

def _make_zoom_call(target_ip: str, config: dict) -> SessionChain:
    """
    Zoom video meeting:
      DNS (zoom.us CDN) → HTTPS join → SIP INVITE → RTP Opus + H.264 video streams
    """
    call_duration_s = config.get("call_duration_s", random.uniform(30, 900))
    p = ZOOM
    a_cfg = p.rtp_audio_config()
    v_cfg = p.rtp_video_config()
    audio_packets = max(20, int(call_duration_s / (p.audio_ptime_ms / 1000.0)))
    video_packets = max(20, int(call_duration_s * p.video_fps))

    chain = SessionChain("zoom_call", target_ip, base_config={"timeout": 8.0})

    chain.step("dns", config={**p.dns_step_config(3)},
               think_time_ms=(10, 50), label="DNS-Zoom")

    chain.step("https", config={
                   "port":          443,
                   "path":          p.pick_endpoint(),
                   "method":        "POST",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(200, 600), label="HTTPS-Join")

    chain.step("sip", config={
                   "call_duration": call_duration_s,
                   "skip_register": True,
                   "user_agent":    p.sip_user_agent,
                   "sdp_codecs":    p.sdp_audio_codecs + p.sdp_video_codecs,
               },
               think_time_ms=(0, 100), label="SIP-ZoomINVITE")

    chain.step("rtp", config={
                   "port":         config.get("audio_rtp_port", 20020),
                   "codec":        a_cfg.get("codec", "opus"),
                   "ptime_ms":     a_cfg.get("ptime_ms", 20),
                   "packets":      audio_packets,
                   "condition":    config.get("rtp_condition", "good"),
               },
               think_time_ms=(0, 30), label="RTP-Opus",
               skip_on_error=True)

    chain.step("rtp", config={
                   "port":         config.get("video_rtp_port", 20022),
                   "codec":        v_cfg.get("codec", "h264"),
                   "fps":          v_cfg.get("fps", 30),
                   "packets":      video_packets,
                   "condition":    config.get("rtp_condition", "good"),
               },
               think_time_ms=(0, 50), label="RTP-H264",
               skip_on_error=True)

    return chain


def _make_netflix(target_ip: str, config: dict) -> SessionChain:
    """
    Netflix streaming session:
      DNS (Netflix CDN) → HTTPS bootstrap → HTTPS manifest (MSL)
      → HTTPS DASH segments × N → analytics
    """
    n_segments = config.get("n_segments", random.randint(3, 8))
    p = NETFLIX
    chain = SessionChain("netflix_stream", target_ip, base_config={"timeout": 10.0})

    chain.step("dns", config={**p.dns_step_config(3)},
               think_time_ms=(10, 50), label="DNS-Netflix")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/api/shakti/mre/bootstrap",
                   "method":        "POST",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(200, 600), label="HTTPS-Bootstrap")

    # MSL manifest (encrypted) — typically ~10 KB
    chain.step("https", config={
                   "port":               443,
                   "path":               p.pick_endpoint(),
                   "method":             "POST",
                   "tls":                True,
                   "response_size_hint": 10240,
                   "user_agent":         p.pick_user_agent(),
                   "extra_headers":      p.default_headers,
               },
               think_time_ms=(100, 400), label="HTTPS-Manifest")

    # DASH video segments (5–30s each, 720p ~3 MB per segment)
    segment_sizes = [524288, 1048576, 2097152, 3145728]  # 512 KB – 3 MB
    for i in range(n_segments):
        seg_size = random.choice(segment_sizes)
        chain.step("https", config={
                       "port":               443,
                       "path":               "/range/%d-%d" % (
                           i * seg_size, (i + 1) * seg_size - 1),
                       "method":             "GET",
                       "tls":                True,
                       "response_size_hint": seg_size,
                       "user_agent":         p.pick_user_agent(),
                   },
                   think_time_ms=(4500, 5500),  # ~5s per segment
                   label="HTTPS-Segment-%d" % (i + 1),
                   skip_on_error=True)

    chain.step("https", config={
                   "port":          443,
                   "path":          "/api/shakti/mre/viewingactivity",
                   "method":        "POST",
                   "tls":           True,
                   "body":          b'{"event":"heartbeat","position":60}',
                   "user_agent":    p.pick_user_agent(),
               },
               think_time_ms=(0, 100), label="HTTPS-Analytics",
               skip_on_error=True)

    return chain


def _make_spotify(target_ip: str, config: dict) -> SessionChain:
    """
    Spotify music streaming:
      DNS (Spotify CDN) → HTTPS /v1/me → HTTPS track lookup → HTTPS audio stream chunks × N
    """
    n_chunks = config.get("n_chunks", random.randint(3, 8))
    p = SPOTIFY
    chain = SessionChain("spotify_stream", target_ip, base_config={"timeout": 8.0})

    chain.step("dns", config={**p.dns_step_config(2)},
               think_time_ms=(10, 40), label="DNS-Spotify")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/v1/me",
                   "method":        "GET",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(50, 200), label="HTTPS-Profile")

    chain.step("https", config={
                   "port":          443,
                   "path":          p.pick_endpoint(),
                   "method":        "GET",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
               },
               think_time_ms=(50, 300), label="HTTPS-Track")

    # AAC/Ogg audio chunks — ~16 KB/s at 128 kbps, chunks of ~5 s ≈ 80 KB
    for i in range(n_chunks):
        chunk_size = random.randint(65536, 131072)  # 64–128 KB per 5s chunk
        chain.step("https", config={
                       "port":               443,
                       "path":               "/stream/%s" % _rand_hex(10),
                       "method":             "GET",
                       "tls":                True,
                       "response_size_hint": chunk_size,
                       "user_agent":         p.pick_user_agent(),
                   },
                   think_time_ms=(4800, 5200),
                   label="HTTPS-AudioChunk-%d" % (i + 1),
                   skip_on_error=True)

    return chain


def _make_teams_call(target_ip: str, config: dict) -> SessionChain:
    """
    Microsoft Teams call:
      DNS (teams.microsoft.com) → HTTPS presence/meeting join
      → SIP INVITE → RTP Opus audio + H.264 video
    """
    call_duration_s = config.get("call_duration_s", random.uniform(60, 1800))
    p = TEAMS
    a_cfg = p.rtp_audio_config()
    v_cfg = p.rtp_video_config()
    audio_packets = max(20, int(call_duration_s / (p.audio_ptime_ms / 1000.0)))
    video_packets = max(20, int(call_duration_s * p.video_fps))

    chain = SessionChain("teams_call", target_ip, base_config={"timeout": 8.0})

    chain.step("dns", config={**p.dns_step_config(3)},
               think_time_ms=(10, 50), label="DNS-Teams")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/v1/me/presence",
                   "method":        "GET",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(100, 300), label="HTTPS-Presence")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/beta/communications/calls",
                   "method":        "POST",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(200, 600), label="HTTPS-JoinMeeting")

    chain.step("sip", config={
                   "call_duration": call_duration_s,
                   "skip_register": True,
                   "user_agent":    p.sip_user_agent,
                   "sdp_codecs":    p.sdp_audio_codecs + p.sdp_video_codecs,
               },
               think_time_ms=(0, 100), label="SIP-TeamsINVITE")

    chain.step("rtp", config={
                   "port":      config.get("audio_rtp_port", 20030),
                   "codec":     a_cfg.get("codec", "opus"),
                   "ptime_ms":  a_cfg.get("ptime_ms", 20),
                   "packets":   audio_packets,
                   "condition": config.get("rtp_condition", "good"),
               },
               think_time_ms=(0, 30), label="RTP-Opus",
               skip_on_error=True)

    chain.step("rtp", config={
                   "port":      config.get("video_rtp_port", 20032),
                   "codec":     v_cfg.get("codec", "h264"),
                   "fps":       v_cfg.get("fps", 30),
                   "packets":   video_packets,
                   "condition": config.get("rtp_condition", "good"),
               },
               think_time_ms=(0, 50), label="RTP-H264",
               skip_on_error=True)

    return chain


def _make_discord_session(target_ip: str, config: dict) -> SessionChain:
    """
    Discord session:
      DNS → HTTPS Gateway → WebSocket (gateway events) → optional RTP Opus voice
    """
    voice_enabled = config.get("voice", True)
    call_duration_s = config.get("call_duration_s", random.uniform(30, 600))
    p = DISCORD
    rtp_packets = max(10, int(call_duration_s / (p.audio_ptime_ms / 1000.0)))

    chain = SessionChain("discord_session", target_ip, base_config={"timeout": 8.0})

    chain.step("dns", config={**p.dns_step_config(2)},
               think_time_ms=(10, 50), label="DNS-Discord")

    chain.step("https", config={
                   "port":          443,
                   "path":          "/api/v10/gateway",
                   "method":        "GET",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(50, 200), label="HTTPS-Gateway")

    # WebSocket gateway connection
    chain.step("websocket", config={
                   "port":          443,
                   "path":          "/",
                   "messages":      config.get("gateway_messages", random.randint(5, 20)),
                   "msg_size":      (50, 512),
               },
               think_time_ms=(100, 500), label="WS-Gateway",
               skip_on_error=True)

    if voice_enabled:
        chain.step("rtp", config={
                       "port":      config.get("rtp_port", 20040),
                       "codec":     "opus",
                       "ptime_ms":  p.audio_ptime_ms,
                       "packets":   rtp_packets,
                       "condition": config.get("rtp_condition", "good"),
                   },
                   think_time_ms=(0, 50), label="RTP-Opus-Voice",
                   skip_on_error=True)

    return chain


def _make_iot_industrial(target_ip: str, config: dict) -> SessionChain:
    """
    Industrial IoT / SCADA:
      MQTT CONNECT → high-frequency PUBLISH × N (1–5 s interval)
    Uses factory/plant topic trees and compact binary-like telemetry payloads.
    """
    n_publishes = config.get("n_publishes", random.randint(20, 60))
    p = IOT_INDUSTRIAL
    client_id = "%s-%04d" % (p.mqtt_client_id_prefix, random.randint(1, 999))
    topic = config.get("topic") or p.pick_mqtt_topic()

    chain = SessionChain("iot_industrial", target_ip, base_config={"timeout": 15.0})

    chain.step("dns", config={**p.dns_step_config(1)},
               think_time_ms=(5, 20), label="DNS-Broker",
               skip_on_error=True)

    chain.step("mqtt", config={
                   "port":      config.get("port", 1883),
                   "client_id": client_id,
                   "topic":     topic,
                   "publishes": n_publishes,
                   "qos":       config.get("qos", p.mqtt_qos),
                   "retain":    p.mqtt_retain,
                   "payload":   p.mqtt_payload(topic),
               },
               think_time_ms=(0, 50), label="MQTT-SCADA")

    return chain


def _make_gaming_fps(target_ip: str, config: dict) -> SessionChain:
    """
    First-person-shooter game session (Valorant / CS2 style):
      DNS (auth + game servers) → HTTPS login/matchmaking
      → UDP game state packets (50–200 B at 60–128 Hz)
    Represented via high-rate small-packet RTP flow (no audio codec).
    """
    session_duration_s = config.get("session_duration_s", random.uniform(300, 2400))
    p = GAMING_FPS
    # 128 tick server: 128 packets/s
    tick_rate = config.get("tick_rate", random.choice([64, 128]))
    game_packets = int(session_duration_s * tick_rate)

    chain = SessionChain("gaming_fps", target_ip, base_config={"timeout": 5.0})

    chain.step("dns", config={**p.dns_step_config(3)},
               think_time_ms=(10, 50), label="DNS-GameServer")

    chain.step("https", config={
                   "port":          443,
                   "path":          p.pick_endpoint(),
                   "method":        "POST",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
                   "extra_headers": p.default_headers,
               },
               think_time_ms=(200, 800), label="HTTPS-Auth")

    # Game state over UDP — modelled as RTP-like CBR with small random payloads
    chain.step("rtp", config={
                   "port":         config.get("game_port", 27015),
                   "codec":        "raw",
                   "ptime_ms":     int(1000 / tick_rate),
                   "payload_size": random.choice(p.typical_packet_sizes),
                   "packets":      min(game_packets, 10000),  # cap for perf
                   "condition":    config.get("condition", "good"),
               },
               think_time_ms=(0, 50), label="UDP-GameState",
               skip_on_error=True)

    return chain


def _make_gaming_moba(target_ip: str, config: dict) -> SessionChain:
    """
    MOBA game session (League of Legends / Dota 2 style):
      DNS → HTTPS lobby/matchmaking → UDP game packets (80–450 B at 20–30 Hz)
    """
    session_duration_s = config.get("session_duration_s", random.uniform(1200, 3600))
    p = GAMING_MOBA
    tick_rate = config.get("tick_rate", random.choice([20, 30]))
    game_packets = int(session_duration_s * tick_rate)

    chain = SessionChain("gaming_moba", target_ip, base_config={"timeout": 5.0})

    chain.step("dns", config={**p.dns_step_config(2)},
               think_time_ms=(10, 50), label="DNS-Lobby")

    chain.step("https", config={
                   "port":          443,
                   "path":          p.pick_endpoint(),
                   "method":        "GET",
                   "tls":           True,
                   "user_agent":    p.pick_user_agent(),
               },
               think_time_ms=(300, 1200), label="HTTPS-Matchmaking")

    chain.step("rtp", config={
                   "port":         config.get("game_port", 8393),
                   "codec":        "raw",
                   "ptime_ms":     int(1000 / tick_rate),
                   "payload_size": random.choice(p.typical_packet_sizes),
                   "packets":      min(game_packets, 10000),
                   "condition":    config.get("condition", "good"),
               },
               think_time_ms=(0, 50), label="UDP-GameState",
               skip_on_error=True)

    return chain


def _make_grpc_api(target_ip: str, config: dict) -> SessionChain:
    """
    gRPC API session:
      DNS → TLS → HTTP/2 with gRPC framing (protobuf-like binary messages × N)
    """
    n_calls = config.get("n_calls", random.randint(3, 10))
    p = GRPC_API
    chain = SessionChain("grpc_api", target_ip, base_config={"timeout": 5.0})

    chain.step("dns", config={**p.dns_step_config(1)},
               think_time_ms=(10, 30), label="DNS-gRPC")

    for i in range(n_calls):
        method = random.choice(p.grpc_methods)
        grpc_body = p.grpc_message()
        chain.step("grpc", config={
                       "port":          config.get("port", 443),
                       "method":        method,
                       "body":          grpc_body,
                       "user_agent":    p.pick_user_agent(),
                       "extra_headers": p.default_headers,
                   },
                   think_time_ms=(20, 300),
                   label="gRPC-%d" % (i + 1),
                   skip_on_error=True)

    return chain


def _rand_hex(n: int) -> str:
    import os
    return os.urandom(n // 2).hex()


# ── Scenario registry ─────────────────────────────────────────────────────────

_SCENARIO_BUILDERS = {
    # ── Web / browsing ─────────────────────────────────────────────────────
    "web_browse":      _make_web_browse,
    "browse":          _make_web_browse,

    # ── Video streaming ────────────────────────────────────────────────────
    "youtube":         _make_youtube,
    "youtube_stream":  _make_youtube,
    "video_stream":    _make_youtube,
    "netflix":         _make_netflix,
    "netflix_stream":  _make_netflix,

    # ── Audio streaming ────────────────────────────────────────────────────
    "spotify":         _make_spotify,
    "spotify_stream":  _make_spotify,

    # ── Voice / video calling ──────────────────────────────────────────────
    "volte":           _make_volte_call,
    "volte_call":      _make_volte_call,
    "voice_call":      _make_volte_call,
    "whatsapp":        _make_whatsapp_call,
    "whatsapp_call":   _make_whatsapp_call,
    "zoom":            _make_zoom_call,
    "zoom_call":       _make_zoom_call,
    "teams":           _make_teams_call,
    "teams_call":      _make_teams_call,
    "discord":         _make_discord_session,
    "discord_call":    _make_discord_session,
    "video_call":      _make_video_call,
    "webrtc":          _make_video_call,

    # ── IoT ────────────────────────────────────────────────────────────────
    "iot":             _make_iot_sensor,
    "iot_sensor":      _make_iot_sensor,
    "iot_smart_home":  _make_iot_sensor,
    "iot_industrial":  _make_iot_industrial,
    "scada":           _make_iot_industrial,

    # ── Mobile / 5G ────────────────────────────────────────────────────────
    "mobile":          _make_mobile_attach,
    "mobile_attach":   _make_mobile_attach,
    "5g_attach":       _make_mobile_attach,

    # ── Enterprise ─────────────────────────────────────────────────────────
    "enterprise":      _make_enterprise_app,
    "enterprise_app":  _make_enterprise_app,

    # ── File transfer ──────────────────────────────────────────────────────
    "download":        _make_file_download,
    "file_download":   _make_file_download,

    # ── Gaming ─────────────────────────────────────────────────────────────
    "gaming_fps":      _make_gaming_fps,
    "fps_game":        _make_gaming_fps,
    "gaming_moba":     _make_gaming_moba,
    "moba_game":       _make_gaming_moba,

    # ── gRPC / API ─────────────────────────────────────────────────────────
    "grpc":            _make_grpc_api,
    "grpc_api":        _make_grpc_api,
}

# Public alias — the list of available scenario names
SCENARIOS = list(_SCENARIO_BUILDERS.keys())


# ── Main entry point ──────────────────────────────────────────────────────────

def run_user_scenario(
    scenario:   str,
    target_ip:  str,
    ue_count:   int         = 1,
    config:     dict        = None,
    max_workers: int        = 50,
    seed:       Optional[int] = None,
) -> List[dict]:
    """
    Execute a named user scenario for ``ue_count`` concurrent users.

    Parameters
    ----------
    scenario    : scenario name (see SCENARIOS list)
    target_ip   : base target IP (DNS resolver / SIP proxy / HTTP server)
    ue_count    : number of parallel UE sessions
    config      : extra configuration passed to all chain steps
    max_workers : max concurrent threads
    seed        : RNG seed for reproducible runs

    Returns
    -------
    list of per-UE result lists
    """
    config   = config or {}
    builder  = _SCENARIO_BUILDERS.get(scenario.lower())
    if builder is None:
        raise ValueError(
            "Unknown scenario '%s'. Available: %s" % (scenario, SCENARIOS))

    rng = random.Random(seed)
    log("INFO", "UserBehavior",
        "scenario=%s  target=%s  ue_count=%d  seed=%s" % (
            scenario, target_ip, ue_count, seed))

    all_results: List[dict] = []
    results_lock = threading.Lock()

    def _run_one(ue_idx: int) -> None:
        # Stagger UE starts to avoid thundering herd
        stagger_s = rng.uniform(0.0, min(2.0, ue_count * 0.1))
        if ue_idx > 0:
            time.sleep(stagger_s)

        # Build a fresh chain per UE (each gets its own session_id + context)
        ue_config = dict(config)
        ue_config.setdefault("ue_index", ue_idx)
        try:
            chain   = builder(target_ip, ue_config)
            results = chain.run(ue_index=ue_idx)
        except Exception as exc:
            log("ERROR", "UserBehavior",
                "[UE-%04d] scenario '%s' raised: %s" % (ue_idx, scenario, exc))
            results = [{"ok": False, "error": str(exc), "ue": "UE-%04d" % ue_idx}]

        with results_lock:
            all_results.append({
                "ue":      "UE-%04d" % ue_idx,
                "scenario": scenario,
                "steps":   results,
                "ok":      all(r.get("ok", False) for r in results),
            })

    workers = min(ue_count, max_workers)
    threads = [
        threading.Thread(target=_run_one, args=(i,), daemon=True)
        for i in range(ue_count)
    ]

    # Start in batches to respect max_workers
    active = []
    for t in threads:
        # Wait if we've hit the concurrency cap
        while len([x for x in active if x.is_alive()]) >= workers:
            time.sleep(0.05)
        t.start()
        active.append(t)

    for t in threads:
        t.join(timeout=300.0)

    ok_count = sum(1 for r in all_results if r.get("ok"))
    log("INFO", "UserBehavior",
        "scenario=%s done: %d/%d UEs completed successfully" % (
            scenario, ok_count, ue_count))

    return all_results
