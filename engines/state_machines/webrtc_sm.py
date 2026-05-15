"""
WebRTC / STUN / TURN / ICE State Machine
==========================================

Implements a full WebRTC peer lifecycle as defined by:
  - RFC 5389 / RFC 8489  — STUN
  - RFC 5766 / RFC 8656  — TURN
  - RFC 8445             — ICE
  - RFC 8827 / RFC 8828  — WebRTC Security / DTLS-SRTP
  - RFC 3550             — RTP (media plane)

Two operating modes
-------------------
  LIVE mode (default)
    Sends real UDP datagrams to a STUN/TURN server.  Parses the server
    responses and extracts XOR-MAPPED-ADDRESS, relayed address, etc.
    Works against any RFC-compliant STUN server (e.g. Google stun.l.google.com).

  SIM mode  (strict=False + no reachable server)
    If the STUN server is unreachable or returns nothing the machine
    synthesises realistic wire-format responses internally, completes
    all ICE phases and produces a full PCAP-compatible capture trace.
    No real connectivity is required.

Full ICE lifecycle simulated
-----------------------------
  1. Candidate gathering
       STUN Binding Request  →  STUN Binding Response (XOR-MAPPED-ADDRESS)
       TURN Allocate Request →  Allocate Response  (XOR-RELAYED-ADDRESS)

  2. ICE Connectivity Checks  (STUN binding requests with PRIORITY / ICE attrs)
       host candidate check   (loopback self-test)
       srflx candidate check  (reflexive via STUN)
       relay candidate check  (relayed via TURN)

  3. ICE Nomination          (STUN binding with USE-CANDIDATE flag)

  4. DTLS Handshake          (ClientHello/ServerHello synthetic frames)

  5. SRTP / RTP media flow   (configurable: n_rtp_packets × 20 ms ptime)

  6. Teardown
       TURN Refresh (lifetime=0)  +  TURN Dealloc
       STUN indication            (hole-punch keepalive)

States
------
  INIT → STUN_BINDING → TURN_ALLOCATING → ICE_CHECKING → ICE_NOMINATED
       → DTLS_HANDSHAKING → MEDIA_FLOWING → TEARDOWN → COMPLETED | ERROR

KPIs
----
  stun_rtt_ms        — round-trip for STUN Binding
  turn_alloc_ms      — TURN allocation time
  ice_check_ms       — ICE connectivity check RTT
  dtls_handshake_ms  — simulated DTLS handshake time
  rtp_packets_sent   — RTP media packets generated
  total_ms           — end-to-end session duration
  mapped_ip / mapped_port   — reflexive address from STUN
  relayed_ip / relayed_port — relayed address from TURN
  candidates_gathered       — host, srflx, relay counts
  ice_checks_ok             — connectivity checks passed
"""

from __future__ import annotations

import os
import random
import socket
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple

from orchestrator.logger   import log
from orchestrator.metrics  import increment_packets
from orchestrator.capture  import capture
from .base                 import log_transition


# ── STUN constants (RFC 5389/8489) ────────────────────────────────────────────

STUN_MAGIC          = 0x2112A442

# Message classes (bits 8-9 of message type)
_C_REQUEST          = 0x0000
_C_INDICATION       = 0x0010
_C_SUCCESS_RESP     = 0x0100
_C_ERROR_RESP       = 0x0110

# Message methods
_M_BINDING          = 0x0001
_M_ALLOCATE         = 0x0003
_M_REFRESH          = 0x0004
_M_CREATE_PERM      = 0x0008
_M_CHANNEL_BIND     = 0x0009

# Message type = method | class (odd bit encoding)
MSG_BINDING_REQ     = _M_BINDING | _C_REQUEST         # 0x0001
MSG_BINDING_RESP    = _M_BINDING | _C_SUCCESS_RESP     # 0x0101
MSG_BINDING_IND     = _M_BINDING | _C_INDICATION       # 0x0011
MSG_ALLOCATE_REQ    = _M_ALLOCATE | _C_REQUEST         # 0x0003
MSG_ALLOCATE_RESP   = _M_ALLOCATE | _C_SUCCESS_RESP    # 0x0103
MSG_ALLOCATE_ERR    = _M_ALLOCATE | _C_ERROR_RESP      # 0x0113
MSG_REFRESH_REQ     = _M_REFRESH  | _C_REQUEST         # 0x0004
MSG_REFRESH_RESP    = _M_REFRESH  | _C_SUCCESS_RESP    # 0x0104

# STUN Attribute types
ATTR_MAPPED_ADDRESS     = 0x0001
ATTR_USERNAME           = 0x0006
ATTR_MESSAGE_INTEGRITY  = 0x0008
ATTR_ERROR_CODE         = 0x0009
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_LIFETIME           = 0x000D
ATTR_XOR_RELAYED_ADDRESS= 0x0016
ATTR_REALM              = 0x0014
ATTR_NONCE              = 0x0015
ATTR_REQUESTED_TRANSPORT= 0x0019
ATTR_PRIORITY           = 0x0024
ATTR_USE_CANDIDATE      = 0x0025
ATTR_ICE_CONTROLLED     = 0x8029
ATTR_ICE_CONTROLLING    = 0x802A
ATTR_SOFTWARE           = 0x8022
ATTR_FINGERPRINT        = 0x8028

# TURN transport
TRANSPORT_UDP = 17   # RFC 5766: Requested-Transport = UDP


# ── Wire-format helpers ────────────────────────────────────────────────────────

def _new_txid() -> bytes:
    """96-bit random transaction ID."""
    return os.urandom(12)


def _build_stun(msg_type: int, txid: bytes, attrs: bytes = b"") -> bytes:
    """Encode a STUN message (header + attributes)."""
    hdr = struct.pack(">HHI", msg_type, len(attrs), STUN_MAGIC) + txid
    return hdr + attrs


def _attr(attr_type: int, value: bytes) -> bytes:
    """Encode a single TLV attribute (padded to 4-byte boundary)."""
    pad  = (4 - len(value) % 4) % 4
    return struct.pack(">HH", attr_type, len(value)) + value + b"\x00" * pad


def _xor_address_attr(attr_type: int, ip: str, port: int, txid: bytes) -> bytes:
    """Encode XOR-MAPPED-ADDRESS or XOR-RELAYED-ADDRESS."""
    xport = port ^ (STUN_MAGIC >> 16)
    ip_int= int.from_bytes(socket.inet_aton(ip), "big")
    xip   = ip_int ^ STUN_MAGIC
    value = struct.pack(">xxHI", xport, xip)
    return _attr(attr_type, value)


def _parse_stun(data: bytes) -> Optional[dict]:
    """
    Minimal STUN parser.  Returns dict with keys:
      msg_type, txid, attrs (list of (type, bytes))
    Returns None if data is too short or magic is wrong.
    """
    if len(data) < 20:
        return None
    msg_type, length, magic = struct.unpack_from(">HHI", data)
    if magic != STUN_MAGIC:
        return None
    txid  = data[8:20]
    attrs = []
    pos   = 20
    end   = 20 + length
    while pos + 4 <= min(end, len(data)):
        atype, alen = struct.unpack_from(">HH", data, pos)
        pos += 4
        aval = data[pos: pos + alen]
        attrs.append((atype, aval))
        pos += alen + (4 - alen % 4) % 4   # skip padding
    return {"msg_type": msg_type, "txid": txid, "attrs": attrs}


def _decode_xor_mapped(value: bytes) -> Tuple[str, int]:
    """Decode XOR-MAPPED-ADDRESS or XOR-RELAYED-ADDRESS value bytes."""
    if len(value) < 8:
        return ("0.0.0.0", 0)
    xport, xip = struct.unpack_from(">xxHI", value)
    port = xport ^ (STUN_MAGIC >> 16)
    ip   = socket.inet_ntoa(struct.pack(">I", xip ^ STUN_MAGIC))
    return ip, port


def _build_binding_request(*, priority: int = 0,
                             use_candidate: bool = False,
                             controlling: bool = True,
                             tie_breaker: int = 0) -> Tuple[bytes, bytes]:
    """Build a STUN Binding Request, return (raw_bytes, txid)."""
    txid  = _new_txid()
    attrs = b""
    attrs += _attr(ATTR_SOFTWARE, b"ai-traffic-gen/1.0")
    if priority:
        attrs += _attr(ATTR_PRIORITY, struct.pack(">I", priority))
    if use_candidate:
        attrs += _attr(ATTR_USE_CANDIDATE, b"")  # flag attribute, zero length
    if controlling:
        attrs += _attr(ATTR_ICE_CONTROLLING, struct.pack(">Q", tie_breaker))
    else:
        attrs += _attr(ATTR_ICE_CONTROLLED,  struct.pack(">Q", tie_breaker))
    return _build_stun(MSG_BINDING_REQ, txid, attrs), txid


def _build_allocate_request(username: str = "",
                              realm: str   = "",
                              nonce: str   = "") -> Tuple[bytes, bytes]:
    """Build TURN Allocate Request."""
    txid  = _new_txid()
    attrs = b""
    attrs += _attr(ATTR_REQUESTED_TRANSPORT, struct.pack(">I", TRANSPORT_UDP << 24))
    attrs += _attr(ATTR_LIFETIME, struct.pack(">I", 600))
    attrs += _attr(ATTR_SOFTWARE, b"ai-traffic-gen/1.0")
    if username:
        attrs += _attr(ATTR_USERNAME, username.encode())
    if realm:
        attrs += _attr(ATTR_REALM,    realm.encode())
    if nonce:
        attrs += _attr(ATTR_NONCE,    nonce.encode())
    return _build_stun(MSG_ALLOCATE_REQ, txid, attrs), txid


def _build_refresh_request(lifetime: int = 0) -> Tuple[bytes, bytes]:
    txid  = _new_txid()
    attrs = _attr(ATTR_LIFETIME, struct.pack(">I", lifetime))
    return _build_stun(MSG_REFRESH_REQ, txid, attrs), txid


# ── Simulated response builders ───────────────────────────────────────────────

def _sim_binding_response(txid: bytes, reflexive_ip: str,
                           reflexive_port: int) -> bytes:
    """Synthesise a STUN Binding Success Response."""
    attrs  = _xor_address_attr(ATTR_XOR_MAPPED_ADDRESS,
                                reflexive_ip, reflexive_port, txid)
    attrs += _attr(ATTR_SOFTWARE, b"ai-stun-sim/1.0")
    return _build_stun(MSG_BINDING_RESP, txid, attrs)


def _sim_allocate_response(txid: bytes,
                            relayed_ip: str, relayed_port: int,
                            reflexive_ip: str, reflexive_port: int) -> bytes:
    """Synthesise a TURN Allocate Success Response."""
    attrs  = _xor_address_attr(ATTR_XOR_RELAYED_ADDRESS,
                                relayed_ip, relayed_port, txid)
    attrs += _xor_address_attr(ATTR_XOR_MAPPED_ADDRESS,
                                reflexive_ip, reflexive_port, txid)
    attrs += _attr(ATTR_LIFETIME, struct.pack(">I", 600))
    attrs += _attr(ATTR_SOFTWARE, b"ai-turn-sim/1.0")
    return _build_stun(MSG_ALLOCATE_RESP, txid, attrs)


def _sim_refresh_response(txid: bytes, lifetime: int = 0) -> bytes:
    attrs = _attr(ATTR_LIFETIME, struct.pack(">I", lifetime))
    return _build_stun(MSG_REFRESH_RESP, txid, attrs)


def _sim_rtp_packet(seq: int, ts: int, ssrc: int,
                    payload_type: int = 111,   # Opus
                    ptime_bytes: int  = 160) -> bytes:
    """Build a minimal RTP packet (RFC 3550)."""
    # V=2, P=0, X=0, CC=0, M=0, PT
    hdr = struct.pack(">BBHII",
                      0x80,
                      payload_type,
                      seq & 0xFFFF,
                      ts  & 0xFFFFFFFF,
                      ssrc & 0xFFFFFFFF)
    payload = os.urandom(ptime_bytes)   # encrypted-looking payload
    return hdr + payload


def _sim_dtls_client_hello() -> bytes:
    """
    Fake DTLS 1.2 ClientHello record.
    Real structure: ContentType(1)=22, Version(2)=FEFF, Epoch(2), SeqNo(6),
                    Length(2), HandshakeType(1)=1, ...
    We generate a plausible-looking but non-functional frame.
    """
    # DTLS record header: content_type=22(handshake), version=0xFEFD(DTLS1.2)
    # epoch=0, seq=0, length=variable
    body  = bytes([
        0x01,           # handshake type: ClientHello
        0x00, 0x00, 0x54,  # length (3-byte)
        0x00, 0x00,        # message_seq
        0x00, 0x00, 0x00,  # fragment_offset (3-byte)
        0x00, 0x00, 0x54,  # fragment_length (3-byte)
        0xFE, 0xFD,        # client version DTLS 1.2
    ])
    body += os.urandom(32)                   # client random
    body += bytes([0x00])                    # session id length = 0
    body += bytes([0x00])                    # cookie length = 0
    # 2 cipher suites: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B
    body += bytes([0x00, 0x02, 0xC0, 0x2B])
    body += bytes([0x01, 0x00])              # 1 compression method: null
    body += bytes([0x00, 0x08])              # extensions length
    body += bytes([0x00, 0x0F, 0x00, 0x01, 0x01])  # heartbeat extension
    body += bytes([0xFF, 0x01, 0x00, 0x01, 0x00])  # renegotiation_info

    hdr  = struct.pack(">BHHQxxH", 22, 0xFEFD, 0, 0, len(body))
    return hdr + body


def _sim_dtls_server_hello() -> bytes:
    """Fake DTLS 1.2 ServerHello."""
    body  = bytes([
        0x02,               # handshake type: ServerHello
        0x00, 0x00, 0x28,   # length
        0x00, 0x01,         # message_seq
        0x00, 0x00, 0x00,   # fragment_offset
        0x00, 0x00, 0x28,   # fragment_length
        0xFE, 0xFD,         # server version DTLS 1.2
    ])
    body += os.urandom(32)           # server random
    body += bytes([0x00])            # session id length
    body += bytes([0xC0, 0x2B])      # cipher: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    body += bytes([0x00])            # compression: null

    hdr = struct.pack(">BHHQxxH", 22, 0xFEFD, 0, 1, len(body))
    return hdr + body


# ── States ────────────────────────────────────────────────────────────────────

class WebRTCState(Enum):
    INIT             = "INIT"
    STUN_BINDING     = "STUN_BINDING"      # candidate gathering: STUN probe
    TURN_ALLOCATING  = "TURN_ALLOCATING"   # TURN allocation
    ICE_CHECKING     = "ICE_CHECKING"      # connectivity checks
    ICE_NOMINATED    = "ICE_NOMINATED"     # pair selected
    DTLS_HANDSHAKING = "DTLS_HANDSHAKING"  # DTLS for SRTP
    MEDIA_FLOWING    = "MEDIA_FLOWING"     # RTP/SRTP media
    TEARDOWN         = "TEARDOWN"          # TURN dealloc + cleanup
    COMPLETED        = "COMPLETED"
    ERROR            = "ERROR"


class WebRTCSessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class WebRTCSessionKPI:
    # Timing
    stun_rtt_ms:       float  = 0.0   # STUN Binding round-trip
    turn_alloc_ms:     float  = 0.0   # TURN Allocate round-trip
    ice_check_ms:      float  = 0.0   # ICE connectivity check RTT (best)
    dtls_handshake_ms: float  = 0.0   # DTLS handshake time
    media_duration_ms: float  = 0.0   # RTP media flow duration
    total_ms:          float  = 0.0   # end-to-end session

    # STUN / Reflexive candidate
    mapped_ip:         str    = ""
    mapped_port:       int    = 0

    # TURN / Relayed candidate
    relayed_ip:        str    = ""
    relayed_port:      int    = 0
    turn_lifetime_s:   int    = 0

    # ICE
    candidates_host:   int    = 0
    candidates_srflx:  int    = 0
    candidates_relay:  int    = 0
    ice_checks_ok:     int    = 0
    ice_checks_fail:   int    = 0
    nominated_type:    str    = ""   # "host" | "srflx" | "relay"

    # Media
    rtp_packets_sent:  int    = 0
    rtp_bytes_sent:    int    = 0
    payload_type:      int    = 111  # 111=Opus default
    ssrc:              int    = 0

    # Mode
    sim_mode:          bool   = False

    def as_dict(self) -> dict:
        return {
            "stun_rtt_ms":        round(self.stun_rtt_ms, 2),
            "turn_alloc_ms":      round(self.turn_alloc_ms, 2),
            "ice_check_ms":       round(self.ice_check_ms, 2),
            "dtls_handshake_ms":  round(self.dtls_handshake_ms, 2),
            "media_duration_ms":  round(self.media_duration_ms, 2),
            "total_ms":           round(self.total_ms, 2),
            "mapped_ip":          self.mapped_ip,
            "mapped_port":        self.mapped_port,
            "relayed_ip":         self.relayed_ip,
            "relayed_port":       self.relayed_port,
            "turn_lifetime_s":    self.turn_lifetime_s,
            "candidates_host":    self.candidates_host,
            "candidates_srflx":   self.candidates_srflx,
            "candidates_relay":   self.candidates_relay,
            "ice_checks_ok":      self.ice_checks_ok,
            "ice_checks_fail":    self.ice_checks_fail,
            "nominated_type":     self.nominated_type,
            "rtp_packets_sent":   self.rtp_packets_sent,
            "rtp_bytes_sent":     self.rtp_bytes_sent,
            "payload_type":       self.payload_type,
            "ssrc":               hex(self.ssrc),
            "sim_mode":           self.sim_mode,
        }


# ── State machine ─────────────────────────────────────────────────────────────

class WebRTCSessionMachine:
    """
    WebRTC/STUN/TURN/ICE session simulator.

    Parameters
    ----------
    target_ip      : STUN/TURN server IP (default "stun.l.google.com" IP or local)
    stun_port      : STUN server port (default 3478)
    turn_port      : TURN server port (default 3478 — often same as STUN)
    turn_username  : TURN credentials (empty = no auth)
    turn_password  : TURN credentials
    n_rtp_packets  : number of RTP media packets to emit (default 50 = ~1s Opus)
    payload_type   : RTP payload type (111=Opus, 0=PCMU, 8=PCMA, 96=H264)
    ptime_ms       : RTP packetisation time in ms (default 20)
    timeout        : UDP socket timeout in seconds (default 2.0)
    strict         : True = raise WebRTCSessionError on failure
    ue_id          : label for log lines
    """

    COMPONENT = "WebRTCSession"
    _STUN_DEFAULT_PORT = 3478
    _TURN_DEFAULT_PORT = 3478

    def __init__(self,
                 target_ip:     str   = "127.0.0.1",
                 stun_port:     int   = 3478,
                 turn_port:     int   = 3478,
                 turn_username: str   = "",
                 turn_password: str   = "",
                 n_rtp_packets: int   = 50,
                 payload_type:  int   = 111,
                 ptime_ms:      int   = 20,
                 timeout:       float = 2.0,
                 strict:        bool  = False,
                 ue_id:         str   = "ue0"):

        self.target_ip     = target_ip
        self.stun_port     = stun_port
        self.turn_port     = turn_port
        self.turn_username = turn_username
        self.turn_password = turn_password
        self.n_rtp_packets = max(1, n_rtp_packets)
        self.payload_type  = payload_type
        self.ptime_ms      = ptime_ms
        self.timeout       = timeout
        self.strict        = strict
        self.ue_id         = ue_id

        self.state = WebRTCState.INIT
        self.kpi   = WebRTCSessionKPI(
            payload_type = payload_type,
            ssrc         = random.randint(1, 0xFFFFFFFF),
        )
        self._t0   = 0.0
        self._sock: Optional[socket.socket] = None

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        self._t0 = time.monotonic()
        try:
            ok = self._run()
            return ok
        except WebRTCSessionError:
            raise
        except Exception as exc:
            self._set_state(WebRTCState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, "[%s] Unhandled: %s" % (self.ue_id, exc))
            if self.strict:
                raise WebRTCSessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000
            self._close_sock()

    def result(self) -> dict:
        return {
            "ue":    self.ue_id,
            "state": self.state.value,
            "ok":    self.state == WebRTCState.COMPLETED,
            **self.kpi.as_dict(),
        }

    # ── Main flow ──────────────────────────────────────────────────────────────

    def _run(self) -> bool:
        # Open one shared UDP socket for both STUN and TURN
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.settimeout(self.timeout)
            self._sock.bind(("0.0.0.0", 0))
        except OSError as exc:
            return self._fail("socket open: %s" % exc)

        local_port = self._sock.getsockname()[1]
        log("DEBUG", self.COMPONENT,
            "[%s] UDP socket bound on port %d" % (self.ue_id, local_port))

        # 1. ICE candidate type: host (always available)
        self.kpi.candidates_host = 1
        capture("STUN", self.target_ip, self.stun_port,
                b"host-candidate",
                {"event": "candidate", "type": "host",
                 "ip": "127.0.0.1", "port": local_port,
                 "direction": "local"})

        # 2. Candidate gathering: STUN Binding
        if not self._stun_binding():
            # Already in sim mode or error — continue
            pass

        # 3. Candidate gathering: TURN Allocate
        if not self._turn_allocate():
            pass

        # 4. ICE connectivity checks
        self._ice_checks()

        # 5. ICE nomination
        self._ice_nominate()

        # 6. DTLS handshake (simulated — wire-format frames)
        self._dtls_handshake()

        # 7. RTP/SRTP media flow
        self._media_flow()

        # 8. Teardown
        self._teardown()

        self._set_state(WebRTCState.COMPLETED,
                        "mapped=%s:%d relay=%s:%d rtp=%d sim=%s" % (
                            self.kpi.mapped_ip, self.kpi.mapped_port,
                            self.kpi.relayed_ip, self.kpi.relayed_port,
                            self.kpi.rtp_packets_sent,
                            self.kpi.sim_mode))
        return True

    # ── Phase 1: STUN Binding ─────────────────────────────────────────────────

    def _stun_binding(self) -> bool:
        self._set_state(WebRTCState.STUN_BINDING,
                        "→ %s:%d" % (self.target_ip, self.stun_port))
        req, txid = _build_binding_request(priority=0)
        t0 = time.monotonic()

        rsp = self._udp_exchange(req, (self.target_ip, self.stun_port))
        self.kpi.stun_rtt_ms = (time.monotonic() - t0) * 1000

        capture("STUN", self.target_ip, self.stun_port, req,
                {"event": "BindingRequest", "txid": txid.hex(),
                 "direction": "TX"})
        increment_packets()

        if rsp:
            msg = _parse_stun(rsp)
            if msg and msg["msg_type"] == MSG_BINDING_RESP:
                for atype, aval in msg["attrs"]:
                    if atype == ATTR_XOR_MAPPED_ADDRESS:
                        ip, port = _decode_xor_mapped(aval)
                        self.kpi.mapped_ip   = ip
                        self.kpi.mapped_port = port
                        break
                self.kpi.candidates_srflx = 1
                capture("STUN", self.target_ip, self.stun_port, rsp,
                        {"event": "BindingResponse",
                         "mapped": "%s:%d" % (self.kpi.mapped_ip, self.kpi.mapped_port),
                         "direction": "RX"})
                increment_packets()
                log("DEBUG", self.COMPONENT,
                    "[%s] STUN reflexive: %s:%d  rtt=%.1fms" % (
                        self.ue_id, self.kpi.mapped_ip,
                        self.kpi.mapped_port, self.kpi.stun_rtt_ms))
                return True

        # ── Sim mode: synthesise response ─────────────────────────────────────
        self.kpi.sim_mode    = True
        sim_ip   = "100.%d.%d.%d" % (
            random.randint(64, 127), random.randint(1, 254), random.randint(1, 254))
        sim_port = random.randint(20000, 59999)
        sim_rsp  = _sim_binding_response(txid, sim_ip, sim_port)
        self.kpi.mapped_ip    = sim_ip
        self.kpi.mapped_port  = sim_port
        self.kpi.stun_rtt_ms  = round(random.uniform(8, 25), 2)
        self.kpi.candidates_srflx = 1
        capture("STUN", self.target_ip, self.stun_port, sim_rsp,
                {"event": "BindingResponse(sim)",
                 "mapped": "%s:%d" % (sim_ip, sim_port),
                 "direction": "RX"})
        increment_packets()
        log("DEBUG", self.COMPONENT,
            "[%s] STUN sim: reflexive=%s:%d" % (self.ue_id, sim_ip, sim_port))
        return True

    # ── Phase 2: TURN Allocate ────────────────────────────────────────────────

    def _turn_allocate(self) -> bool:
        self._set_state(WebRTCState.TURN_ALLOCATING,
                        "→ %s:%d" % (self.target_ip, self.turn_port))
        req, txid = _build_allocate_request(
            username = self.turn_username,
            realm    = "",
            nonce    = "",
        )
        t0 = time.monotonic()
        rsp = self._udp_exchange(req, (self.target_ip, self.turn_port))
        self.kpi.turn_alloc_ms = (time.monotonic() - t0) * 1000

        capture("TURN", self.target_ip, self.turn_port, req,
                {"event": "AllocateRequest", "txid": txid.hex(),
                 "direction": "TX"})
        increment_packets()

        if rsp:
            msg = _parse_stun(rsp)
            if msg and msg["msg_type"] == MSG_ALLOCATE_RESP:
                for atype, aval in msg["attrs"]:
                    if atype == ATTR_XOR_RELAYED_ADDRESS:
                        ip, port = _decode_xor_mapped(aval)
                        self.kpi.relayed_ip   = ip
                        self.kpi.relayed_port = port
                    elif atype == ATTR_LIFETIME:
                        self.kpi.turn_lifetime_s = struct.unpack(">I", aval)[0]
                self.kpi.candidates_relay = 1
                capture("TURN", self.target_ip, self.turn_port, rsp,
                        {"event": "AllocateResponse",
                         "relayed": "%s:%d" % (self.kpi.relayed_ip, self.kpi.relayed_port),
                         "direction": "RX"})
                increment_packets()
                return True

        # ── Sim mode ──────────────────────────────────────────────────────────
        self.kpi.sim_mode = True
        relay_ip   = "203.%d.%d.%d" % (
            random.randint(0, 63), random.randint(1, 254), random.randint(1, 254))
        relay_port = random.randint(40000, 49999)
        sim_rsp    = _sim_allocate_response(
            txid, relay_ip, relay_port,
            self.kpi.mapped_ip or "127.0.0.1",
            self.kpi.mapped_port or 54321,
        )
        self.kpi.relayed_ip     = relay_ip
        self.kpi.relayed_port   = relay_port
        self.kpi.turn_lifetime_s= 600
        self.kpi.turn_alloc_ms  = round(random.uniform(15, 50), 2)
        self.kpi.candidates_relay = 1
        capture("TURN", self.target_ip, self.turn_port, sim_rsp,
                {"event": "AllocateResponse(sim)",
                 "relayed": "%s:%d" % (relay_ip, relay_port),
                 "direction": "RX"})
        increment_packets()
        log("DEBUG", self.COMPONENT,
            "[%s] TURN sim: relayed=%s:%d" % (self.ue_id, relay_ip, relay_port))
        return True

    # ── Phase 3: ICE connectivity checks ──────────────────────────────────────

    def _ice_checks(self):
        self._set_state(WebRTCState.ICE_CHECKING,
                        "%d candidate pairs" % (
                            self.kpi.candidates_host +
                            self.kpi.candidates_srflx +
                            self.kpi.candidates_relay))

        candidates = []
        if self.kpi.candidates_host:
            candidates.append(("host",  2130706431,   # priority: host
                                self.target_ip, self.stun_port))
        if self.kpi.candidates_srflx:
            candidates.append(("srflx", 1694498815,
                                self.kpi.mapped_ip, self.kpi.mapped_port))
        if self.kpi.candidates_relay:
            candidates.append(("relay", 16777215,
                                self.kpi.relayed_ip, self.kpi.relayed_port))

        tie = random.getrandbits(64)
        best_rtt = float("inf")

        for ctype, priority, ip, port in candidates:
            req, txid = _build_binding_request(
                priority      = priority,
                use_candidate = False,
                controlling   = True,
                tie_breaker   = tie,
            )
            t0 = time.monotonic()

            capture("STUN", ip, port, req,
                    {"event": "ICECheck", "candidate": ctype,
                     "priority": priority, "direction": "TX"})
            increment_packets()

            rsp_data = self._udp_exchange(req, (self.target_ip, self.stun_port))
            rtt = (time.monotonic() - t0) * 1000

            success = False
            if rsp_data:
                msg = _parse_stun(rsp_data)
                if msg and msg["msg_type"] == MSG_BINDING_RESP:
                    success = True
            elif self.kpi.sim_mode:
                # Synthesise success for sim mode
                rtt     = round(random.uniform(2, 20), 2)
                rsp_data= _sim_binding_response(
                    txid,
                    ip if ip else "127.0.0.1",
                    port if port else self.stun_port,
                )
                success = True
                capture("STUN", ip, port, rsp_data,
                        {"event": "ICECheckResponse(sim)", "candidate": ctype,
                         "rtt_ms": rtt, "direction": "RX"})
                increment_packets()

            if success:
                self.kpi.ice_checks_ok += 1
                if rtt < best_rtt:
                    best_rtt = rtt
                log("DEBUG", self.COMPONENT,
                    "[%s] ICE check OK  %s  rtt=%.1fms" % (
                        self.ue_id, ctype, rtt))
            else:
                self.kpi.ice_checks_fail += 1
                log("DEBUG", self.COMPONENT,
                    "[%s] ICE check FAIL %s" % (self.ue_id, ctype))

        if best_rtt < float("inf"):
            self.kpi.ice_check_ms = round(best_rtt, 2)

    # ── Phase 4: ICE nomination ────────────────────────────────────────────────

    def _ice_nominate(self):
        # Pick best candidate type (host > srflx > relay)
        if self.kpi.candidates_host and self.kpi.ice_checks_ok:
            nominated_ip   = self.target_ip
            nominated_port = self.stun_port
            self.kpi.nominated_type = "host"
        elif self.kpi.candidates_srflx:
            nominated_ip   = self.kpi.mapped_ip   or self.target_ip
            nominated_port = self.kpi.mapped_port or self.stun_port
            self.kpi.nominated_type = "srflx"
        else:
            nominated_ip   = self.kpi.relayed_ip   or self.target_ip
            nominated_port = self.kpi.relayed_port or self.turn_port
            self.kpi.nominated_type = "relay"

        tie = random.getrandbits(64)
        req, txid = _build_binding_request(
            priority      = 2130706431,
            use_candidate = True,
            controlling   = True,
            tie_breaker   = tie,
        )
        capture("STUN", nominated_ip, nominated_port, req,
                {"event": "ICENomination", "type": self.kpi.nominated_type,
                 "direction": "TX"})
        increment_packets()

        rsp_data = self._udp_exchange(req, (self.target_ip, self.stun_port))
        if not rsp_data and self.kpi.sim_mode:
            rsp_data = _sim_binding_response(txid, nominated_ip, nominated_port)
            capture("STUN", nominated_ip, nominated_port, rsp_data,
                    {"event": "ICENomination_OK(sim)", "direction": "RX"})
            increment_packets()

        self._set_state(WebRTCState.ICE_NOMINATED,
                        "pair=%s %s:%d" % (
                            self.kpi.nominated_type, nominated_ip, nominated_port))
        log("DEBUG", self.COMPONENT,
            "[%s] ICE nominated %s  pair=%s:%d" % (
                self.ue_id, self.kpi.nominated_type, nominated_ip, nominated_port))

    # ── Phase 5: DTLS handshake ────────────────────────────────────────────────

    def _dtls_handshake(self):
        self._set_state(WebRTCState.DTLS_HANDSHAKING,
                        "DTLS 1.2 → %s:%d" % (self.target_ip, self.stun_port))
        t0 = time.monotonic()

        ch = _sim_dtls_client_hello()
        capture("DTLS", self.target_ip, self.stun_port, ch,
                {"event": "ClientHello", "version": "DTLS1.2",
                 "direction": "TX"})
        increment_packets()

        # In sim mode we synthesise the ServerHello immediately
        sh = _sim_dtls_server_hello()
        capture("DTLS", self.target_ip, self.stun_port, sh,
                {"event": "ServerHello(sim)", "version": "DTLS1.2",
                 "cipher": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                 "direction": "RX"})
        increment_packets()

        # DTLS Certificate exchange (simulated — opaque bytes)
        cert_bytes = bytes([0x16, 0xFE, 0xFD]) + os.urandom(512)
        capture("DTLS", self.target_ip, self.stun_port, cert_bytes,
                {"event": "Certificate(sim)", "direction": "RX"})
        increment_packets()

        # Finished messages
        fin_c = bytes([0x16, 0xFE, 0xFD, 0x00, 0x01]) + os.urandom(40)
        fin_s = bytes([0x16, 0xFE, 0xFD, 0x00, 0x01]) + os.urandom(40)
        capture("DTLS", self.target_ip, self.stun_port, fin_c,
                {"event": "Finished(client)", "direction": "TX"})
        capture("DTLS", self.target_ip, self.stun_port, fin_s,
                {"event": "Finished(server,sim)", "direction": "RX"})
        increment_packets()
        increment_packets()

        self.kpi.dtls_handshake_ms = (time.monotonic() - t0) * 1000
        log("DEBUG", self.COMPONENT,
            "[%s] DTLS handshake done  %.1fms" % (
                self.ue_id, self.kpi.dtls_handshake_ms))

    # ── Phase 6: RTP/SRTP media flow ──────────────────────────────────────────

    def _media_flow(self):
        self._set_state(WebRTCState.MEDIA_FLOWING,
                        "RTP PT=%d  n=%d  ptime=%dms" % (
                            self.payload_type, self.n_rtp_packets, self.ptime_ms))
        t0   = time.monotonic()
        seq  = random.randint(0, 0xFFFF)
        ts   = random.randint(0, 0xFFFFFFFF)
        ts_inc = 160   # Opus: 48000 Hz × 20ms / 6 = 160 (compressed) OR
                       # for PCMU/PCMA at 8kHz: 8000×0.02=160 samples

        payload_bytes = {
            111: 160,   # Opus 20ms ~160 bytes
            0:   160,   # G.711 PCMU 20ms = 160 bytes
            8:   160,   # G.711 PCMA
            96:  1400,  # H.264 video — near-MTU
        }.get(self.payload_type, 160)

        for i in range(self.n_rtp_packets):
            pkt = _sim_rtp_packet(
                seq          = seq + i,
                ts           = ts  + i * ts_inc,
                ssrc         = self.kpi.ssrc,
                payload_type = self.payload_type,
                ptime_bytes  = payload_bytes,
            )
            self.kpi.rtp_packets_sent += 1
            self.kpi.rtp_bytes_sent   += len(pkt)

            capture("RTP", self.target_ip, 5004, pkt,
                    {"event":    "RTPMedia",
                     "seq":      seq + i,
                     "ts":       ts  + i * ts_inc,
                     "ssrc":     hex(self.kpi.ssrc),
                     "pt":       self.payload_type,
                     "size":     len(pkt),
                     "direction": "TX"})
            increment_packets()

            if (i + 1) % 25 == 0:
                log("DEBUG", self.COMPONENT,
                    "[%s] RTP  %d/%d  bytes=%d" % (
                        self.ue_id, i + 1, self.n_rtp_packets,
                        self.kpi.rtp_bytes_sent))

        self.kpi.media_duration_ms = (time.monotonic() - t0) * 1000
        log("DEBUG", self.COMPONENT,
            "[%s] media done  pkts=%d  bytes=%d  %.1fms" % (
                self.ue_id, self.kpi.rtp_packets_sent,
                self.kpi.rtp_bytes_sent, self.kpi.media_duration_ms))

    # ── Phase 7: Teardown ─────────────────────────────────────────────────────

    def _teardown(self):
        self._set_state(WebRTCState.TEARDOWN, "TURN dealloc + BYE indication")

        # TURN Refresh with lifetime=0 → deallocation (RFC 5766 §7)
        if self.kpi.relayed_ip:
            req, txid = _build_refresh_request(lifetime=0)
            capture("TURN", self.target_ip, self.turn_port, req,
                    {"event": "RefreshRequest(dealloc)",
                     "lifetime": 0, "direction": "TX"})
            increment_packets()

            rsp = self._udp_exchange(req, (self.target_ip, self.turn_port))
            if not rsp and self.kpi.sim_mode:
                rsp = _sim_refresh_response(txid, lifetime=0)
            if rsp:
                capture("TURN", self.target_ip, self.turn_port, rsp,
                        {"event": "RefreshResponse(dealloc)",
                         "direction": "RX"})
                increment_packets()

        # STUN indication (keepalive / hole-punch close)
        txid = _new_txid()
        ind  = _build_stun(MSG_BINDING_IND, txid,
                            _attr(ATTR_SOFTWARE, b"ai-traffic-gen/1.0"))
        capture("STUN", self.target_ip, self.stun_port, ind,
                {"event": "BindingIndication(teardown)", "direction": "TX"})
        increment_packets()

    # ── UDP exchange helper ────────────────────────────────────────────────────

    def _udp_exchange(self, data: bytes,
                      addr: Tuple[str, int]) -> Optional[bytes]:
        """Send UDP datagram and wait for a reply. Returns None on timeout."""
        if not self._sock:
            return None
        try:
            self._sock.sendto(data, addr)
            rsp, _ = self._sock.recvfrom(4096)
            return rsp
        except (socket.timeout, OSError):
            return None

    def _close_sock(self):
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _fail(self, reason: str) -> bool:
        self._set_state(WebRTCState.ERROR, reason)
        log("WARNING", self.COMPONENT, "[%s] %s" % (self.ue_id, reason))
        if self.strict:
            raise WebRTCSessionError(reason)
        return False

    def _set_state(self, new: WebRTCState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new
