"""
Native QUIC State Machine (RFC 9000)
======================================

Implements the full RFC 9000 QUIC connection and stream state machines,
independent of the aioquic library.  Used by HTTP3SessionMachine to expose
proper QUIC-level state transitions in logs and KPIs.

Connection states (RFC 9000 s.10):
------------------------------------
  IDLE          -- no QUIC packets sent or received yet
  INITIAL       -- Initial packet number space active; crypto handshake starts
  HANDSHAKE     -- Handshake packet number space active; TLS Handshake in flight
  ONE_RTT       -- 1-RTT keys derived; application data may flow (connected)
  CLOSING       -- CONNECTION_CLOSE sent; draining timer running
  DRAINING      -- Received CONNECTION_CLOSE; waiting for timer
  CLOSED        -- Terminal state

Stream states (RFC 9000 s.3):
--------------------------------
  Send side:
    READY       -- stream created; no STREAM frames sent yet
    SEND        -- STREAM frames in flight
    DATA_SENT   -- FIN sent; all data acknowledged pending
    DATA_RECVD  -- all STREAM data + FIN acknowledged

  Receive side:
    RECV        -- receiving STREAM frames; size not yet known
    SIZE_KNOWN  -- FIN received; total size known
    DATA_RECVD  -- all STREAM data received
    DATA_READ   -- data delivered to application

Packet number spaces (RFC 9000 s.12.3):
-----------------------------------------
  INITIAL    -- used for ClientInitial / ServerInitial frames
  HANDSHAKE  -- used for Handshake frames
  ONE_RTT    -- used for all post-handshake frames

Integration
-----------
  HTTP3SessionMachine wraps QUICStateMachine.  For real QUIC connections it
  delegates crypto and transport to aioquic; the state machine only tracks
  and logs the RFC 9000 state transitions.

  For PCAP-only generation (no live server), use mode="pcap" to produce
  realistic-looking QUIC Initial packets without performing a real handshake.

Usage
-----
    from engines.state_machines.quic_sm import QUICStateMachine, QUICConnState

    sm = QUICStateMachine(target_ip="1.2.3.4", port=443)
    sm.transition(QUICConnState.INITIAL, "sending ClientInitial")
    # ... drive via aioquic events ...
    sm.transition(QUICConnState.HANDSHAKE, "got ServerInitial")
    sm.transition(QUICConnState.ONE_RTT, "1-RTT keys derived")
    sm.on_stream_opened(stream_id=0)
    sm.on_stream_data_sent(stream_id=0)
    sm.on_stream_fin_sent(stream_id=0)
    sm.transition(QUICConnState.CLOSING, "CONNECTION_CLOSE sent")
    sm.transition(QUICConnState.CLOSED)
"""

from __future__ import annotations

import os
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional

from orchestrator.logger import log
from .base import log_transition


# ── Connection states ─────────────────────────────────────────────────────────

class QUICConnState(Enum):
    IDLE      = "IDLE"
    INITIAL   = "INITIAL"       # ClientInitial sent; Handshake keys not yet available
    HANDSHAKE = "HANDSHAKE"     # Handshake packet number space active
    ONE_RTT   = "ONE_RTT"       # 1-RTT keys derived; application data may flow
    CLOSING   = "CLOSING"       # CONNECTION_CLOSE sent
    DRAINING  = "DRAINING"      # Received peer's CONNECTION_CLOSE
    CLOSED    = "CLOSED"


# ── Stream states ─────────────────────────────────────────────────────────────

class QUICStreamSendState(Enum):
    READY      = "READY"
    SEND       = "SEND"
    DATA_SENT  = "DATA_SENT"
    DATA_RECVD = "DATA_RECVD"
    RESET_SENT = "RESET_SENT"
    RESET_RECVD= "RESET_RECVD"


class QUICStreamRecvState(Enum):
    RECV       = "RECV"
    SIZE_KNOWN = "SIZE_KNOWN"
    DATA_RECVD = "DATA_RECVD"
    DATA_READ  = "DATA_READ"
    RESET_RECVD= "RESET_RECVD"


# ── Packet number spaces ──────────────────────────────────────────────────────

class PacketNumberSpace(Enum):
    INITIAL   = "INITIAL"
    HANDSHAKE = "HANDSHAKE"
    ONE_RTT   = "ONE_RTT"


# ── Per-stream state tracker ──────────────────────────────────────────────────

@dataclass
class QUICStreamInfo:
    stream_id:      int
    is_bidirectional: bool = True
    is_client_initiated: bool = True
    send_state:     QUICStreamSendState = QUICStreamSendState.READY
    recv_state:     QUICStreamRecvState = QUICStreamRecvState.RECV
    bytes_sent:     int = 0
    bytes_recvd:    int = 0
    fin_sent:       bool = False
    fin_recvd:      bool = False
    opened_at_ms:   float = 0.0
    closed_at_ms:   float = 0.0

    @property
    def is_closed(self) -> bool:
        return (self.send_state == QUICStreamSendState.DATA_RECVD and
                self.recv_state == QUICStreamRecvState.DATA_READ)


# ── KPIs ─────────────────────────────────────────────────────────────────────

@dataclass
class QUICSessionKPI:
    # Timing (ms from IDLE start)
    t_initial_ms:   float = 0.0    # IDLE -> INITIAL
    t_handshake_ms: float = 0.0    # INITIAL -> HANDSHAKE (got ServerInitial)
    t_one_rtt_ms:   float = 0.0    # HANDSHAKE -> ONE_RTT (1-RTT keys derived)
    t_closed_ms:    float = 0.0    # CLOSED reached
    total_ms:       float = 0.0

    # Packet number spaces — packets sent per space
    initial_pkts_sent:   int = 0
    handshake_pkts_sent: int = 0
    one_rtt_pkts_sent:   int = 0

    # Streams
    streams_opened:   int = 0
    streams_closed:   int = 0
    bytes_sent:       int = 0
    bytes_recvd:      int = 0

    # Connection
    quic_version:     int  = 0x00000001   # QUIC v1
    dcid:             bytes = b""          # Destination Connection ID
    scid:             bytes = b""          # Source Connection ID
    negotiated_alpn:  str   = ""
    zero_rtt_used:    bool  = False
    migration_count:  int   = 0
    tls_version:      str   = ""
    cipher_suite:     str   = ""

    def as_dict(self) -> dict:
        return {
            "t_initial_ms":      round(self.t_initial_ms, 2),
            "t_handshake_ms":    round(self.t_handshake_ms, 2),
            "t_one_rtt_ms":      round(self.t_one_rtt_ms, 2),
            "total_ms":          round(self.total_ms, 2),
            "initial_pkts_sent": self.initial_pkts_sent,
            "handshake_pkts_sent": self.handshake_pkts_sent,
            "one_rtt_pkts_sent": self.one_rtt_pkts_sent,
            "streams_opened":    self.streams_opened,
            "streams_closed":    self.streams_closed,
            "bytes_sent":        self.bytes_sent,
            "bytes_recvd":       self.bytes_recvd,
            "quic_version":      "0x%08x" % self.quic_version,
            "dcid":              self.dcid.hex() if self.dcid else "",
            "scid":              self.scid.hex() if self.scid else "",
            "negotiated_alpn":   self.negotiated_alpn,
            "zero_rtt_used":     self.zero_rtt_used,
            "migration_count":   self.migration_count,
            "tls_version":       self.tls_version,
            "cipher_suite":      self.cipher_suite,
        }


# ── QUIC packet wire-format helpers (no crypto) ───────────────────────────────

def _rand_bytes(n: int) -> bytes:
    return os.urandom(n)


def _encode_varint(v: int) -> bytes:
    """QUIC variable-length integer encoding (RFC 9000 s.16)."""
    if v < 0x40:
        return bytes([v])
    if v < 0x4000:
        return struct.pack(">H", v | 0x4000)
    if v < 0x40000000:
        return struct.pack(">I", v | 0x80000000)
    return struct.pack(">Q", v | 0xC000000000000000)


def build_quic_initial_packet(
        dcid:        bytes,
        scid:        bytes,
        packet_num:  int   = 0,
        version:     int   = 0x00000001,
        token:       bytes = b"",
        payload:     bytes = b"") -> bytes:
    """
    Build a QUIC Long Header Initial packet (RFC 9000 s.17.2.2).

    NOTE: The payload is not encrypted (no AEAD).  This produces structurally
    valid-looking bytes suitable for PCAP traffic generation against tools that
    do not perform QUIC decryption.  It is NOT a valid QUIC handshake packet.

    Header wire format:
      1 byte  : Header Form (1) | Fixed Bit (1) | Long Packet Type (Initial=00) |
                Reserved (00) | Packet Number Length (LL=00..11)
      4 bytes : Version
      1 byte  : DCID Len
      N bytes : DCID
      1 byte  : SCID Len
      M bytes : SCID
      varint  : Token Length
      P bytes : Token
      varint  : Packet Length (len(payload) + 4)
      4 bytes : Packet Number (simplification: always 4-byte encoding)
      K bytes : Payload (unencrypted)
    """
    pn_len   = 4   # 4-byte packet number (simplification)
    # Header byte: 1100 0011 = Long Header + Fixed + Initial + PN=4 bytes
    hdr_byte = 0xC3
    version_bytes = struct.pack(">I", version)

    dcid_len = len(dcid)
    scid_len = len(scid)

    token_len_bytes = _encode_varint(len(token))
    # packet_length = pn_len + len(payload)
    pkt_len = pn_len + len(payload)
    pkt_len_bytes = _encode_varint(pkt_len)

    pn_bytes = struct.pack(">I", packet_num & 0xFFFFFFFF)

    return (bytes([hdr_byte]) + version_bytes +
            bytes([dcid_len]) + dcid +
            bytes([scid_len]) + scid +
            token_len_bytes + token +
            pkt_len_bytes + pn_bytes + payload)


def build_quic_initial_payload_stub(client_hello_bytes: bytes = b"") -> bytes:
    """
    Build a minimal CRYPTO frame wrapping a ClientHello stub.
    CRYPTO frame type = 0x06, offset = 0.
    """
    # CRYPTO frame: type(1) + offset(varint) + length(varint) + data
    data   = client_hello_bytes or b"\x01\x00\x00\xf0" + b"\x03\x03" + b"\x00" * 32
    frame  = bytes([0x06]) + _encode_varint(0) + _encode_varint(len(data)) + data
    # PADDING to 1200 bytes minimum
    frame += b"\x00" * max(0, 1200 - len(frame))
    return frame


# ── QUICStateMachine ──────────────────────────────────────────────────────────

class QUICStateMachine:
    """
    RFC 9000 QUIC connection state tracker.

    This class does NOT implement QUIC cryptography.  It tracks state
    transitions and exposes KPIs.  For real QUIC connections, pair it with
    aioquic (see HTTP3SessionMachine).

    Parameters
    ----------
    target_ip    : peer IP address
    port         : peer UDP port (default 443)
    alpn         : ALPN protocol list (default ["h3"])
    quic_version : QUIC version to negotiate (default 0x1 = QUICv1)
    zero_rtt     : attempt 0-RTT (early data) if resuming
    ue_id        : label for log lines
    mode         : "live" (real connection via aioquic) |
                   "pcap" (generate PCAP-compatible packets only)
    """

    COMPONENT = "QUICSession"

    def __init__(self,
                 target_ip:    str,
                 port:         int       = 443,
                 alpn:         list      = None,
                 quic_version: int       = 0x00000001,
                 zero_rtt:     bool      = False,
                 ue_id:        str       = "ue0",
                 mode:         str       = "live") -> None:
        self.target_ip    = target_ip
        self.port         = port
        self.alpn         = alpn or ["h3"]
        self.zero_rtt     = zero_rtt
        self.ue_id        = ue_id
        self.mode         = mode.lower()

        self.conn_state   = QUICConnState.IDLE
        self.kpi          = QUICSessionKPI(quic_version=quic_version)
        self._t0          = time.monotonic()
        self._streams:    Dict[int, QUICStreamInfo] = {}

        # Packet number counters per space
        self._pn: Dict[PacketNumberSpace, int] = {
            PacketNumberSpace.INITIAL:   0,
            PacketNumberSpace.HANDSHAKE: 0,
            PacketNumberSpace.ONE_RTT:   0,
        }

        # Generate connection IDs
        self.kpi.dcid = _rand_bytes(8)
        self.kpi.scid = _rand_bytes(8)

    # ── State transitions ─────────────────────────────────────────────────────

    def transition(self, new_state: QUICConnState, detail: str = "") -> None:
        """Advance connection state with logging."""
        old = self.conn_state.value
        self.conn_state = new_state
        now_ms = (time.monotonic() - self._t0) * 1000

        log_transition(self.COMPONENT, self.ue_id, old, new_state.value, detail)

        if new_state == QUICConnState.INITIAL:
            self.kpi.t_initial_ms = now_ms
        elif new_state == QUICConnState.HANDSHAKE:
            self.kpi.t_handshake_ms = now_ms
        elif new_state == QUICConnState.ONE_RTT:
            self.kpi.t_one_rtt_ms = now_ms
        elif new_state == QUICConnState.CLOSED:
            self.kpi.t_closed_ms = now_ms
            self.kpi.total_ms    = now_ms

    # ── Packet number space ───────────────────────────────────────────────────

    def next_packet_number(self, space: PacketNumberSpace) -> int:
        """Return next packet number for the given space and increment counter."""
        pn = self._pn[space]
        self._pn[space] += 1
        if space == PacketNumberSpace.INITIAL:
            self.kpi.initial_pkts_sent += 1
        elif space == PacketNumberSpace.HANDSHAKE:
            self.kpi.handshake_pkts_sent += 1
        elif space == PacketNumberSpace.ONE_RTT:
            self.kpi.one_rtt_pkts_sent += 1
        return pn

    # ── Stream state management ───────────────────────────────────────────────

    def on_stream_opened(self, stream_id: int,
                          bidirectional: bool = True) -> QUICStreamInfo:
        """Called when a new QUIC stream is opened."""
        is_client = (stream_id % 2 == 0)
        info = QUICStreamInfo(
            stream_id           = stream_id,
            is_bidirectional    = bidirectional,
            is_client_initiated = is_client,
            send_state          = QUICStreamSendState.READY,
            recv_state          = QUICStreamRecvState.RECV,
            opened_at_ms        = (time.monotonic() - self._t0) * 1000,
        )
        self._streams[stream_id] = info
        self.kpi.streams_opened += 1
        log("DEBUG", self.COMPONENT,
            "[%s] Stream %d opened (bidi=%s client=%s)" % (
                self.ue_id, stream_id, bidirectional, is_client))
        return info

    def on_stream_data_sent(self, stream_id: int, nbytes: int = 0) -> None:
        """Called when STREAM frame data is sent."""
        info = self._streams.get(stream_id)
        if info and info.send_state == QUICStreamSendState.READY:
            info.send_state = QUICStreamSendState.SEND
            log("DEBUG", self.COMPONENT,
                "[%s] Stream %d -> SEND" % (self.ue_id, stream_id))
        if info:
            info.bytes_sent    += nbytes
            self.kpi.bytes_sent += nbytes

    def on_stream_fin_sent(self, stream_id: int) -> None:
        """Called when FIN is sent on a stream."""
        info = self._streams.get(stream_id)
        if info:
            info.fin_sent  = True
            info.send_state = QUICStreamSendState.DATA_SENT
            log("DEBUG", self.COMPONENT,
                "[%s] Stream %d -> DATA_SENT (FIN sent)" % (self.ue_id, stream_id))

    def on_stream_data_acked(self, stream_id: int) -> None:
        """Called when all STREAM data + FIN is acknowledged by peer."""
        info = self._streams.get(stream_id)
        if info and info.send_state == QUICStreamSendState.DATA_SENT:
            info.send_state  = QUICStreamSendState.DATA_RECVD
            info.closed_at_ms = (time.monotonic() - self._t0) * 1000
            self.kpi.streams_closed += 1
            log("DEBUG", self.COMPONENT,
                "[%s] Stream %d -> DATA_RECVD (all data acked)" % (
                    self.ue_id, stream_id))

    def on_stream_data_received(self, stream_id: int, nbytes: int = 0,
                                 fin: bool = False) -> None:
        """Called when STREAM frame data is received from peer."""
        info = self._streams.get(stream_id)
        if not info:
            info = self.on_stream_opened(stream_id)
        info.bytes_recvd       += nbytes
        self.kpi.bytes_recvd   += nbytes
        if fin and not info.fin_recvd:
            info.fin_recvd = True
            if info.recv_state in (QUICStreamRecvState.RECV,):
                info.recv_state = QUICStreamRecvState.SIZE_KNOWN
                log("DEBUG", self.COMPONENT,
                    "[%s] Stream %d -> SIZE_KNOWN (FIN received)" % (
                        self.ue_id, stream_id))

    def on_stream_data_read(self, stream_id: int) -> None:
        """Called when application reads all stream data."""
        info = self._streams.get(stream_id)
        if info and info.recv_state in (QUICStreamRecvState.SIZE_KNOWN,
                                         QUICStreamRecvState.DATA_RECVD):
            info.recv_state = QUICStreamRecvState.DATA_READ
            log("DEBUG", self.COMPONENT,
                "[%s] Stream %d -> DATA_READ" % (self.ue_id, stream_id))

    def on_stream_reset(self, stream_id: int, side: str = "send") -> None:
        """Called when a stream is reset (RESET_STREAM or STOP_SENDING)."""
        info = self._streams.get(stream_id)
        if info:
            if side == "send":
                info.send_state = QUICStreamSendState.RESET_SENT
            else:
                info.recv_state = QUICStreamRecvState.RESET_RECVD
            log("DEBUG", self.COMPONENT,
                "[%s] Stream %d RESET (%s side)" % (self.ue_id, stream_id, side))

    def on_connection_migration(self, new_ip: str, new_port: int) -> None:
        """Called when connection migration occurs (IP/port change)."""
        self.kpi.migration_count += 1
        log("INFO", self.COMPONENT,
            "[%s] Connection migration #%d -> %s:%d" % (
                self.ue_id, self.kpi.migration_count, new_ip, new_port))

    # ── PCAP packet generation ────────────────────────────────────────────────

    def build_initial_packet(self,
                              tls_client_hello: bytes = b"") -> bytes:
        """
        Build a QUIC Initial packet for PCAP generation.
        Contains a CRYPTO frame wrapping a TLS ClientHello stub.
        No AEAD encryption is applied.
        """
        pn      = self.next_packet_number(PacketNumberSpace.INITIAL)
        payload = build_quic_initial_payload_stub(tls_client_hello)
        pkt     = build_quic_initial_packet(
            dcid       = self.kpi.dcid,
            scid       = self.kpi.scid,
            packet_num = pn,
            version    = self.kpi.quic_version,
            payload    = payload,
        )
        return pkt

    # ── Integration helpers for aioquic ──────────────────────────────────────

    def attach_aioquic_events(self, quic_protocol) -> None:
        """
        Hook into an aioquic QuicConnectionProtocol to receive state-change
        notifications.  Call this after creating the protocol object.

        This patches the protocol's quic_event_received method to intercept
        QuicEvent objects and update our state machine accordingly.
        """
        sm_ref = self
        orig_handler = quic_protocol.quic_event_received

        def patched_handler(event):
            sm_ref._handle_aioquic_event(event)
            return orig_handler(event)

        quic_protocol.quic_event_received = patched_handler

    def _handle_aioquic_event(self, event) -> None:
        """Map aioquic QuicEvent types to our state transitions."""
        try:
            from aioquic.quic.events import (
                ConnectionIdIssued, ConnectionTerminated,
                HandshakeCompleted, PingAcknowledged,
                StreamDataReceived, StreamReset,
            )

            if isinstance(event, HandshakeCompleted):
                self.kpi.tls_version    = getattr(event, "tls_version", "")
                self.kpi.cipher_suite   = getattr(event, "cipher_suite", "")
                self.kpi.negotiated_alpn = getattr(event, "alpn_protocol", "")
                if self.conn_state in (QUICConnState.INITIAL,
                                       QUICConnState.HANDSHAKE):
                    self.transition(QUICConnState.ONE_RTT,
                                    "HandshakeCompleted alpn=%s" % self.kpi.negotiated_alpn)

            elif isinstance(event, StreamDataReceived):
                self.on_stream_data_received(
                    stream_id = event.stream_id,
                    nbytes    = len(event.data),
                    fin       = event.end_stream,
                )
                if event.end_stream:
                    self.on_stream_data_read(event.stream_id)

            elif isinstance(event, StreamReset):
                self.on_stream_reset(event.stream_id, side="recv")

            elif isinstance(event, ConnectionTerminated):
                reason = getattr(event, "reason_phrase", "")
                self.transition(QUICConnState.DRAINING,
                                "ConnectionTerminated: %s" % reason)
                self.transition(QUICConnState.CLOSED, "drain complete")

        except ImportError:
            pass   # aioquic not installed; state updates from caller only

    # ── Accessors ─────────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        return self.conn_state == QUICConnState.ONE_RTT

    @property
    def streams(self) -> Dict[int, QUICStreamInfo]:
        return dict(self._streams)

    def stream_info(self, stream_id: int) -> Optional[QUICStreamInfo]:
        return self._streams.get(stream_id)

    def result(self) -> dict:
        return {
            "ue":         self.ue_id,
            "conn_state": self.conn_state.value,
            "ok":         self.conn_state in (QUICConnState.ONE_RTT,
                                              QUICConnState.CLOSED),
            "streams": {
                sid: {
                    "send": si.send_state.value,
                    "recv": si.recv_state.value,
                    "bytes_sent":  si.bytes_sent,
                    "bytes_recvd": si.bytes_recvd,
                }
                for sid, si in self._streams.items()
            },
            **self.kpi.as_dict(),
        }
