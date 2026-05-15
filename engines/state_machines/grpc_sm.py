"""
gRPC Session State Machine

Implements a full gRPC client over HTTP/2 following the gRPC Wire Protocol
(https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md).

Wire format
-----------
  gRPC messages are framed inside HTTP/2 DATA frames as:

      ┌──────────────────────────────────────────────────────┐
      │  Compressed-Flag  (1 byte)  : 0 = uncompressed       │
      │  Message-Length   (4 bytes) : big-endian uint32       │
      │  Message          (N bytes) : serialised protobuf     │
      └──────────────────────────────────────────────────────┘

  Each unary RPC uses a single HTTP/2 stream:
    HEADERS  (end_headers=True)  → request metadata
    DATA     (end_stream=True)   → length-prefixed protobuf message
    ← HEADERS                   → response metadata  (:status, grpc-status)
    ← DATA                       → length-prefixed protobuf response
    ← HEADERS  (trailers)        → grpc-status, grpc-message

  Server-streaming RPCs receive multiple DATA frames before trailers.

Protobuf handling
-----------------
  This engine operates at the wire level and is schema-agnostic.
  Callers supply:
    - pre-encoded protobuf bytes for the request (or a raw bytes blob)
    - service/method path  (e.g.  /helloworld.Greeter/SayHello)
  Response bytes are returned as-is in the KPI / result dict.

Dependencies
------------
    pip install h2         (same as HTTP/2 state machine)

strict=False   Log errors, return False (load-test mode).
strict=True    Raise GRPCSessionError.
"""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import log_transition
from engines.payload_realism import PayloadProfile, generate_body

# ── Optional h2 ──────────────────────────────────────────────────────────────
try:
    from h2.connection import H2Connection
    from h2.config import H2Configuration
    from h2.events import (
        ResponseReceived, DataReceived, StreamEnded,
        WindowUpdated, SettingsAcknowledged, ConnectionTerminated,
    )
    _H2_AVAILABLE = True
except ImportError:
    _H2_AVAILABLE = False


# ── gRPC status codes (gRPC spec §A.4) ───────────────────────────────────────

GRPC_OK                  = 0
GRPC_CANCELLED           = 1
GRPC_UNKNOWN             = 2
GRPC_INVALID_ARGUMENT    = 3
GRPC_DEADLINE_EXCEEDED   = 4
GRPC_NOT_FOUND           = 5
GRPC_ALREADY_EXISTS      = 6
GRPC_PERMISSION_DENIED   = 7
GRPC_UNAUTHENTICATED     = 16

_GRPC_STATUS_NAME = {
    0: "OK", 1: "CANCELLED", 2: "UNKNOWN", 3: "INVALID_ARGUMENT",
    4: "DEADLINE_EXCEEDED", 5: "NOT_FOUND", 6: "ALREADY_EXISTS",
    7: "PERMISSION_DENIED", 8: "RESOURCE_EXHAUSTED", 9: "FAILED_PRECONDITION",
    10: "ABORTED", 11: "OUT_OF_RANGE", 12: "UNIMPLEMENTED",
    13: "INTERNAL", 14: "UNAVAILABLE", 15: "DATA_LOSS", 16: "UNAUTHENTICATED",
}


# ── States ────────────────────────────────────────────────────────────────────

class GRPCState(Enum):
    INIT            = "INIT"
    TCP_CONNECTING  = "TCP_CONNECTING"
    TCP_ESTABLISHED = "TCP_ESTABLISHED"
    H2_PREFACE      = "H2_PREFACE"
    H2_SETTINGS_ACK = "H2_SETTINGS_ACK"
    GRPC_REQUESTING = "GRPC_REQUESTING"
    GRPC_RECEIVING  = "GRPC_RECEIVING"
    TCP_CLOSING     = "TCP_CLOSING"
    COMPLETED       = "COMPLETED"
    ERROR           = "ERROR"


class GRPCSessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class GRPCSessionKPI:
    tcp_connect_ms:  float = 0.0
    h2_handshake_ms: float = 0.0
    ttfb_ms:         float = 0.0
    total_ms:        float = 0.0
    grpc_status:     int   = -1     # -1 = not received
    bytes_sent:      int   = 0
    bytes_received:  int   = 0
    rpcs_completed:  int   = 0

    @property
    def grpc_status_name(self) -> str:
        return _GRPC_STATUS_NAME.get(self.grpc_status, f"UNKNOWN({self.grpc_status})")

    def as_dict(self) -> dict:
        return {
            "tcp_connect_ms":  round(self.tcp_connect_ms, 2),
            "h2_handshake_ms": round(self.h2_handshake_ms, 2),
            "ttfb_ms":         round(self.ttfb_ms, 2),
            "total_ms":        round(self.total_ms, 2),
            "grpc_status":     self.grpc_status,
            "grpc_status_name": self.grpc_status_name,
            "bytes_sent":      self.bytes_sent,
            "bytes_received":  self.bytes_received,
            "rpcs_completed":  self.rpcs_completed,
        }


# ── gRPC framing helpers ──────────────────────────────────────────────────────

def grpc_encode(message: bytes, compressed: bool = False) -> bytes:
    """Wrap raw bytes in a gRPC length-prefix frame."""
    flag = b"\x01" if compressed else b"\x00"
    return flag + struct.pack(">I", len(message)) + message


def grpc_decode_frames(data: bytes) -> list[tuple[bool, bytes]]:
    """
    Parse all complete gRPC frames from a byte buffer.
    Returns list of (compressed_flag, message_bytes).
    Incomplete trailing bytes are silently dropped (caller should buffer).
    """
    frames = []
    pos = 0
    while pos + 5 <= len(data):
        compressed = bool(data[pos])
        length     = struct.unpack(">I", data[pos + 1: pos + 5])[0]
        end        = pos + 5 + length
        if end > len(data):
            break
        frames.append((compressed, data[pos + 5: end]))
        pos = end
    return frames


# ── State machine ─────────────────────────────────────────────────────────────

class GRPCSessionMachine:
    """
    gRPC unary + server-streaming client over HTTP/2.

    Parameters
    ----------
    target_ip            : server IP
    port                 : TCP port (default 50051)
    service_path         : full gRPC method path  e.g. /pkg.Service/Method
    request_bytes        : pre-encoded protobuf bytes for the request
                           If None/empty and method is unary, a synthetic
                           payload is generated from payload_profile.
    authority            : :authority pseudo-header (default target_ip:port)
    metadata             : extra gRPC metadata as {name: value}
    timeout_ms           : gRPC deadline in milliseconds (default 5000)
    socket_timeout       : TCP socket timeout seconds (default 5.0)
    strict               : True = raise on error
    streaming            : True = server-streaming RPC (collect all DATA frames)
    rpcs_per_session     : run N unary RPCs on the same H2 connection (default 1)
    payload_profile      : PayloadProfile for synthetic request bodies
    ue_id                : label for log lines
    """

    COMPONENT = "GRPCSession"

    def __init__(self,
                 target_ip:        str,
                 port:             int                      = 50051,
                 service_path:     str                      = "/grpc.health.v1.Health/Check",
                 request_bytes:    bytes                    = b"",
                 authority:        str                      = "",
                 metadata:         dict                     = None,
                 timeout_ms:       int                      = 5000,
                 socket_timeout:   float                    = 5.0,
                 strict:           bool                     = False,
                 streaming:        bool                     = False,
                 rpcs_per_session: int                      = 1,
                 payload_profile:  Optional[PayloadProfile] = None,
                 ue_id:            str                      = "ue0"):

        if not _H2_AVAILABLE:
            raise RuntimeError(
                "h2 library is required for gRPC. Run: pip install h2"
            )

        self.target_ip        = target_ip
        self.port             = port
        self.service_path     = service_path
        self.request_bytes    = request_bytes
        self.authority        = authority or f"{target_ip}:{port}"
        self.metadata         = metadata or {}
        self.timeout_ms       = timeout_ms
        self.socket_timeout   = socket_timeout
        self.strict           = strict
        self.streaming        = streaming
        self.rpcs_per_session = max(1, rpcs_per_session)
        self.payload_profile  = payload_profile
        self.ue_id            = ue_id

        self.state  = GRPCState.INIT
        self.kpi    = GRPCSessionKPI()
        self._sock: Optional[socket.socket] = None
        self._conn: Optional[H2Connection]  = None
        self._t0    = 0.0

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        self._t0 = time.monotonic()
        try:
            if not self._tcp_connect():
                return False
            if not self._h2_handshake():
                return False

            for rpc_idx in range(self.rpcs_per_session):
                stream_id = rpc_idx * 2 + 1   # 1, 3, 5 …
                ok = self._do_rpc(stream_id)
                if not ok:
                    return False
                self.kpi.rpcs_completed += 1

            self._close()
            success = self.kpi.grpc_status == GRPC_OK
            self._set_state(
                GRPCState.COMPLETED,
                f"gRPC {self.kpi.grpc_status_name} "
                f"rpcs={self.kpi.rpcs_completed} "
                f"total={self.kpi.total_ms:.0f}ms",
            )
            return success

        except GRPCSessionError:
            raise
        except Exception as exc:
            self._set_state(GRPCState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise GRPCSessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000
            self._close()

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _set_state(self, new: GRPCState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _tcp_connect(self) -> bool:
        self._set_state(GRPCState.TCP_CONNECTING, f"{self.target_ip}:{self.port}")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.socket_timeout)

        t0 = time.monotonic()
        try:
            sock.connect((self.target_ip, self.port))
        except (ConnectionRefusedError, OSError) as exc:
            sock.close()
            self._set_state(GRPCState.ERROR, f"connect failed: {exc}")
            if self.strict:
                raise GRPCSessionError(f"TCP connect failed: {exc}") from exc
            return False

        self.kpi.tcp_connect_ms = (time.monotonic() - t0) * 1000
        self._sock = sock
        increment_packets()
        self._set_state(GRPCState.TCP_ESTABLISHED,
                        f"connected in {self.kpi.tcp_connect_ms:.1f}ms")
        return True

    def _h2_handshake(self) -> bool:
        self._set_state(GRPCState.H2_PREFACE, "sending client preface")
        cfg  = H2Configuration(client_side=True, header_encoding="utf-8")
        conn = H2Connection(config=cfg)
        conn.initiate_connection()
        self._sock.sendall(conn.data_to_send(65535))
        self._conn = conn

        t0 = time.monotonic()
        try:
            raw = self._recv_some()
            if not raw:
                self._set_state(GRPCState.ERROR, "no server preface")
                return False
            conn.receive_data(raw)
            flush = conn.data_to_send(65535)
            if flush:
                self._sock.sendall(flush)
        except OSError as exc:
            self._set_state(GRPCState.ERROR, f"H2 preface failed: {exc}")
            if self.strict:
                raise GRPCSessionError(str(exc)) from exc
            return False

        self.kpi.h2_handshake_ms = (time.monotonic() - t0) * 1000
        self._set_state(GRPCState.H2_SETTINGS_ACK,
                        f"H2 handshake {self.kpi.h2_handshake_ms:.1f}ms")
        return True

    def _build_request_message(self) -> bytes:
        """Return the raw protobuf bytes to send (or a synthetic payload)."""
        if self.request_bytes:
            return self.request_bytes

        # Generate a synthetic payload
        if self.payload_profile:
            body, _ = generate_body(
                self.payload_profile.size_profile, "binary"
            )
            return body

        # Minimal synthetic request — valid field 1 (varint) in protobuf
        # field tag 0x08 = field 1, type varint; value 1
        return b"\x08\x01"

    def _build_h2_headers(self, stream_id: int) -> list[tuple[str, str]]:
        """Build the HTTP/2 request headers per gRPC spec."""
        headers = [
            (":method",       "POST"),
            (":path",         self.service_path),
            (":scheme",       "http"),
            (":authority",    self.authority),
            ("content-type",  "application/grpc"),
            ("te",            "trailers"),
            ("grpc-encoding", "identity"),
            ("user-agent",    "grpc-python-AI-TrafficGen/1.0"),
        ]
        if self.timeout_ms > 0:
            headers.append(("grpc-timeout", f"{self.timeout_ms}m"))

        for k, v in self.metadata.items():
            headers.append((k.lower(), str(v)))

        return headers

    def _do_rpc(self, stream_id: int) -> bool:
        """Send one gRPC unary (or server-streaming) RPC on stream_id."""
        conn    = self._conn
        msg_raw = self._build_request_message()
        framed  = grpc_encode(msg_raw)
        headers = self._build_h2_headers(stream_id)

        self._set_state(GRPCState.GRPC_REQUESTING,
                        f"stream={stream_id}  path={self.service_path}")
        t_sent = time.monotonic()
        try:
            conn.send_headers(stream_id=stream_id, headers=headers,
                              end_stream=False)
            conn.send_data(stream_id=stream_id, data=framed, end_stream=True)
            self._sock.sendall(conn.data_to_send(65535))
        except OSError as exc:
            self._set_state(GRPCState.ERROR, f"send failed: {exc}")
            if self.strict:
                raise GRPCSessionError(str(exc)) from exc
            return False

        self.kpi.bytes_sent += len(framed)
        increment_packets()
        capture("gRPC", self.target_ip, self.port,
            f"POST {self.service_path} stream={stream_id} req={len(msg_raw)}B".encode())

        # ── Receive ───────────────────────────────────────────────────────────
        self._set_state(GRPCState.GRPC_RECEIVING, f"stream={stream_id}")
        resp_data    = bytearray()
        grpc_status  = -1
        grpc_message = ""
        t_first_byte: Optional[float] = None

        try:
            while True:
                raw = self._recv_some()
                if not raw:
                    break
                if t_first_byte is None:
                    t_first_byte = time.monotonic()

                events = conn.receive_data(raw)
                flush  = conn.data_to_send(65535)
                if flush:
                    self._sock.sendall(flush)

                stream_done = False
                for event in events:
                    if isinstance(event, ResponseReceived) \
                            and event.stream_id == stream_id:
                        hdrs = dict(event.headers)
                        # Initial metadata
                        if "grpc-status" in hdrs:
                            grpc_status  = int(hdrs["grpc-status"])
                            grpc_message = hdrs.get("grpc-message", "")
                        if event.stream_ended:
                            stream_done = True

                    elif isinstance(event, DataReceived) \
                            and event.stream_id == stream_id:
                        resp_data.extend(event.data)
                        conn.acknowledge_received_data(
                            event.flow_controlled_length, stream_id
                        )
                        flush2 = conn.data_to_send(65535)
                        if flush2:
                            self._sock.sendall(flush2)

                    elif isinstance(event, StreamEnded) \
                            and event.stream_id == stream_id:
                        stream_done = True

                    elif isinstance(event, ConnectionTerminated):
                        stream_done = True
                        break

                if stream_done:
                    break

        except socket.timeout:
            self._set_state(GRPCState.ERROR, "response timeout")
            if self.strict:
                raise GRPCSessionError("Response timeout") from None
            return False
        except OSError as exc:
            self._set_state(GRPCState.ERROR, f"recv error: {exc}")
            if self.strict:
                raise GRPCSessionError(str(exc)) from exc
            return False

        t_done = time.monotonic()
        self.kpi.ttfb_ms       = ((t_first_byte or t_done) - t_sent) * 1000
        self.kpi.bytes_received += len(resp_data)

        # Parse gRPC frames from accumulated DATA bytes
        frames = grpc_decode_frames(bytes(resp_data))

        # Extract grpc-status from trailers if not already in initial headers
        # (trailers arrive in a HEADERS frame with END_STREAM — h2 surfaces them
        # via ResponseReceived with stream_ended=True; status already parsed above)
        if grpc_status == -1:
            grpc_status = GRPC_UNKNOWN

        self.kpi.grpc_status = grpc_status

        capture("gRPC", self.target_ip, self.port,
            f"{_GRPC_STATUS_NAME.get(grpc_status, grpc_status)} frames={len(frames)} bytes={len(resp_data)}B stream={stream_id}".encode())
        log("DEBUG", self.COMPONENT,
            f"[{self.ue_id}]  gRPC {_GRPC_STATUS_NAME.get(grpc_status, grpc_status)}"
            f"  frames={len(frames)}"
            f"  bytes={len(resp_data)}B"
            f"  ttfb={self.kpi.ttfb_ms:.1f}ms"
            + (f"  message={grpc_message!r}" if grpc_message else ""))

        if grpc_status != GRPC_OK and grpc_status != -1:
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}]  gRPC non-OK: "
                f"{_GRPC_STATUS_NAME.get(grpc_status, grpc_status)} "
                f"— {grpc_message!r}")

        return True   # transport succeeded (caller checks grpc_status for app-level success)

    def _recv_some(self, bufsize: int = 65535) -> bytes:
        try:
            self._sock.settimeout(self.socket_timeout)
            return self._sock.recv(bufsize)
        except socket.timeout:
            return b""

    def _close(self) -> None:
        if self._conn and self._sock:
            try:
                self._conn.close_connection()
                self._sock.sendall(self._conn.data_to_send(65535))
            except OSError:
                pass
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def result(self) -> dict:
        return {
            "ue":    self.ue_id,
            "state": self.state.value,
            "ok":    self.state == GRPCState.COMPLETED and self.kpi.grpc_status == GRPC_OK,
            **self.kpi.as_dict(),
        }
