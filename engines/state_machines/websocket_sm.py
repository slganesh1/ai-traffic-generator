"""
WebSocket Session State Machine  (RFC 6455)

Implements a full WebSocket client without external library dependencies:
  1. TCP connect
  2. HTTP/1.1 Upgrade handshake  (Sec-WebSocket-Key / 101 Switching Protocols)
  3. Message exchange loop       (text / binary / ping-pong / fragmented frames)
  4. Graceful close              (Close frame + drain)

Frame format (RFC 6455 §5.2)
─────────────────────────────
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
  +-+-+-+-+-------+-+-------------+-------------------------------+
  |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
  |I|S|S|S|  (4)  |A|     (7)    |             (16/64)           |
  |N|V|V|V|       |S|             |   (if payload len==126/127)   |
  | |1|2|3|       |K|             |                               |
  +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - -+
  |     Extended payload length continued, if payload len == 127  |
  + - - - - - - - +---------------+-------------------------------+
  |               |Masking-key, if MASK set to 1                  |
  +---------------+---------------+-------------------------------+
  | Masking-key (continued)       |          Payload Data         |
  +-------------------------------- - - - - - - - - - - - - - - -+
  :                     Payload Data continued ...                :
  + - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +
  |                     Payload Data continued ...                |
  +---------------------------------------------------------------+

Client frames MUST be masked (MASK=1).
Server frames MUST NOT be masked.

States
------
  TCP_CONNECTING    — 3-way TCP handshake
  WS_UPGRADING      — HTTP Upgrade request sent
  WS_OPEN           — 101 received; full-duplex frame exchange
  WS_CLOSING        — Close frame sent; draining server Close frame
  COMPLETED         — session finished cleanly
  ERROR             — any unrecoverable failure

strict=False   Log errors, return False (load-test mode).
strict=True    Raise WebSocketSessionError (compliance / interop mode).
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import FlowResult, log_transition
from engines.payload_realism import PayloadProfile, build_request_headers, \
    pick_url_path, generate_body


# ── Opcodes (RFC 6455 §11.8) ─────────────────────────────────────────────────

OP_CONTINUATION = 0x0
OP_TEXT         = 0x1
OP_BINARY       = 0x2
OP_CLOSE        = 0x8
OP_PING         = 0x9
OP_PONG         = 0xA

_OP_NAME = {
    OP_CONTINUATION: "CONTINUATION",
    OP_TEXT:         "TEXT",
    OP_BINARY:       "BINARY",
    OP_CLOSE:        "CLOSE",
    OP_PING:         "PING",
    OP_PONG:         "PONG",
}

# Sec-WebSocket-Accept GUID (RFC 6455 §1.3)
_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ── States ────────────────────────────────────────────────────────────────────

class WSState(Enum):
    INIT           = "INIT"
    TCP_CONNECTING = "TCP_CONNECTING"
    WS_UPGRADING   = "WS_UPGRADING"
    WS_OPEN        = "WS_OPEN"
    WS_CLOSING     = "WS_CLOSING"
    COMPLETED      = "COMPLETED"
    ERROR          = "ERROR"


class WebSocketSessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class WSSessionKPI:
    tcp_connect_ms:   float = 0.0
    ws_handshake_ms:  float = 0.0
    messages_sent:    int   = 0
    messages_received: int  = 0
    bytes_sent:       int   = 0
    bytes_received:   int   = 0
    pings_sent:       int   = 0
    pongs_received:   int   = 0
    total_ms:         float = 0.0

    def as_dict(self) -> dict:
        return {
            "tcp_connect_ms":    round(self.tcp_connect_ms, 2),
            "ws_handshake_ms":   round(self.ws_handshake_ms, 2),
            "messages_sent":     self.messages_sent,
            "messages_received": self.messages_received,
            "bytes_sent":        self.bytes_sent,
            "bytes_received":    self.bytes_received,
            "pings_sent":        self.pings_sent,
            "pongs_received":    self.pongs_received,
            "total_ms":          round(self.total_ms, 2),
        }


# ── Frame encoder / decoder ───────────────────────────────────────────────────

def _mask(payload: bytes, key: bytes) -> bytes:
    """Apply (or reverse) a 4-byte XOR masking key to payload."""
    masked = bytearray(len(payload))
    for i, b in enumerate(payload):
        masked[i] = b ^ key[i % 4]
    return bytes(masked)


def _encode_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    """Build a masked client WebSocket frame."""
    mask_key = os.urandom(4)
    masked   = _mask(payload, mask_key)
    length   = len(payload)

    byte0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    if length < 126:
        byte1 = 0x80 | length
        header = struct.pack("!BB", byte0, byte1) + mask_key
    elif length < 65536:
        byte1 = 0x80 | 126
        header = struct.pack("!BBH", byte0, byte1, length) + mask_key
    else:
        byte1 = 0x80 | 127
        header = struct.pack("!BBQ", byte0, byte1, length) + mask_key

    return header + masked


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError(f"Connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _decode_frame(sock: socket.socket) -> tuple[int, bytes, bool]:
    """
    Read one WebSocket frame from sock.
    Returns (opcode, payload_bytes, fin_flag).
    Server frames are unmasked by spec.
    """
    header2 = _recv_exactly(sock, 2)
    byte0, byte1 = header2[0], header2[1]

    fin    = bool(byte0 & 0x80)
    opcode = byte0 & 0x0F
    masked = bool(byte1 & 0x80)   # server MUST NOT mask; warn if it does
    length = byte1 & 0x7F

    if length == 126:
        length = struct.unpack("!H", _recv_exactly(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exactly(sock, 8))[0]

    mask_key = _recv_exactly(sock, 4) if masked else b""
    payload  = _recv_exactly(sock, length)

    if masked:
        payload = _mask(payload, mask_key)

    return opcode, payload, fin


# ── State machine ─────────────────────────────────────────────────────────────

class WebSocketSessionMachine:
    """
    Full WebSocket client session (RFC 6455).

    Parameters
    ----------
    target_ip        : server IP
    port             : TCP port (default 80)
    path             : WebSocket endpoint path (default /)
    host             : Host header (default target_ip)
    subprotocols     : list of Sec-WebSocket-Protocol values (default [])
    messages         : list of (opcode, payload) pairs to send after handshake
                       If empty, sends one TEXT "ping" message and waits for reply.
    ping_interval    : send a PING every N messages if > 0 (default 0)
    timeout          : socket timeout in seconds (default 5.0)
    strict           : True = raise on error
    payload_profile  : PayloadProfile for realistic upgrade headers
    ue_id            : label for log lines
    """

    COMPONENT = "WebSocketSession"

    def __init__(self,
                 target_ip:       str,
                 port:            int                      = 80,
                 path:            str                      = "/",
                 host:            str                      = "",
                 subprotocols:    list[str]                = None,
                 messages:        list[tuple[int, bytes]]  = None,
                 ping_interval:   int                      = 0,
                 timeout:         float                    = 5.0,
                 strict:          bool                     = False,
                 payload_profile: Optional[PayloadProfile] = None,
                 ue_id:           str                      = "ue0"):

        self.target_ip      = target_ip
        self.port           = port
        self.path           = path
        self.host           = host or target_ip
        self.subprotocols   = subprotocols or []
        self.messages       = messages or [(OP_TEXT, b'{"type":"ping","id":1}')]
        self.ping_interval  = ping_interval
        self.timeout        = timeout
        self.strict         = strict
        self.payload_profile = payload_profile
        self.ue_id          = ue_id

        self.state  = WSState.INIT
        self.kpi    = WSSessionKPI()
        self._sock: Optional[socket.socket] = None
        self._t0    = 0.0

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        self._t0 = time.monotonic()
        try:
            if not self._tcp_connect():
                return False
            if not self._ws_upgrade():
                return False
            ok = self._message_loop()
            self._ws_close()
            if ok:
                self._set_state(WSState.COMPLETED,
                                f"msgs_sent={self.kpi.messages_sent} "
                                f"msgs_recv={self.kpi.messages_received} "
                                f"total={self.kpi.total_ms:.0f}ms")
            return ok

        except WebSocketSessionError:
            raise
        except Exception as exc:
            self._set_state(WSState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise WebSocketSessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000
            self._close_socket()

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _set_state(self, new: WSState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _tcp_connect(self) -> bool:
        self._set_state(WSState.TCP_CONNECTING, f"{self.target_ip}:{self.port}")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)

        t0 = time.monotonic()
        try:
            sock.connect((self.target_ip, self.port))
        except (ConnectionRefusedError, OSError) as exc:
            sock.close()
            self._set_state(WSState.ERROR, f"connect failed: {exc}")
            if self.strict:
                raise WebSocketSessionError(str(exc)) from exc
            return False

        self.kpi.tcp_connect_ms = (time.monotonic() - t0) * 1000
        self._sock = sock
        increment_packets()
        self._set_state(WSState.WS_UPGRADING,
                        f"connected in {self.kpi.tcp_connect_ms:.1f}ms")
        return True

    def _ws_upgrade(self) -> bool:
        """Send HTTP/1.1 Upgrade request; validate 101 response."""
        # Generate a 16-byte nonce for Sec-WebSocket-Key
        ws_key     = base64.b64encode(os.urandom(16)).decode()
        accept_exp = base64.b64encode(
            hashlib.sha1(ws_key.encode() + _WS_GUID).digest()
        ).decode()

        # Build upgrade request
        req_path = self.path
        if self.payload_profile and req_path == "/":
            req_path = pick_url_path("web")

        lines = [
            f"GET {req_path} HTTP/1.1",
            f"Host: {self.host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]

        if self.subprotocols:
            lines.append(f"Sec-WebSocket-Protocol: {', '.join(self.subprotocols)}")

        # Inject realistic headers when profile supplied (skip upgrade-breaking ones)
        if self.payload_profile:
            from engines.payload_realism import build_request_headers
            extra = build_request_headers(
                self.payload_profile, host=self.host, method="GET", path=req_path,
            )
            skip = {"host", "connection", "upgrade", "sec-websocket-key",
                    "sec-websocket-version", "sec-websocket-protocol",
                    "content-length", "content-type", "content-encoding",
                    "transfer-encoding"}
            for k, v in extra.items():
                if k.lower() not in skip:
                    lines.append(f"{k}: {v}")

        lines += ["", ""]
        req_bytes = "\r\n".join(lines).encode("iso-8859-1")

        t0 = time.monotonic()
        try:
            self._sock.sendall(req_bytes)
            increment_packets()
            capture("WebSocket", self.target_ip, self.port, req_bytes, {"event": "Upgrade"})

            # Read response headers
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                chunk = self._sock.recv(4096)
                if not chunk:
                    raise OSError("Connection closed during upgrade")
                raw.extend(chunk)
                if len(raw) > 65536:
                    raise OSError("Upgrade response too large")
        except OSError as exc:
            self._set_state(WSState.ERROR, f"upgrade send/recv failed: {exc}")
            if self.strict:
                raise WebSocketSessionError(str(exc)) from exc
            return False

        self.kpi.ws_handshake_ms = (time.monotonic() - t0) * 1000

        # Parse status line
        text = raw.decode("iso-8859-1")
        status_line = text.split("\r\n")[0]
        if "101" not in status_line:
            self._set_state(WSState.ERROR,
                            f"expected 101, got: {status_line!r}")
            if self.strict:
                raise WebSocketSessionError(f"WS upgrade failed: {status_line}")
            return False

        # Validate Sec-WebSocket-Accept
        headers_raw = {}
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers_raw[k.strip().lower()] = v.strip()

        accept_got = headers_raw.get("sec-websocket-accept", "")
        if accept_got and accept_got != accept_exp:
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}] Sec-WebSocket-Accept mismatch "
                f"(got={accept_got!r} expected={accept_exp!r})")

        self._set_state(WSState.WS_OPEN,
                        f"WS handshake {self.kpi.ws_handshake_ms:.1f}ms")
        return True

    def _message_loop(self) -> bool:
        """Send all configured messages; handle PONG and server TEXT/BINARY replies."""
        for idx, (opcode, payload) in enumerate(self.messages):
            # Optionally send a PING before this message
            if self.ping_interval > 0 and idx > 0 and (idx % self.ping_interval) == 0:
                self._send_frame(OP_PING, b"keepalive")
                self.kpi.pings_sent += 1

            self._send_frame(opcode, payload)
            self.kpi.messages_sent += 1
            self.kpi.bytes_sent    += len(payload)

            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}]  sent {_OP_NAME.get(opcode, hex(opcode))} "
                f"payload={len(payload)}B")

            # Wait for one server reply
            try:
                svr_opcode, svr_payload, svr_fin = _decode_frame(self._sock)
            except (OSError, socket.timeout) as exc:
                self._set_state(WSState.ERROR, f"recv error: {exc}")
                if self.strict:
                    raise WebSocketSessionError(str(exc)) from exc
                return False

            if svr_opcode == OP_PONG:
                self.kpi.pongs_received += 1
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}]  PONG received payload={len(svr_payload)}B")
                # After PONG, still wait for the data reply if we sent a data frame
                if opcode in (OP_TEXT, OP_BINARY):
                    try:
                        svr_opcode, svr_payload, svr_fin = _decode_frame(self._sock)
                    except (OSError, socket.timeout) as exc:
                        # Non-fatal: server may not send a data reply
                        log("DEBUG", self.COMPONENT,
                            f"[{self.ue_id}]  no data reply after PONG: {exc}")
                        continue

            if svr_opcode == OP_CLOSE:
                self._set_state(WSState.WS_CLOSING,
                                "server initiated close")
                # Echo the Close frame
                self._send_frame(OP_CLOSE, svr_payload)
                return True

            if svr_opcode in (OP_TEXT, OP_BINARY):
                self.kpi.messages_received += 1
                self.kpi.bytes_received    += len(svr_payload)
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}]  recv {_OP_NAME.get(svr_opcode, hex(svr_opcode))} "
                    f"payload={len(svr_payload)}B  fin={svr_fin}")

            elif svr_opcode == OP_PING:
                # Must respond with PONG immediately (RFC 6455 §5.5.3)
                self._send_frame(OP_PONG, svr_payload)

        return True

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        frame = _encode_frame(opcode, payload)
        self._sock.sendall(frame)
        increment_packets()
        capture("WebSocket", "", 0, frame[:32], {"op": _OP_NAME.get(opcode, hex(opcode))})

    def _ws_close(self) -> None:
        """Send a Close frame (status 1000 = normal closure) and drain."""
        if self._sock is None or self.state in (WSState.COMPLETED, WSState.ERROR):
            return
        if self.state != WSState.WS_CLOSING:
            self._set_state(WSState.WS_CLOSING)
        try:
            close_payload = struct.pack("!H", 1000)  # status = normal closure
            self._send_frame(OP_CLOSE, close_payload)
            # Drain server Close frame (best-effort, 1 s window)
            self._sock.settimeout(1.0)
            try:
                _decode_frame(self._sock)
            except (OSError, socket.timeout):
                pass
        except OSError:
            pass

    def _close_socket(self) -> None:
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
            "ok":    self.state == WSState.COMPLETED,
            **self.kpi.as_dict(),
        }
