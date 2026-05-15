"""
HTTP/2 Session State Machine

Implements a full HTTP/2 client flow over a raw TCP socket using the `h2`
library for HPACK header compression and binary framing.

Flow
----
  TCP_CONNECTING   — OS 3-way handshake
  H2_PREFACE       — client connection preface + SETTINGS frame
  H2_SETTINGS_ACK  — server SETTINGS received + ACK sent back
  H2_REQUESTING    — HEADERS frame (+ optional DATA frames) sent on stream 1
  H2_RECEIVING     — collect HEADERS + DATA events; handle WINDOW_UPDATE
  TCP_CLOSING      — GOAWAY sent, socket closed
  COMPLETED        — KPIs recorded

Multiplexing
------------
  Each run_full_flow() call opens ONE logical stream (stream_id=1).
  For concurrent stream benchmarks set requests_per_session > 1; each
  additional request re-uses the same TCP connection on a new odd stream ID.

strict=False (default)   On any error: record TIMEOUT/ERROR result, return False.
strict=True              Raises HTTP2SessionError so the caller can abort the batch.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import FlowResult, log_transition
from engines.payload_realism import PayloadProfile, build_request_headers, \
    pick_url_path, generate_body, decompress

# ── Optional h2 import ────────────────────────────────────────────────────────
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


# ── States ────────────────────────────────────────────────────────────────────

class HTTP2State(Enum):
    INIT            = "INIT"
    TCP_CONNECTING  = "TCP_CONNECTING"
    TCP_ESTABLISHED = "TCP_ESTABLISHED"
    H2_PREFACE      = "H2_PREFACE"
    H2_SETTINGS_ACK = "H2_SETTINGS_ACK"
    H2_REQUESTING   = "H2_REQUESTING"
    H2_RECEIVING    = "H2_RECEIVING"
    TCP_CLOSING     = "TCP_CLOSING"
    COMPLETED       = "COMPLETED"
    ERROR           = "ERROR"


class HTTP2SessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class HTTP2SessionKPI:
    tcp_connect_ms:  float = 0.0
    h2_handshake_ms: float = 0.0   # preface → SETTINGS_ACK
    ttfb_ms:         float = 0.0
    transfer_ms:     float = 0.0
    total_ms:        float = 0.0
    http_status:     int   = 0
    bytes_received:  int   = 0
    streams_opened:  int   = 0

    def as_dict(self) -> dict:
        return {
            "tcp_connect_ms":  round(self.tcp_connect_ms, 2),
            "h2_handshake_ms": round(self.h2_handshake_ms, 2),
            "ttfb_ms":         round(self.ttfb_ms, 2),
            "transfer_ms":     round(self.transfer_ms, 2),
            "total_ms":        round(self.total_ms, 2),
            "http_status":     self.http_status,
            "bytes_received":  self.bytes_received,
            "streams_opened":  self.streams_opened,
        }


# ── State machine ─────────────────────────────────────────────────────────────

class HTTP2SessionMachine:
    """
    Full HTTP/2 client over a raw TCP socket.

    Parameters
    ----------
    target_ip            : server IP
    port                 : TCP port (default 80; use 443 for h2 over TLS externally)
    method               : HTTP verb (default GET)
    path                 : request path (default /)
    host                 : :authority pseudo-header (default target_ip)
    extra_headers        : extra headers as {name: value} — names must be lowercase
    body                 : request body bytes
    timeout              : socket timeout in seconds
    strict               : True = raise on error
    requests_per_session : reuse TCP+H2 connection for N requests on N streams
    ue_id                : label for log lines
    payload_profile      : PayloadProfile for realistic headers/paths/bodies
    """

    COMPONENT = "HTTP2Session"

    def __init__(self,
                 target_ip:            str,
                 port:                 int                      = 80,
                 method:               str                      = "GET",
                 path:                 str                      = "/",
                 host:                 str                      = "",
                 extra_headers:        dict                     = None,
                 body:                 bytes                    = b"",
                 timeout:              float                    = 5.0,
                 strict:               bool                     = False,
                 requests_per_session: int                      = 1,
                 ue_id:                str                      = "ue0",
                 payload_profile:      Optional[PayloadProfile] = None):

        if not _H2_AVAILABLE:
            raise RuntimeError(
                "h2 library is required for HTTP/2. Run: pip install h2"
            )

        self.target_ip            = target_ip
        self.port                 = port
        self.method               = method.upper()
        self.path                 = path
        self.host                 = host or target_ip
        self.extra_headers        = extra_headers or {}
        self.body                 = body
        self.timeout              = timeout
        self.strict               = strict
        self.requests_per_session = max(1, requests_per_session)
        self.ue_id                = ue_id
        self.payload_profile      = payload_profile

        self.state  = HTTP2State.INIT
        self.kpi    = HTTP2SessionKPI()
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

            final_status = 0
            for req_idx in range(self.requests_per_session):
                stream_id = req_idx * 2 + 1   # 1, 3, 5 …
                status = self._do_request(stream_id)
                if status < 0:
                    return False
                final_status = status
                self.kpi.streams_opened += 1

            self._close()
            success = 200 <= final_status < 300
            self._set_state(HTTP2State.COMPLETED,
                            f"HTTP/2 {final_status} "
                            f"body={self.kpi.bytes_received}B "
                            f"total={self.kpi.total_ms:.0f}ms")
            return success

        except HTTP2SessionError:
            raise
        except Exception as exc:
            self._set_state(HTTP2State.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise HTTP2SessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000
            self._close()

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _set_state(self, new: HTTP2State, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _tcp_connect(self) -> bool:
        self._set_state(HTTP2State.TCP_CONNECTING, f"{self.target_ip}:{self.port}")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)

        t0 = time.monotonic()
        try:
            sock.connect((self.target_ip, self.port))
        except (ConnectionRefusedError, OSError) as exc:
            sock.close()
            self._set_state(HTTP2State.ERROR, f"connect failed: {exc}")
            if self.strict:
                raise HTTP2SessionError(f"TCP connect failed: {exc}") from exc
            return False

        self.kpi.tcp_connect_ms = (time.monotonic() - t0) * 1000
        self._sock = sock
        increment_packets()
        self._set_state(HTTP2State.TCP_ESTABLISHED,
                        f"connected in {self.kpi.tcp_connect_ms:.1f}ms")
        return True

    def _h2_handshake(self) -> bool:
        """Send client connection preface + initial SETTINGS; wait for server SETTINGS."""
        self._set_state(HTTP2State.H2_PREFACE, "sending client preface")
        cfg  = H2Configuration(client_side=True, header_encoding="utf-8")
        conn = H2Connection(config=cfg)
        conn.initiate_connection()
        self._sock.sendall(conn.data_to_send(65535))
        self._conn = conn

        t0 = time.monotonic()
        try:
            # Wait for server preface (SETTINGS frame)
            self._sock.settimeout(self.timeout)
            raw = self._recv_some()
            if not raw:
                self._set_state(HTTP2State.ERROR, "no server preface")
                return False
            events = conn.receive_data(raw)
            flush = conn.data_to_send(65535)
            if flush:
                self._sock.sendall(flush)
        except OSError as exc:
            self._set_state(HTTP2State.ERROR, f"H2 handshake failed: {exc}")
            if self.strict:
                raise HTTP2SessionError(str(exc)) from exc
            return False

        self.kpi.h2_handshake_ms = (time.monotonic() - t0) * 1000
        self._set_state(HTTP2State.H2_SETTINGS_ACK,
                        f"H2 handshake {self.kpi.h2_handshake_ms:.1f}ms")
        return True

    def _build_h2_headers(self, stream_id: int,
                          path: str, body: bytes) -> list[tuple[str, str]]:
        """Build the HTTP/2 pseudo-headers + regular headers list."""
        profile = self.payload_profile

        if profile is not None:
            from engines.payload_realism import build_request_headers, pick_url_path
            from dataclasses import replace as _dc_replace
            req_path = path if path != "/" else pick_url_path(profile.url_category)
            eff_profile = _dc_replace(profile, extra_headers={})
            reg_headers = build_request_headers(
                eff_profile, host=self.host, method=self.method,
                path=req_path, body=body if body else None,
            )
            h2_headers = [
                (":method",    self.method),
                (":path",      req_path),
                (":scheme",    "http"),
                (":authority", self.host),
            ]
            # Skip headers h2 carries as pseudo-headers
            skip = {"host", "connection", "keep-alive", "transfer-encoding",
                    "upgrade", "proxy-connection"}
            for k, v in reg_headers.items():
                k_lower = k.lower()
                if k_lower not in skip and not k_lower.startswith(":"):
                    h2_headers.append((k_lower, v))
            # Merge caller overrides
            for k, v in self.extra_headers.items():
                h2_headers.append((k.lower(), v))
            return h2_headers, req_path

        # Minimal headers
        h2_headers = [
            (":method",    self.method),
            (":path",      path),
            (":scheme",    "http"),
            (":authority", self.host),
            ("user-agent", "AI-TrafficGen/2.0"),
            ("accept",     "*/*"),
        ]
        for k, v in self.extra_headers.items():
            h2_headers.append((k.lower(), v))
        if body:
            h2_headers.append(("content-length", str(len(body))))
        return h2_headers, path

    def _do_request(self, stream_id: int) -> int:
        """
        Send headers+body on stream_id, read the full response.
        Returns HTTP status code, or -1 on error.
        """
        conn = self._conn

        # Resolve body
        body = self.body
        if not body and self.method in ("POST", "PUT", "PATCH") \
                and self.payload_profile is not None:
            body, _ = generate_body(
                self.payload_profile.size_profile,
                self.payload_profile.body_type,
            )

        h2_headers, req_path = self._build_h2_headers(stream_id, self.path, body)

        self._set_state(HTTP2State.H2_REQUESTING,
                        f"stream={stream_id} {self.method} {req_path}")
        t_sent = time.monotonic()
        try:
            end_stream = not body
            conn.send_headers(stream_id=stream_id,
                              headers=h2_headers, end_stream=end_stream)
            if body:
                conn.send_data(stream_id=stream_id, data=body, end_stream=True)
            self._sock.sendall(conn.data_to_send(65535))
        except OSError as exc:
            self._set_state(HTTP2State.ERROR, f"send failed: {exc}")
            if self.strict:
                raise HTTP2SessionError(str(exc)) from exc
            return -1

        increment_packets()
        capture("HTTP/2", self.target_ip, self.port,
                f"HTTP/2 {self.method} {req_path} stream={stream_id}".encode())

        # ── Receive ───────────────────────────────────────────────────────────
        self._set_state(HTTP2State.H2_RECEIVING, f"stream={stream_id}")
        resp_status  = 0
        resp_body    = bytearray()
        content_enc  = ""
        t_first_byte = None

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
                        resp_status = int(hdrs.get(":status", 0))
                        content_enc = hdrs.get("content-encoding", "")

                    elif isinstance(event, DataReceived) \
                            and event.stream_id == stream_id:
                        resp_body.extend(event.data)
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
            self._set_state(HTTP2State.ERROR, "response timeout")
            if self.strict:
                raise HTTP2SessionError("Response timeout") from None
            return -1
        except OSError as exc:
            self._set_state(HTTP2State.ERROR, f"recv error: {exc}")
            if self.strict:
                raise HTTP2SessionError(str(exc)) from exc
            return -1

        t_done = time.monotonic()
        self.kpi.ttfb_ms    = ((t_first_byte or t_done) - t_sent) * 1000
        self.kpi.transfer_ms = (t_done - (t_first_byte or t_done)) * 1000

        # Decompress body
        raw_body = bytes(resp_body)
        if content_enc:
            try:
                raw_body = decompress(raw_body, content_enc)
            except Exception as exc:
                log("WARNING", self.COMPONENT,
                    f"[{self.ue_id}] Decompression failed: {exc}")

        self.kpi.http_status    = resp_status
        self.kpi.bytes_received += len(raw_body)

        capture("HTTP/2", self.target_ip, self.port,
            f"HTTP/2 {resp_status} body={len(raw_body)}B stream={stream_id}".encode())
        log("DEBUG", self.COMPONENT,
            f"[{self.ue_id}]  HTTP/2 {resp_status}  "
            f"body={len(raw_body)}B  ttfb={self.kpi.ttfb_ms:.1f}ms  "
            f"stream={stream_id}")
        return resp_status

    def _recv_some(self, bufsize: int = 65535) -> bytes:
        """Recv a chunk from the socket; may block up to self.timeout."""
        try:
            self._sock.settimeout(self.timeout)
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
            "ok":    self.state == HTTP2State.COMPLETED and 200 <= self.kpi.http_status < 300,
            **self.kpi.as_dict(),
        }
