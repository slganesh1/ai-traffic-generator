"""
HTTP/3 (QUIC) Session State Machine

Implements a full HTTP/3 client using the `aioquic` library.
Transport is QUIC (UDP-based) with TLS 1.3 built-in.

Flow
----
  QUIC_CONNECTING  — QUIC handshake (1-RTT or 0-RTT)
  H3_REQUESTING    — HEADERS + DATA sent on a bidirectional QUIC stream
  H3_RECEIVING     — collect H3 HeadersReceived + DataReceived events
  COMPLETED        — KPIs recorded
  ERROR            — any unrecoverable failure

Key properties vs HTTP/1.1 and HTTP/2
--------------------------------------
  - No TCP head-of-line blocking (each stream is independent)
  - Connection migration (IP/port change survives)
  - 0-RTT resumption for repeat connections (not implemented here — lab use)
  - QUIC CRYPTO replaces TLS record layer; cert verification disabled by default
    for traffic-generation against test servers

strict=False (default)   On any error: log and return False.
strict=True              Raises HTTP3SessionError so the batch runner can abort.

Dependencies
------------
    pip install aioquic
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import log_transition
from engines.payload_realism import PayloadProfile, build_request_headers, \
    pick_url_path, generate_body, decompress
from engines.state_machines.quic_sm import (
    QUICStateMachine, QUICConnState, PacketNumberSpace,
)

# ── Optional aioquic import ───────────────────────────────────────────────────
try:
    from aioquic.asyncio import connect as quic_connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import (
        HeadersReceived, DataReceived as H3DataReceived,
        H3Event,
    )
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import QuicEvent, StreamDataReceived
    _AIOQUIC_AVAILABLE = True
except ImportError:
    _AIOQUIC_AVAILABLE = False


# ── States ────────────────────────────────────────────────────────────────────

class HTTP3State(Enum):
    INIT             = "INIT"
    QUIC_CONNECTING  = "QUIC_CONNECTING"
    QUIC_ESTABLISHED = "QUIC_ESTABLISHED"
    H3_REQUESTING    = "H3_REQUESTING"
    H3_RECEIVING     = "H3_RECEIVING"
    COMPLETED        = "COMPLETED"
    ERROR            = "ERROR"


class HTTP3SessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class HTTP3SessionKPI:
    quic_handshake_ms: float = 0.0   # UDP → QUIC 1-RTT complete
    ttfb_ms:           float = 0.0
    transfer_ms:       float = 0.0
    total_ms:          float = 0.0
    http_status:       int   = 0
    bytes_received:    int   = 0
    streams_opened:    int   = 0

    def as_dict(self) -> dict:
        return {
            "quic_handshake_ms": round(self.quic_handshake_ms, 2),
            "ttfb_ms":           round(self.ttfb_ms, 2),
            "transfer_ms":       round(self.transfer_ms, 2),
            "total_ms":          round(self.total_ms, 2),
            "http_status":       self.http_status,
            "bytes_received":    self.bytes_received,
            "streams_opened":    self.streams_opened,
        }


# ── aioquic client protocol ───────────────────────────────────────────────────

if _AIOQUIC_AVAILABLE:

    class _H3Client(QuicConnectionProtocol):
        """
        Thin QuicConnectionProtocol subclass that drives an H3Connection and
        funnels H3 events into per-stream asyncio.Queue objects.
        """

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._h3: Optional[H3Connection] = None
            # stream_id → asyncio.Queue[H3Event]
            self._stream_queues: dict[int, asyncio.Queue] = {}

        def _ensure_h3(self) -> H3Connection:
            if self._h3 is None:
                self._h3 = H3Connection(self._quic, enable_webtransport=False)
            return self._h3

        def quic_event_received(self, event: QuicEvent) -> None:
            h3 = self._ensure_h3()
            for h3_event in h3.handle_event(event):
                sid = getattr(h3_event, "stream_id", None)
                if sid is not None and sid in self._stream_queues:
                    self._stream_queues[sid].put_nowait(h3_event)

        def new_stream_queue(self, stream_id: int) -> asyncio.Queue:
            q: asyncio.Queue = asyncio.Queue()
            self._stream_queues[stream_id] = q
            return q

        async def send_request(self,
                               headers: list[tuple[str, str]],
                               body:    bytes = b"") -> asyncio.Queue:
            h3  = self._ensure_h3()
            sid = self._quic.get_next_available_stream_id(is_unidirectional=False)
            q   = self.new_stream_queue(sid)
            h3.send_headers(stream_id=sid, headers=headers,
                            end_stream=(not body))
            if body:
                h3.send_data(stream_id=sid, data=body, end_stream=True)
            self.transmit()
            return q, sid


# ── State machine (sync wrapper around async) ─────────────────────────────────

class HTTP3SessionMachine:
    """
    Full HTTP/3 client session.

    Parameters
    ----------
    target_ip            : server IP address
    port                 : UDP port (default 443)
    method               : HTTP verb (default GET)
    path                 : request path (default /)
    host                 : :authority pseudo-header (default target_ip)
    extra_headers        : extra headers dict (lowercase names)
    body                 : request body bytes
    timeout              : per-request timeout in seconds (default 5.0)
    strict               : True = raise on error
    requests_per_session : requests per QUIC connection (default 1)
    verify_cert          : TLS certificate verification (default False for labs)
    alpn_protocols       : ALPN list (default ["h3"])
    ue_id                : label for log lines
    payload_profile      : PayloadProfile for realistic headers/paths/bodies
    """

    COMPONENT = "HTTP3Session"

    def __init__(self,
                 target_ip:            str,
                 port:                 int                      = 443,
                 method:               str                      = "GET",
                 path:                 str                      = "/",
                 host:                 str                      = "",
                 extra_headers:        dict                     = None,
                 body:                 bytes                    = b"",
                 timeout:              float                    = 5.0,
                 strict:               bool                     = False,
                 requests_per_session: int                      = 1,
                 verify_cert:          bool                     = False,
                 alpn_protocols:       list[str]                = None,
                 ue_id:                str                      = "ue0",
                 payload_profile:      Optional[PayloadProfile] = None):

        if not _AIOQUIC_AVAILABLE:
            raise RuntimeError(
                "aioquic library is required for HTTP/3. Run: pip install aioquic"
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
        self.verify_cert          = verify_cert
        self.alpn_protocols       = alpn_protocols or ["h3"]
        self.ue_id                = ue_id
        self.payload_profile      = payload_profile

        self.state = HTTP3State.INIT
        self.kpi   = HTTP3SessionKPI()
        self._t0   = 0.0
        # RFC 9000 QUIC connection state tracker
        self.quic_sm = QUICStateMachine(
            target_ip = target_ip,
            port      = port,
            alpn      = self.alpn_protocols,
            ue_id     = ue_id,
            mode      = "live",
        )

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """Synchronous entry point — runs the async flow in a new event loop."""
        self._t0 = time.monotonic()
        try:
            ok = asyncio.run(self._async_flow())
            return ok
        except HTTP3SessionError:
            raise
        except Exception as exc:
            self._set_state(HTTP3State.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise HTTP3SessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000

    # ── Async internals ────────────────────────────────────────────────────────

    async def _async_flow(self) -> bool:
        quic_cfg = QuicConfiguration(
            is_client      = True,
            alpn_protocols = self.alpn_protocols,
            verify_mode    = ssl.CERT_REQUIRED if self.verify_cert else ssl.CERT_NONE,
        )
        if not self.verify_cert:
            # Disable hostname check too (lab / test environments)
            quic_cfg.verify_mode = ssl.CERT_NONE

        self._set_state(HTTP3State.QUIC_CONNECTING,
                        f"{self.target_ip}:{self.port}")
        self.quic_sm.transition(QUICConnState.INITIAL,
                                "UDP connect to %s:%d" % (self.target_ip, self.port))
        t_conn = time.monotonic()
        try:
            async with quic_connect(
                host          = self.target_ip,
                port          = self.port,
                configuration = quic_cfg,
                create_protocol = _H3Client,
                wait_connected  = True,
            ) as client:
                self.kpi.quic_handshake_ms = (time.monotonic() - t_conn) * 1000
                increment_packets()
                # Attach aioquic event hook for sub-state tracking
                self.quic_sm.attach_aioquic_events(client)
                self.quic_sm.transition(QUICConnState.HANDSHAKE,
                                        "ServerInitial received")
                self.quic_sm.transition(QUICConnState.ONE_RTT,
                                        "1-RTT keys derived alpn=%s" % (
                                            ",".join(self.alpn_protocols)))
                self._set_state(HTTP3State.QUIC_ESTABLISHED,
                                "QUIC handshake %.1fms" % self.kpi.quic_handshake_ms)

                final_status = 0
                for _ in range(self.requests_per_session):
                    status = await self._do_request(client)
                    if status < 0:
                        return False
                    final_status = status
                    self.kpi.streams_opened += 1

                success = 200 <= final_status < 300
                self.quic_sm.transition(QUICConnState.CLOSING,
                                        "HTTP/3 requests complete")
                self.quic_sm.transition(QUICConnState.CLOSED,
                                        "CONNECTION_CLOSE sent")
                self._set_state(HTTP3State.COMPLETED,
                                f"HTTP/3 {final_status} "
                                f"body={self.kpi.bytes_received}B "
                                f"total={self.kpi.total_ms:.0f}ms "
                                f"quic={self.quic_sm.conn_state.value}")
                return success

        except ConnectionRefusedError as exc:
            self._set_state(HTTP3State.ERROR, f"QUIC connect refused: {exc}")
            if self.strict:
                raise HTTP3SessionError(str(exc)) from exc
            return False
        except asyncio.TimeoutError:
            self._set_state(HTTP3State.ERROR, "QUIC connect timeout")
            if self.strict:
                raise HTTP3SessionError("QUIC connect timeout") from None
            return False
        except OSError as exc:
            self._set_state(HTTP3State.ERROR, str(exc))
            if self.strict:
                raise HTTP3SessionError(str(exc)) from exc
            return False

    async def _do_request(self, client: "_H3Client") -> int:
        """Send one HTTP/3 request and collect the full response. Returns status or -1."""
        profile  = self.payload_profile
        req_path = self.path
        body     = self.body

        if profile is not None:
            if req_path == "/" and profile.url_category:
                req_path = pick_url_path(profile.url_category)
            if not body and self.method in ("POST", "PUT", "PATCH"):
                body, _ = generate_body(profile.size_profile, profile.body_type)

        h3_headers = self._build_h3_headers(req_path, body)

        self._set_state(HTTP3State.H3_REQUESTING,
                        f"{self.method} {req_path}")
        t_sent = time.monotonic()
        try:
            queue, stream_id = await client.send_request(h3_headers, body)
            # Track stream lifecycle in QUIC SM
            self.quic_sm.on_stream_opened(stream_id)
            self.quic_sm.on_stream_data_sent(stream_id, len(body) if body else 0)
            if not body:
                self.quic_sm.on_stream_fin_sent(stream_id)
        except Exception as exc:
            self._set_state(HTTP3State.ERROR, f"send failed: {exc}")
            if self.strict:
                raise HTTP3SessionError(str(exc)) from exc
            return -1

        increment_packets()
        capture("HTTP/3", self.target_ip, self.port,
                f"HTTP/3 {self.method} {req_path} stream={stream_id}".encode())

        self._set_state(HTTP3State.H3_RECEIVING, f"stream={stream_id}")
        resp_status  = 0
        resp_body    = bytearray()
        content_enc  = ""
        t_first_byte: Optional[float] = None

        try:
            while True:
                event = await asyncio.wait_for(queue.get(), timeout=self.timeout)

                if t_first_byte is None:
                    t_first_byte = time.monotonic()

                if isinstance(event, HeadersReceived):
                    hdrs        = dict(event.headers)
                    resp_status = int(hdrs.get(b":status", hdrs.get(":status", b"0")))
                    content_enc = hdrs.get(b"content-encoding",
                                          hdrs.get("content-encoding", b""))
                    if isinstance(resp_status, bytes):
                        resp_status = int(resp_status)
                    if isinstance(content_enc, bytes):
                        content_enc = content_enc.decode()
                    if event.stream_ended:
                        break

                elif isinstance(event, H3DataReceived):
                    resp_body.extend(event.data)
                    if event.stream_ended:
                        break

        except asyncio.TimeoutError:
            self._set_state(HTTP3State.ERROR, "H3 response timeout")
            if self.strict:
                raise HTTP3SessionError("H3 response timeout") from None
            return -1

        t_done = time.monotonic()
        self.kpi.ttfb_ms     = ((t_first_byte or t_done) - t_sent) * 1000
        self.kpi.transfer_ms = (t_done - (t_first_byte or t_done)) * 1000

        raw_body = bytes(resp_body)
        if content_enc:
            try:
                raw_body = decompress(raw_body, content_enc)
            except Exception as exc:
                log("WARNING", self.COMPONENT,
                    f"[{self.ue_id}] Decompression failed: {exc}")

        self.kpi.http_status    = resp_status
        self.kpi.bytes_received += len(raw_body)

        capture("HTTP/3", self.target_ip, self.port,
            f"HTTP/3 {resp_status} body={len(raw_body)}B stream={stream_id}".encode())
        log("DEBUG", self.COMPONENT,
            f"[{self.ue_id}]  HTTP/3 {resp_status}  "
            f"body={len(raw_body)}B  ttfb={self.kpi.ttfb_ms:.1f}ms  "
            f"stream={stream_id}")
        return resp_status

    def _build_h3_headers(self, path: str, body: bytes) -> list[tuple[str, str]]:
        """Build HTTP/3 header list (pseudo-headers first, then regular)."""
        profile = self.payload_profile

        if profile is not None:
            from dataclasses import replace as _dc_replace
            from engines.payload_realism import build_request_headers
            eff_profile = _dc_replace(profile, extra_headers={})
            reg = build_request_headers(
                eff_profile, host=self.host, method=self.method,
                path=path, body=body if body else None,
            )
            skip = {"host", "connection", "keep-alive",
                    "transfer-encoding", "upgrade", "proxy-connection"}
            h3 = [
                (":method",    self.method),
                (":path",      path),
                (":scheme",    "https"),
                (":authority", self.host),
            ]
            for k, v in reg.items():
                k_l = k.lower()
                if k_l not in skip and not k_l.startswith(":"):
                    h3.append((k_l, v))
            for k, v in self.extra_headers.items():
                h3.append((k.lower(), v))
            return h3

        hdrs = [
            (":method",     self.method),
            (":path",       path),
            (":scheme",     "https"),
            (":authority",  self.host),
            ("user-agent",  "AI-TrafficGen/3.0"),
            ("accept",      "*/*"),
            ("accept-encoding", "br, gzip, deflate"),
        ]
        if body:
            hdrs.append(("content-length", str(len(body))))
        for k, v in self.extra_headers.items():
            hdrs.append((k.lower(), v))
        return hdrs

    def _set_state(self, new: HTTP3State, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def result(self) -> dict:
        return {
            "ue":    self.ue_id,
            "state": self.state.value,
            "ok":    self.state == HTTP3State.COMPLETED and 200 <= self.kpi.http_status < 300,
            **self.kpi.as_dict(),
        }
