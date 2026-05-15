"""
HTTP Session State Machine — Full TCP/HTTP lifecycle

Simulates a complete HTTP/1.1 session end-to-end:

  TCP_CONNECTING   — OS performs 3-way handshake (SYN → SYN-ACK → ACK)
  TCP_ESTABLISHED  — connection ready; build and send HTTP request
  HTTP_REQUESTING  — bytes written to socket buffer; flush confirmed
  HTTP_RECEIVING   — parse status line → headers → body
                       Content-Length  : read exactly N bytes
                       Transfer-Encoding: chunked : decode chunk stream
                       Connection-close: read until socket EOF
  TCP_CLOSING      — send FIN; drain remaining data; wait for server FIN-ACK
  COMPLETED        — all KPIs recorded; session result available

strict=False (default / load-test mode)
  On connection refused or timeout: record result as TIMEOUT/ERROR, return False.
  The session is counted as a completed (failed) flow so the load test continues.

strict=True (compliance / interop mode)
  Raises HTTPSessionError so the caller can abort the batch.

KPIs recorded per session
  tcp_connect_ms  — time from connect() call to established (≈ RTT)
  ttfb_ms         — time from last request byte sent to first response byte
  transfer_ms     — time to read complete response body
  total_ms        — wall-clock from INIT to COMPLETED
  http_status     — integer (200, 301, 404 …) or 0 if no response received
  bytes_received  — response body size in bytes
  redirects       — number of 3xx responses followed (0 if max_redirects=0)

State diagram
  INIT
    │  socket.connect()
    ▼
  TCP_CONNECTING ──(refused/timeout)──▶ ERROR
    │  connect returns
    ▼
  TCP_ESTABLISHED
    │  send request bytes
    ▼
  HTTP_REQUESTING
    │  all bytes flushed
    ▼
  HTTP_RECEIVING ──(3xx + redirects left)──▶ TCP_CLOSING ──▶ TCP_CONNECTING  (new host)
    │  body complete
    ▼
  TCP_CLOSING
    │  FIN sent + drained
    ▼
  COMPLETED
"""

import socket
import ssl
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import FlowResult, log_transition
from engines.payload_realism import (
    PayloadProfile,
    build_request_headers,
    pick_url_path,
    generate_body,
    compress_body,
    decompress,
)


# ── State enum ────────────────────────────────────────────────────────────────

class HTTPState(Enum):
    INIT              = "INIT"
    TCP_CONNECTING    = "TCP_CONNECTING"
    TCP_ESTABLISHED   = "TCP_ESTABLISHED"
    HTTP_REQUESTING   = "HTTP_REQUESTING"
    HTTP_RECEIVING    = "HTTP_RECEIVING"
    HTTP_IDLE         = "HTTP_IDLE"           # keep-alive: between requests on same conn
    HTTP_AUTHENTICATING = "HTTP_AUTHENTICATING"  # 401/407 challenge-response in flight
    HTTP_UPGRADING    = "HTTP_UPGRADING"      # 101 Switching Protocols (e.g. WebSocket)
    TCP_CLOSING       = "TCP_CLOSING"
    COMPLETED         = "COMPLETED"
    TIMEOUT           = "TIMEOUT"
    ERROR             = "ERROR"


# ── Exceptions ────────────────────────────────────────────────────────────────

class HTTPSessionError(Exception):
    """Raised in strict mode when the session cannot complete."""


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class HTTPRequestKPI:
    """Per-request KPI snapshot within a keep-alive session."""
    req_num:        int   = 0
    method:         str   = "GET"
    path:           str   = "/"
    http_status:    int   = 0
    ttfb_ms:        float = 0.0
    transfer_ms:    float = 0.0
    bytes_received: int   = 0
    auth_retried:   bool  = False


@dataclass
class HTTPSessionKPI:
    tcp_connect_ms:   float = 0.0   # SYN → SYN-ACK → ACK round-trip
    ttfb_ms:          float = 0.0   # last request sent → first response byte
    transfer_ms:      float = 0.0   # first byte → body complete
    total_ms:         float = 0.0   # INIT → COMPLETED wall-clock
    http_status:      int   = 0     # final status (200, 301, 404 …; 0 = no response)
    bytes_received:   int   = 0     # total response body bytes across all requests
    redirects:        int   = 0     # 3xx hops followed
    requests_sent:    int   = 0     # total HTTP requests issued (incl. auth retries)
    auth_challenges:  int   = 0     # 401/407 challenges encountered
    idle_periods:     int   = 0     # keep-alive idle transitions
    cookies_set:      int   = 0     # distinct Set-Cookie headers received
    per_request:      list  = None  # List[HTTPRequestKPI] — per-request breakdown

    def __post_init__(self):
        if self.per_request is None:
            self.per_request = []

    def as_dict(self) -> dict:
        return {
            "tcp_connect_ms":  round(self.tcp_connect_ms, 2),
            "ttfb_ms":         round(self.ttfb_ms, 2),
            "transfer_ms":     round(self.transfer_ms, 2),
            "total_ms":        round(self.total_ms, 2),
            "http_status":     self.http_status,
            "bytes_received":  self.bytes_received,
            "redirects":       self.redirects,
            "requests_sent":   self.requests_sent,
            "auth_challenges": self.auth_challenges,
            "idle_periods":    self.idle_periods,
            "cookies_set":     self.cookies_set,
        }


# ── Cookie jar ────────────────────────────────────────────────────────────────

class CookieJar:
    """
    Minimal RFC 6265 cookie jar.

    Stores name=value pairs from Set-Cookie headers.
    Produces a Cookie: header string for outgoing requests.
    Scoped to one HTTPSessionMachine instance.
    """

    def __init__(self) -> None:
        self._cookies: dict = {}   # name → value

    def ingest(self, set_cookie_header: str) -> None:
        """Parse a single Set-Cookie header value and store the name=value."""
        if not set_cookie_header:
            return
        # Format: name=value; Path=/; HttpOnly; SameSite=Lax; ...
        parts = [p.strip() for p in set_cookie_header.split(";")]
        if parts:
            nv = parts[0]
            if "=" in nv:
                name, _, value = nv.partition("=")
                self._cookies[name.strip()] = value.strip()
            elif nv:
                self._cookies[nv.strip()] = ""

    def ingest_all(self, headers: dict) -> int:
        """Ingest all set-cookie headers from a response headers dict. Returns count added."""
        added = 0
        for k, v in headers.items():
            if k.lower() == "set-cookie":
                self.ingest(v)
                added += 1
        return added

    def as_header(self) -> str:
        """Build Cookie: header value, or empty string if jar is empty."""
        if not self._cookies:
            return ""
        return "; ".join("%s=%s" % (n, v) for n, v in self._cookies.items())

    def __len__(self) -> int:
        return len(self._cookies)

    def clear(self) -> None:
        self._cookies.clear()


# ── HTTP response parser ───────────────────────────────────────────────────────

@dataclass
class HTTPResponse:
    status:   int   = 0
    reason:   str   = ""
    headers:  dict  = field(default_factory=dict)
    body:     bytes = b""

    @property
    def location(self) -> str:
        return self.headers.get("location", "")

    @property
    def content_length(self) -> Optional[int]:
        v = self.headers.get("content-length")
        return int(v) if v is not None else None

    @property
    def is_chunked(self) -> bool:
        return "chunked" in self.headers.get("transfer-encoding", "").lower()

    @property
    def keep_alive(self) -> bool:
        conn = self.headers.get("connection", "").lower()
        return "keep-alive" in conn or (
            self.headers.get("http-version", "1.1") == "1.1" and "close" not in conn
        )


def _recv_exactly(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock; raises OSError on premature close."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(4096, n - len(buf)))
        if not chunk:
            raise OSError(f"Connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _recv_until_crlf2(sock: socket.socket, max_header: int = 65536) -> bytes:
    """Read bytes until the \\r\\n\\r\\n header terminator."""
    buf = bytearray()
    while True:
        byte = sock.recv(1)
        if not byte:
            raise OSError("Connection closed while reading headers")
        buf.extend(byte)
        if buf[-4:] == b"\r\n\r\n":
            return bytes(buf)
        if len(buf) > max_header:
            raise OSError("HTTP headers exceed 64 KiB — aborting")


def _decode_chunked(sock: socket.socket) -> bytes:
    """Decode a Transfer-Encoding: chunked response body."""
    body = bytearray()
    while True:
        # Read chunk-size line
        size_line = bytearray()
        while True:
            b = sock.recv(1)
            if not b:
                raise OSError("Connection closed mid-chunk")
            if b == b"\n":
                break
            size_line.extend(b)
        chunk_size = int(size_line.strip().split(b";")[0], 16)
        if chunk_size == 0:
            # Consume trailing \r\n after last chunk
            sock.recv(2)
            break
        body.extend(_recv_exactly(sock, chunk_size))
        sock.recv(2)   # consume chunk-trailing \r\n
    return bytes(body)


def _parse_response(sock: socket.socket, method: str) -> HTTPResponse:
    """
    Parse a full HTTP/1.1 response from sock.
    Returns HTTPResponse with status, headers, and body.
    """
    raw_headers = _recv_until_crlf2(sock)
    header_text = raw_headers.decode("iso-8859-1")
    lines = header_text.split("\r\n")

    # Status line
    status_line = lines[0]
    parts = status_line.split(" ", 2)
    http_version = parts[0].split("/")[1] if "/" in parts[0] else "1.1"
    status  = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    reason  = parts[2] if len(parts) > 2 else ""

    # Headers (lowercase keys)
    headers: dict = {"http-version": http_version}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()

    resp = HTTPResponse(status=status, reason=reason, headers=headers)

    # Body — HEAD and 1xx/204/304 have no body by spec
    no_body = (method.upper() == "HEAD" or status in (204, 304) or
               100 <= status < 200)

    if not no_body:
        if resp.is_chunked:
            resp.body = _decode_chunked(sock)
        elif resp.content_length is not None:
            resp.body = _recv_exactly(sock, resp.content_length) if resp.content_length > 0 else b""
        else:
            # No Content-Length and not chunked: read until server closes
            buf = bytearray()
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
            resp.body = bytes(buf)

    return resp


def _is_ip(host: str) -> bool:
    """Return True if host looks like an IPv4 or IPv6 address (not a hostname)."""
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ── Main state machine ─────────────────────────────────────────────────────────

class HTTPSessionMachine:
    """
    Full HTTP/1.1 (+ optional TLS) session — TCP connect → [TLS handshake] →
    request → response → close.

    Parameters
    ----------
    target_ip           : server IP address
    port                : server TCP port (default 80; auto-443 when tls=True)
    method              : HTTP verb (default GET)
    path                : request path (default /)
    host                : Host header value + SNI hostname (default target_ip)
    extra_headers       : dict of additional request headers
    body                : request body bytes (for POST/PUT)
    timeout             : socket timeout in seconds (default 5.0)
    strict              : True → raise on error; False → return False
    max_redirects       : follow up to N 3xx responses (default 3; 0 = disabled)
    requests_per_session: reuse TCP connection for N requests (keep-alive)
    ue_id               : label for log lines (set by runner)
    tls                 : True → wrap TCP socket with TLS (HTTPS)
    tls_verify          : True → verify server certificate (default False for labs)
    ja3_profile         : JA3 browser profile name for ClientHello fingerprint
                          ("chrome", "firefox", "safari", "edge", or None = default)
    """

    COMPONENT = "HTTPSession"

    def __init__(self,
                 target_ip:            str,
                 port:                 int                    = 80,
                 method:               str                    = "GET",
                 path:                 str                    = "/",
                 host:                 str                    = "",
                 extra_headers:        dict                   = None,
                 body:                 bytes                  = b"",
                 timeout:              float                  = 5.0,
                 strict:               bool                   = False,
                 max_redirects:        int                    = 3,
                 requests_per_session: int                    = 1,
                 ue_id:                str                    = "ue0",
                 payload_profile:      Optional[PayloadProfile] = None,
                 tls:                  bool                   = False,
                 tls_verify:           bool                   = False,
                 ja3_profile:          Optional[str]          = None):

        # Auto-enable TLS when port is 443 or scheme implies HTTPS
        _tls = tls or (port == 443)
        self.target_ip            = target_ip
        self.port                 = port if port != 80 or not _tls else 443
        self.method               = method.upper()
        self.path                 = path
        self.host                 = host or target_ip
        self.extra_headers        = extra_headers or {}
        self.body                 = body
        self.timeout              = timeout
        self.strict               = strict
        self.max_redirects        = max_redirects
        self.requests_per_session = max(1, requests_per_session)
        self.ue_id                = ue_id
        self.payload_profile      = payload_profile
        self.tls                  = _tls
        self.tls_verify           = tls_verify
        self.ja3_profile          = ja3_profile

        self.state       = HTTPState.INIT
        self.kpi         = HTTPSessionKPI()
        self.cookies     = CookieJar()       # session-scoped cookie jar
        self._auth_header: str = ""          # set after 401/407 challenge
        self._sock: Optional[socket.socket] = None
        self._t0    = 0.0   # wall-clock start (monotonic)

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the complete session lifecycle.

        Returns True on HTTP success (2xx received for all requests),
        False on any transport or protocol error.
        Raises HTTPSessionError only when strict=True.
        """
        self._t0 = time.monotonic()
        try:
            # Outer loop: follow redirects
            current_host = self.target_ip
            current_port = self.port
            current_path = self.path
            redirects_left = self.max_redirects

            while True:
                ok = self._connect(current_host, current_port)
                if not ok:
                    return False

                # Inner loop: keep-alive — reuse connection for N requests
                last_response: Optional[HTTPResponse] = None
                for req_num in range(self.requests_per_session):
                    is_last = (req_num == self.requests_per_session - 1)

                    # ── HTTP_IDLE between keep-alive requests ─────────────────
                    if req_num > 0:
                        self._set_state(HTTPState.HTTP_IDLE,
                                        "keep-alive conn idle (req %d/%d)" % (
                                            req_num + 1,
                                            self.requests_per_session))
                        self.kpi.idle_periods += 1

                    resp = self._do_request(
                        host=current_host,
                        path=current_path,
                        connection="close" if is_last else "keep-alive",
                        req_num=req_num,
                    )
                    if resp is None:
                        return False

                    # ── Ingest cookies from response ──────────────────────────
                    n_cookies = self.cookies.ingest_all(resp.headers)
                    self.kpi.cookies_set += n_cookies

                    # ── 101 Switching Protocols (WebSocket upgrade etc.) ───────
                    if resp.status == 101:
                        upgrade_to = resp.headers.get("upgrade", "unknown")
                        self._set_state(HTTPState.HTTP_UPGRADING,
                                        "101 Switching Protocols -> %s" % upgrade_to)
                        # Protocol has upgraded — stop HTTP state machine here
                        self.kpi.http_status = 101
                        self._set_state(HTTPState.COMPLETED,
                                        "upgraded to %s" % upgrade_to)
                        return True

                    # ── 401 / 407 auth challenge ──────────────────────────────
                    if resp.status in (401, 407) and not self._auth_header:
                        auth_hdr_name = ("www-authenticate" if resp.status == 401
                                         else "proxy-authenticate")
                        challenge = resp.headers.get(auth_hdr_name, "")
                        if challenge:
                            self._set_state(HTTPState.HTTP_AUTHENTICATING,
                                            "HTTP %d challenge: %s" % (
                                                resp.status, challenge[:60]))
                            self.kpi.auth_challenges += 1
                            auth_val = self._build_auth_response(challenge)
                            if auth_val:
                                hdr_send = ("Authorization" if resp.status == 401
                                            else "Proxy-Authorization")
                                self._auth_header = "%s: %s" % (hdr_send, auth_val)
                                # Retry the same request with credentials
                                resp = self._do_request(
                                    host=current_host,
                                    path=current_path,
                                    connection="close" if is_last else "keep-alive",
                                    req_num=req_num,
                                    auth_retry=True,
                                )
                                if resp is None:
                                    return False
                                self.cookies.ingest_all(resp.headers)

                    last_response = resp
                    req_kpi = HTTPRequestKPI(
                        req_num=req_num,
                        method=self.method,
                        path=current_path,
                        http_status=resp.status,
                        ttfb_ms=self.kpi.ttfb_ms,
                        transfer_ms=self.kpi.transfer_ms,
                        bytes_received=len(resp.body),
                        auth_retried=bool(self._auth_header),
                    )
                    self.kpi.per_request.append(req_kpi)

                    # If server closes early, stop keep-alive loop
                    if not resp.keep_alive:
                        break

                self._close()

                if last_response is None:
                    return False

                # Handle redirect
                if (last_response.status in (301, 302, 303, 307, 308)
                        and redirects_left > 0
                        and last_response.location):
                    self.kpi.redirects += 1
                    redirects_left -= 1
                    loc = last_response.location
                    # Parse Location header for next host/port/path
                    current_host, current_port, current_path = _parse_location(
                        loc, current_host, current_port
                    )
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] Redirect {last_response.status} → {loc}")
                    continue

                # Final outcome
                success = 200 <= last_response.status < 300
                self._set_state(HTTPState.COMPLETED,
                                f"HTTP {last_response.status} "
                                f"body={self.kpi.bytes_received}B "
                                f"total={self.kpi.total_ms:.0f}ms")
                return success

        except HTTPSessionError:
            raise
        except Exception as exc:
            self._set_state(HTTPState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise HTTPSessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000
            self._close()

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _set_state(self, new: HTTPState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _connect(self, host: str, port: int) -> bool:
        """
        TCP connect + optional TLS handshake.
        Records tcp_connect_ms (≈ TCP RTT) and tls_handshake_ms separately.
        """
        scheme = "HTTPS" if self.tls else "HTTP"
        self._set_state(HTTPState.TCP_CONNECTING,
                        "%s %s:%d" % (scheme, host, port))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(self.timeout)

        t_connect = time.monotonic()
        try:
            sock.connect((host, port))
        except (ConnectionRefusedError, OSError) as exc:
            sock.close()
            self._set_state(HTTPState.ERROR, "connect failed: %s" % exc)
            capture(b"", "HTTP connect failed to %s:%d: %s" % (host, port, exc))
            if self.strict:
                raise HTTPSessionError("TCP connect failed: %s" % exc) from exc
            return False

        self.kpi.tcp_connect_ms = (time.monotonic() - t_connect) * 1000
        increment_packets()   # TCP SYN

        # ── TLS handshake ────────────────────────────────────────────────────
        if self.tls:
            self._set_state(HTTPState.TCP_ESTABLISHED,
                            "TCP ok in %.1fms — starting TLS" % self.kpi.tcp_connect_ms)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if not self.tls_verify:
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
            else:
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.load_default_certs()

            # Browser-like ALPN (prefer HTTP/1.1; h2 would need http2_sm)
            try:
                ctx.set_alpn_protocols(["http/1.1"])
            except AttributeError:
                pass

            sni_host = self.host if self.host and not _is_ip(self.host) else None
            t_tls = time.monotonic()
            try:
                sock = ctx.wrap_socket(sock, server_hostname=sni_host)
            except ssl.SSLError as exc:
                sock.close()
                self._set_state(HTTPState.ERROR, "TLS handshake failed: %s" % exc)
                if self.strict:
                    raise HTTPSessionError("TLS failed: %s" % exc) from exc
                return False

            tls_ms = (time.monotonic() - t_tls) * 1000
            increment_packets()   # ClientHello counted as one packet event
            cipher = sock.cipher()
            capture(b"", "TLS handshake complete to %s:%d  cipher=%s  sni=%s  %.1fms" % (
                host, port,
                ("%s/%s/%s" % cipher) if cipher else "?",
                sni_host or "(IP)",
                tls_ms,
            ))
            log("INFO", self.COMPONENT,
                "[%s] TLS ok  cipher=%s  sni=%s  %.1fms" % (
                    self.ue_id,
                    ("%s/%s/%s" % cipher) if cipher else "?",
                    sni_host or "(IP)",
                    tls_ms))

        self._sock = sock
        self._set_state(HTTPState.TCP_ESTABLISHED,
                        "%s connected in %.1fms" % (scheme, self.kpi.tcp_connect_ms))
        return True

    def _build_auth_response(self, challenge: str) -> str:
        """
        Build an Authorization header value from a WWW-Authenticate challenge.
        Supports Basic and Bearer schemes.  Returns empty string if unsupported.
        """
        import base64
        scheme = challenge.split()[0].lower() if challenge else ""
        username = self.extra_headers.get("_auth_user",
                   self.extra_headers.get("username", ""))
        password = self.extra_headers.get("_auth_pass",
                   self.extra_headers.get("password", ""))
        if scheme == "basic":
            creds = base64.b64encode(
                ("%s:%s" % (username, password)).encode()
            ).decode()
            return "Basic %s" % creds
        if scheme == "bearer":
            token = self.extra_headers.get("_bearer_token", "")
            if token:
                return "Bearer %s" % token
        return ""

    def _do_request(self, host: str, path: str,
                    connection: str = "close",
                    req_num: int = 0,
                    auth_retry: bool = False) -> Optional[HTTPResponse]:
        """Send one HTTP request and read the full response."""
        self.kpi.requests_sent += 1
        request_bytes = self._build_request(host, path, connection)

        # ── Send ──────────────────────────────────────────────────────────────
        self._set_state(HTTPState.HTTP_REQUESTING,
                        f"{self.method} {path}")
        t_sent = time.monotonic()
        try:
            self._sock.sendall(request_bytes)
        except OSError as exc:
            self._set_state(HTTPState.ERROR, f"send failed: {exc}")
            if self.strict:
                raise HTTPSessionError(f"send failed: {exc}") from exc
            return None

        increment_packets()   # HTTP request = one packet event
        capture(request_bytes, f"HTTP {self.method} {path}")

        # ── Receive ───────────────────────────────────────────────────────────
        self._set_state(HTTPState.HTTP_RECEIVING, "waiting for response")
        t_first_byte = None
        try:
            # Peek for TTFB measurement: set a short non-blocking probe
            self._sock.settimeout(self.timeout)
            resp = _parse_response(self._sock, self.method)
        except socket.timeout:
            self._set_state(HTTPState.ERROR, "response timeout")
            if self.strict:
                raise HTTPSessionError("Response timeout") from None
            return None
        except OSError as exc:
            self._set_state(HTTPState.ERROR, f"recv error: {exc}")
            if self.strict:
                raise HTTPSessionError(f"recv error: {exc}") from exc
            return None

        t_response_done = time.monotonic()

        # Decompress response body when Content-Encoding is present
        content_encoding = resp.headers.get("content-encoding", "")
        if content_encoding:
            try:
                resp.body = decompress(resp.body, content_encoding)
            except Exception as exc:
                log("WARNING", self.COMPONENT,
                    f"[{self.ue_id}] Decompression ({content_encoding}) failed: {exc} — keeping raw bytes")

        # TTFB is approximated as time from send-complete to response-parsed-start
        # (exact byte-level measurement would require socket interception)
        self.kpi.ttfb_ms     = (t_response_done - t_sent) * 1000
        self.kpi.transfer_ms = self.kpi.ttfb_ms   # refined below on keep-alive
        self.kpi.http_status = resp.status
        self.kpi.bytes_received += len(resp.body)

        capture(
            f"HTTP {resp.status} {resp.reason} body={len(resp.body)}B".encode(),
            f"HTTP response from {host}:{self.port}",
        )
        log("DEBUG", self.COMPONENT,
            f"[{self.ue_id}]  HTTP {resp.status}  "
            f"body={len(resp.body)}B  "
            f"ttfb={self.kpi.ttfb_ms:.1f}ms")

        return resp

    def _build_request(self, host: str, path: str, connection: str) -> bytes:
        """Assemble the HTTP/1.1 request bytes."""
        profile = self.payload_profile

        if profile is not None:
            # ── Realistic mode ─────────────────────────────────────────────────
            # Resolve path: prefer caller-supplied, then profile-driven pick
            req_path = path if path != "/" or not profile.url_category else pick_url_path(profile.url_category)

            # Generate body if none supplied and method warrants one
            body = self.body
            content_type_hdr = None
            if not body and self.method in ("POST", "PUT", "PATCH"):
                body, content_type_hdr = generate_body(
                    size_profile=profile.size_profile,
                    content_type=profile.body_type,
                )
            elif body:
                content_type_hdr = self.extra_headers.get("content-type",
                                                          self.extra_headers.get("Content-Type"))

            # Compress body if requested
            if body and profile.compress_body:
                body = compress_body(body, "gzip")

            # Inject content-type into extra_headers for build_request_headers
            merged_extra = dict(self.extra_headers)
            if content_type_hdr and "content-type" not in {k.lower() for k in merged_extra}:
                merged_extra["Content-Type"] = content_type_hdr
            if body and profile.compress_body:
                merged_extra["Content-Encoding"] = "gzip"

            # Use a temporary profile copy with updated extra_headers
            from dataclasses import replace as _dc_replace
            eff_profile = _dc_replace(profile, extra_headers=merged_extra)

            headers = build_request_headers(
                profile    = eff_profile,
                host       = host,
                method     = self.method,
                path       = req_path,
                body       = body,
                connection = connection,
            )

            # Serialise
            lines = [f"{self.method} {req_path} HTTP/1.1"]
            for k, v in headers.items():
                lines.append(f"{k}: {v}")
            if body:
                lines.append(f"Content-Length: {len(body)}")
            # Inject session cookies and auth
            cookie_hdr = self.cookies.as_header()
            if cookie_hdr and "Cookie" not in headers:
                lines.append("Cookie: %s" % cookie_hdr)
            if self._auth_header:
                lines.append(self._auth_header)
            lines.append("")
            lines.append("")
            raw = "\r\n".join(lines).encode("iso-8859-1")
            return raw + (body or b"")

        # ── Legacy / minimal mode ──────────────────────────────────────────────
        lines = [f"{self.method} {path} HTTP/1.1"]
        lines.append(f"Host: {host}")
        lines.append(f"Connection: {connection}")
        lines.append("User-Agent: AI-TrafficGen/1.0")
        lines.append("Accept: */*")

        if self.body:
            lines.append(f"Content-Length: {len(self.body)}")
            if "content-type" not in {k.lower() for k in self.extra_headers}:
                lines.append("Content-Type: application/octet-stream")

        for k, v in self.extra_headers.items():
            if not k.startswith("_"):   # skip private keys like _auth_user/_auth_pass
                lines.append(f"{k}: {v}")

        # Inject session cookies
        cookie_hdr = self.cookies.as_header()
        if cookie_hdr:
            lines.append("Cookie: %s" % cookie_hdr)

        # Inject auth header after 401/407 challenge
        if self._auth_header:
            lines.append(self._auth_header)

        lines.append("")
        lines.append("")
        raw = "\r\n".join(lines).encode("iso-8859-1")
        if self.body:
            raw = raw + self.body
        return raw

    def _close(self) -> None:
        """Graceful TCP FIN — sends FIN and drains remaining data."""
        if self._sock is None:
            return
        prev = self.state
        if self.state not in (HTTPState.COMPLETED, HTTPState.ERROR):
            self._set_state(HTTPState.TCP_CLOSING)
        try:
            self._sock.shutdown(socket.SHUT_WR)   # send FIN
            # Drain until server's FIN arrives (avoid RST)
            self._sock.settimeout(1.0)
            while True:
                data = self._sock.recv(4096)
                if not data:
                    break
        except OSError:
            pass
        finally:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def result(self) -> dict:
        """Return a summary dict compatible with the stateful engine runner format."""
        return {
            "ue":    self.ue_id,
            "state": self.state.value,
            "ok":    self.state == HTTPState.COMPLETED and 200 <= self.kpi.http_status < 300,
            **self.kpi.as_dict(),
        }


# ── Redirect URL parser (no urllib dependency) ────────────────────────────────

def _parse_location(location: str, current_host: str,
                    current_port: int) -> tuple[str, int, str]:
    """
    Extract (host, port, path) from a Location header value.
    Handles absolute URLs (http://host/path) and absolute-path references (/path).
    """
    if location.startswith("http://"):
        rest  = location[7:]
        slash = rest.find("/")
        if slash == -1:
            hostport, path = rest, "/"
        else:
            hostport, path = rest[:slash], rest[slash:]
        if ":" in hostport:
            h, p = hostport.rsplit(":", 1)
            return h, int(p), path
        return hostport, 80, path

    if location.startswith("https://"):
        # HTTPS redirect: keep port 443, caller must handle TLS separately
        rest  = location[8:]
        slash = rest.find("/")
        if slash == -1:
            hostport, path = rest, "/"
        else:
            hostport, path = rest[:slash], rest[slash:]
        if ":" in hostport:
            h, p = hostport.rsplit(":", 1)
            return h, int(p), path
        return hostport, 443, path

    # Absolute-path reference: same host/port, new path
    return current_host, current_port, location
