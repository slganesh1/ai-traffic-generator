"""
RFC 3261 compliant SIP message builder.

Key compliance points implemented:
  - Via branch MUST start with "z9hG4bK" magic cookie (RFC 3261 §8.1.1.7)
  - INVITE MUST carry SDP body with Content-Type + Content-Length (RFC 3261 §13.2.1)
  - Contact header required for REGISTER and INVITE
  - From/To tags correctly placed (From always has tag; To has tag only in responses)
  - CSeq method must match request-line method
  - Max-Forwards: 70 (RFC 3261 §20.22)
  - Allow header for capability advertisement
  - P-Preferred-Identity for IMS (3GPP TS 24.229)
  - P-Access-Network-Info for IMS
"""

import hashlib
import re
import uuid


def _branch() -> str:
    """RFC 3261 §8.1.1.7: branch MUST start with magic cookie z9hG4bK."""
    return f"z9hG4bK{uuid.uuid4().hex[:12]}"


def _tag() -> str:
    return uuid.uuid4().hex[:8]


def _call_id(local_ip: str) -> str:
    return f"{uuid.uuid4().hex[:12]}@{local_ip}"


def _crlf(lines: list) -> bytes:
    """Join lines with CRLF, terminate headers with double CRLF."""
    return "\r\n".join(lines).encode("utf-8")


# ── REGISTER ──────────────────────────────────────────────────────────────────

def register(
    registrar:      str,
    aor:            str,          # address of record, e.g. "user@domain.com"
    local_ip:       str  = "127.0.0.1",
    local_port:     int  = 5060,
    expires:        int  = 3600,
    cseq:           int  = 1,
    auth_header:    str  = None,  # Authorization header value if re-registering
    user_agent:     str  = "",    # override UA string (e.g. "3GPP-gm/Release-14")
    extra_headers:  dict = None,  # extra headers dict (e.g. IMS P-headers)
) -> bytes:
    """
    RFC 3261 §10 compliant SIP REGISTER.
    Mandatory headers: Via, From, To, Call-ID, CSeq, Contact, Content-Length.
    """
    branch   = _branch()
    from_tag = _tag()
    call_id  = _call_id(local_ip)
    ua       = user_agent or "AT-TrafficGen/2.0"

    lines = [
        f"REGISTER sip:{registrar} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={branch};rport",
        f"From: <sip:{aor}>;tag={from_tag}",
        f"To: <sip:{aor}>",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} REGISTER",
        f"Contact: <sip:{aor}@{local_ip}:{local_port};transport=udp>;expires={expires}",
        f"Expires: {expires}",
        f"Max-Forwards: 70",
        f"User-Agent: {ua}",
        f"Allow: REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS, MESSAGE, UPDATE, PRACK",
        f"Supported: 100rel, timer, replaces, norefersub",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    if auth_header:
        lines.append(f"Authorization: {auth_header}")
    lines += ["Content-Length: 0", "", ""]
    return _crlf(lines)


# ── INVITE ────────────────────────────────────────────────────────────────────

def _sdp_body(local_ip: str, rtp_port: int, version: int = 1) -> bytes:
    """
    Build an RFC 4566 SDP offer/answer for an audio session.
    version increments on re-INVITE (SDP version field 'o=' line).
    """
    lines = [
        "v=0",
        f"o=- {uuid.uuid4().int >> 96} {version} IN IP4 {local_ip}",
        "s=AT-TrafficGen",
        f"c=IN IP4 {local_ip}",
        "t=0 0",
        f"m=audio {rtp_port} RTP/AVP 0 8 18 96 97 101",
        "a=rtpmap:0 PCMU/8000",
        "a=rtpmap:8 PCMA/8000",
        "a=rtpmap:18 G729/8000",
        "a=rtpmap:96 AMR/8000",
        "a=rtpmap:97 AMR-WB/16000",
        "a=rtpmap:101 telephone-event/8000",
        "a=fmtp:101 0-15",
        "a=sendrecv",
        "a=ptime:20",
        "a=maxptime:40",
        "",
    ]
    return "\r\n".join(lines).encode("utf-8")


def invite(
    request_uri:     str,           # sip:called@domain
    to_uri:          str,           # sip:called@domain
    from_uri:        str,           # sip:caller@domain
    proxy:           str,           # outbound proxy IP
    local_ip:        str  = "127.0.0.1",
    local_port:      int  = 5060,
    rtp_port:        int  = 20000,
    cseq:            int  = 1,
    session_expires: int  = 1800,
    min_se:          int  = 90,
    call_id:         str  = None,
    from_tag:        str  = None,
    user_agent:      str  = "",     # override UA (e.g. "Zoom/5.17.1 SIP")
    extra_headers:   dict = None,   # IMS P-headers, X-headers, etc.
    sdp_codecs:      list = None,   # codec lines for SDP m= section
) -> bytes:
    """
    RFC 3261 §13.2.1 compliant SIP INVITE with optional app-specific headers.
    """
    branch   = _branch()
    from_tag = from_tag or _tag()
    call_id  = call_id or _call_id(local_ip)
    ua       = user_agent or "AT-TrafficGen/2.0"
    sdp      = _sdp_body(local_ip, rtp_port, version=1)

    lines = [
        f"INVITE {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={branch};rport",
        f"Route: <sip:{proxy};lr>",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} INVITE",
        f"Contact: <sip:{local_ip}:{local_port};transport=udp>",
        f"Max-Forwards: 70",
        f"User-Agent: {ua}",
        f"Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, PRACK, INFO",
        f"Supported: 100rel, timer, replaces",
        f"Require: 100rel",
        f"Session-Expires: {session_expires};refresher=uac",
        f"Min-SE: {min_se}",
        f"P-Preferred-Identity: <{from_uri}>",
    ]
    # Inject extra P-headers / IMS headers (VoLTE, Teams, etc.)
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    lines += [
        f"Content-Type: application/sdp",
        f"Content-Length: {len(sdp)}",
        "",
    ]
    return _crlf(lines) + sdp


def re_invite(
    request_uri:     str,   # dialog.remote_target
    to_uri:          str,
    to_tag:          str,   # dialog.to_tag  (MUST be preserved)
    from_uri:        str,
    from_tag:        str,   # dialog.from_tag (MUST be preserved)
    call_id:         str,   # dialog.call_id  (MUST be preserved for in-dialog)
    cseq:            int,
    local_ip:        str = "127.0.0.1",
    local_port:      int = 5060,
    rtp_port:        int = 20000,
    session_expires: int = 1800,
    sdp_version:     int = 2,    # increment vs original offer
) -> bytes:
    """
    In-dialog re-INVITE (RFC 3261 §14) for session timer refresh or hold/resume.

    Critical differences from initial INVITE:
      • Call-ID, From-tag, To-tag PRESERVED (same dialog)
      • To header carries the To-tag
      • No Route header needed if remote_target was set from Contact
      • SDP version incremented ('o=' line version field)
      • Session-Expires header to re-negotiate timer
    """
    sdp = _sdp_body(local_ip, rtp_port, version=sdp_version)

    lines = [
        f"INVITE {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>;tag={to_tag}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} INVITE",
        f"Contact: <sip:{local_ip}:{local_port};transport=udp>",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, PRACK, INFO",
        f"Supported: 100rel, timer, replaces",
        f"Session-Expires: {session_expires};refresher=uac",
        f"Min-SE: 90",
        f"Content-Type: application/sdp",
        f"Content-Length: {len(sdp)}",
        "",
    ]
    return _crlf(lines) + sdp


# ── ACK ───────────────────────────────────────────────────────────────────────

def ack(
    request_uri: str,
    to_uri:      str,
    to_tag:      str,
    from_uri:    str,
    from_tag:    str,
    call_id:     str,
    cseq:        int,
    local_ip:    str = "127.0.0.1",
    local_port:  int = 5060,
) -> bytes:
    """RFC 3261 §17.1.1.3 ACK for 2xx responses to INVITE."""
    lines = [
        f"ACK {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>;tag={to_tag}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} ACK",
        f"Max-Forwards: 70",
        f"Content-Length: 0",
        "", "",
    ]
    return _crlf(lines)


# ── BYE ───────────────────────────────────────────────────────────────────────

def bye(
    request_uri: str,
    to_uri:      str,
    to_tag:      str,
    from_uri:    str,
    from_tag:    str,
    call_id:     str,
    local_ip:    str = "127.0.0.1",
    local_port:  int = 5060,
    cseq:        int = 2,
) -> bytes:
    """RFC 3261 §15 BYE — call teardown."""
    lines = [
        f"BYE {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>;tag={to_tag}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} BYE",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Reason: SIP;cause=200;text=\"Normal Clearing\"",
        f"Content-Length: 0",
        "", "",
    ]
    return _crlf(lines)


# ── OPTIONS (keepalive / capability query) ────────────────────────────────────

def options(
    proxy:      str,
    local_ip:   str  = "127.0.0.1",
    local_port: int  = 5060,
    from_uri:   str  = None,   # override From (e.g. registered AOR)
    to_uri:     str  = None,   # override To
    call_id:    str  = None,   # keep same Call-ID across keepalive series
    cseq:       int  = 1,
) -> bytes:
    """
    RFC 3261 §11 OPTIONS — NAT keepalive and capability probe.

    Two usage modes:
      Out-of-dialog probe : from_uri/to_uri/call_id all None
                            → generates fresh From/Call-ID each time
      Registered keepalive: pass from_uri=registered AOR, to_uri=proxy URI,
                            call_id=stable ID (same across series)
                            → proxy sees it as an ongoing keepalive dialog
    """
    _from  = from_uri or f"sip:probe@{local_ip}"
    _to    = to_uri   or f"sip:{proxy}"
    _cid   = call_id  or _call_id(local_ip)

    lines = [
        f"OPTIONS {_to} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{_from}>;tag={_tag()}",
        f"To: <{_to}>",
        f"Call-ID: {_cid}",
        f"CSeq: {cseq} OPTIONS",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Accept: application/sdp",
        f"Content-Length: 0",
        "", "",
    ]
    return _crlf(lines)


# ── MESSAGE (SMS over IMS) ────────────────────────────────────────────────────

def message(
    target:     str,
    from_uri:   str,
    body_text:  str  = "Test message from AT-TrafficGen",
    local_ip:   str  = "127.0.0.1",
    local_port: int  = 5060,
) -> bytes:
    """RFC 3428 MESSAGE method — SMS over IMS."""
    body = body_text.encode("utf-8")
    lines = [
        f"MESSAGE {target} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={_tag()}",
        f"To: <{target}>",
        f"Call-ID: {_call_id(local_ip)}",
        f"CSeq: 1 MESSAGE",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Content-Type: text/plain;charset=UTF-8",
        f"Content-Length: {len(body)}",
        f"",
    ]
    return _crlf(lines) + body


# ── Digest Authentication (RFC 2617) ─────────────────────────────────────────

def build_digest_auth(
    method:    str,
    uri:       str,
    challenge: str,   # full header value of WWW-Authenticate / Proxy-Authenticate
    username:  str,
    password:  str = "",
) -> str:
    """
    Compute RFC 2617 Digest response and return the Authorization header value.

    Supports:
      - algorithm: MD5 (default) or MD5-sess
      - qop: auth (preferred) or legacy (no qop)
      - opaque: echoed back unchanged

    Example challenge:
      Digest realm="ims.example.com", nonce="abc123", algorithm=MD5, qop="auth"
    """
    # ── Parse challenge params ────────────────────────────────────────────────
    params: dict[str, str] = {}
    # Match key="value" or key=value
    for m in re.finditer(r'(\w+)=(?:"([^"]*?)"|([^\s,]+))', challenge):
        params[m.group(1).lower()] = m.group(2) or m.group(3)

    realm     = params.get("realm", "")
    nonce     = params.get("nonce", "")
    algorithm = params.get("algorithm", "MD5").upper()
    qop_opts  = params.get("qop", "")
    opaque    = params.get("opaque")

    qop    = "auth" if "auth" in qop_opts else None
    nc     = "00000001"
    cnonce = uuid.uuid4().hex[:8]

    # ── HA1 ───────────────────────────────────────────────────────────────────
    ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
    if algorithm == "MD5-SESS":
        ha1 = hashlib.md5(f"{ha1}:{nonce}:{cnonce}".encode()).hexdigest()

    # ── HA2 ───────────────────────────────────────────────────────────────────
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()

    # ── Response ──────────────────────────────────────────────────────────────
    if qop:
        resp_str = f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}"
    else:
        resp_str = f"{ha1}:{nonce}:{ha2}"
    response = hashlib.md5(resp_str.encode()).hexdigest()

    # ── Build Authorization header value ──────────────────────────────────────
    auth = (
        f'Digest username="{username}", realm="{realm}", '
        f'nonce="{nonce}", uri="{uri}", '
        f'algorithm={algorithm}, response="{response}"'
    )
    if qop:
        auth += f', qop={qop}, nc={nc}, cnonce="{cnonce}"'
    if opaque:
        auth += f', opaque="{opaque}"'
    return auth


# ── PRACK (RFC 3262) ──────────────────────────────────────────────────────────

def prack(
    request_uri:  str,
    to_uri:       str,
    to_tag:       str,
    from_uri:     str,
    from_tag:     str,
    call_id:      str,
    rseq:         int,       # RSeq value from the provisional response
    cseq_invite:  int,       # CSeq number of the original INVITE
    cseq:         int,       # CSeq for this PRACK (must be > INVITE CSeq)
    local_ip:     str = "127.0.0.1",
    local_port:   int = 5060,
) -> bytes:
    """
    RFC 3262 §4 PRACK — Provisional Response ACKnowledgement.

    Must be sent within 64*T1 when server sends a 1xx with Require: 100rel.
    RAck header = "<RSeq> <CSeq-num> INVITE"
    """
    lines = [
        f"PRACK {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>;tag={to_tag}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} PRACK",
        f"RAck: {rseq} {cseq_invite} INVITE",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Content-Length: 0",
        "", "",
    ]
    return _crlf(lines)


# ── UPDATE (RFC 3311) ─────────────────────────────────────────────────────────

def update(
    request_uri:     str,
    to_uri:          str,
    to_tag:          str,
    from_uri:        str,
    from_tag:        str,
    call_id:         str,
    cseq:            int,
    local_ip:        str = "127.0.0.1",
    local_port:      int = 5060,
    rtp_port:        int = 20000,
    session_expires: int = 0,    # >0 → include Session-Expires for timer refresh
    sdp_version:     int = 2,
) -> bytes:
    """
    RFC 3311 UPDATE — modify session parameters within an early or confirmed dialog.
    When session_expires > 0, includes Session-Expires header for RFC 4028 refresh.
    Carries SDP body (same media params or new ones for hold/resume).
    """
    sdp = _sdp_body(local_ip, rtp_port, version=sdp_version)

    lines = [
        f"UPDATE {request_uri} SIP/2.0",
        f"Via: SIP/2.0/UDP {local_ip}:{local_port};branch={_branch()};rport",
        f"From: <{from_uri}>;tag={from_tag}",
        f"To: <{to_uri}>;tag={to_tag}",
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} UPDATE",
        f"Max-Forwards: 70",
        f"User-Agent: AT-TrafficGen/2.0",
        f"Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, PRACK, INFO",
        f"Supported: timer, replaces",
    ]
    if session_expires > 0:
        lines.append(f"Session-Expires: {session_expires};refresher=uac")
        lines.append("Min-SE: 90")
    lines += [
        f"Content-Type: application/sdp",
        f"Content-Length: {len(sdp)}",
        "",
    ]
    return _crlf(lines) + sdp
