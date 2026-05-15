"""
RADIUS (Remote Authentication Dial-In User Service) message builder
RFC 2865 (Authentication/Authorization) + RFC 2866 (Accounting)
+ RFC 3579 (Message-Authenticator / EAP over RADIUS)

Message format
──────────────
  Code(1) | Identifier(1) | Length(2) | Authenticator(16) | Attributes(var)

Request Authenticator (Access-Request, Accounting-Request):
  16 random bytes (random for Access-Request)
  For Accounting-Request: MD5(Code+ID+Length+16×0x00+Attrs+Secret)

Response Authenticator (Access-Accept/Reject/Challenge, Acct-Response):
  MD5(Code+ID+Length+RequestAuth+Attrs+Secret)

User-Password encryption (RFC 2865 §5.2):
  b1 = MD5(Secret + RequestAuth)
  c1 = password[0:16] XOR b1
  b2 = MD5(Secret + c1)
  c2 = password[16:32] XOR b2   (pad password to multiple of 16)

Message-Authenticator (RFC 3579 §3.2):
  HMAC-MD5(packet_with_msg_auth_zeroed, Secret)

Ports
─────
  1812  Authentication (Access-Request/Accept/Reject/Challenge)
  1813  Accounting    (Accounting-Request/Response)

Message codes
─────────────
   1  Access-Request
   2  Access-Accept
   3  Access-Reject
   4  Accounting-Request
   5  Accounting-Response
  11  Access-Challenge

Attribute IDs (key subset)
──────────────────────────
   1  User-Name
   2  User-Password
   4  NAS-IP-Address
   5  NAS-Port
   6  Service-Type
   7  Framed-Protocol
   8  Framed-IP-Address
  18  Reply-Message
  26  Vendor-Specific
  30  Called-Station-Id
  31  Calling-Station-Id
  32  NAS-Identifier
  40  Acct-Status-Type
  41  Acct-Delay-Time
  42  Acct-Input-Octets
  43  Acct-Output-Octets
  44  Acct-Session-Id
  46  Acct-Session-Time
  47  Acct-Input-Packets
  48  Acct-Output-Packets
  61  NAS-Port-Type
  79  EAP-Message
  80  Message-Authenticator
  87  NAS-Port-Id
"""

import hashlib
import hmac
import os
import random
import socket
import struct

# ── Message codes ─────────────────────────────────────────────────────────────
CODE_ACCESS_REQUEST    = 1
CODE_ACCESS_ACCEPT     = 2
CODE_ACCESS_REJECT     = 3
CODE_ACCOUNTING_REQUEST  = 4
CODE_ACCOUNTING_RESPONSE = 5
CODE_ACCESS_CHALLENGE  = 11
CODE_STATUS_SERVER     = 12
CODE_STATUS_CLIENT     = 13

CODE_NAMES = {
    1: "Access-Request",
    2: "Access-Accept",
    3: "Access-Reject",
    4: "Accounting-Request",
    5: "Accounting-Response",
    11: "Access-Challenge",
    12: "Status-Server",
    13: "Status-Client",
}

# ── Attribute IDs ─────────────────────────────────────────────────────────────
ATTR_USER_NAME          = 1
ATTR_USER_PASSWORD      = 2
ATTR_NAS_IP_ADDRESS     = 4
ATTR_NAS_PORT           = 5
ATTR_SERVICE_TYPE       = 6
ATTR_FRAMED_PROTOCOL    = 7
ATTR_FRAMED_IP_ADDRESS  = 8
ATTR_REPLY_MESSAGE      = 18
ATTR_VENDOR_SPECIFIC    = 26
ATTR_CALLED_STATION_ID  = 30
ATTR_CALLING_STATION_ID = 31
ATTR_NAS_IDENTIFIER     = 32
ATTR_ACCT_STATUS_TYPE   = 40
ATTR_ACCT_DELAY_TIME    = 41
ATTR_ACCT_INPUT_OCTETS  = 42
ATTR_ACCT_OUTPUT_OCTETS = 43
ATTR_ACCT_SESSION_ID    = 44
ATTR_ACCT_SESSION_TIME  = 46
ATTR_ACCT_INPUT_PACKETS = 47
ATTR_ACCT_OUTPUT_PACKETS = 48
ATTR_NAS_PORT_TYPE      = 61
ATTR_EAP_MESSAGE        = 79
ATTR_MESSAGE_AUTHENTICATOR = 80
ATTR_NAS_PORT_ID        = 87

# ── Service-Type values ────────────────────────────────────────────────────────
SERVICE_LOGIN           = 1
SERVICE_FRAMED          = 2
SERVICE_CALLBACK_LOGIN  = 3
SERVICE_AUTHENTICATE_ONLY = 8

# ── Framed-Protocol values ────────────────────────────────────────────────────
FRAMED_PPP = 1

# ── Acct-Status-Type values ───────────────────────────────────────────────────
ACCT_START           = 1
ACCT_STOP            = 2
ACCT_INTERIM_UPDATE  = 3

# ── NAS-Port-Type values ──────────────────────────────────────────────────────
NAS_PORT_ASYNC    = 0
NAS_PORT_VIRTUAL  = 5
NAS_PORT_ETHERNET = 15
NAS_PORT_WIFI     = 19   # IEEE 802.11


# ── Attribute builder helpers ──────────────────────────────────────────────────

def _attr(attr_type: int, value: bytes) -> bytes:
    """Build one RADIUS attribute: Type(1) + Length(1) + Value."""
    length = 2 + len(value)
    return bytes([attr_type, length]) + value


def attr_str(attr_type: int, value: str) -> bytes:
    return _attr(attr_type, value.encode("utf-8"))


def attr_uint32(attr_type: int, value: int) -> bytes:
    return _attr(attr_type, struct.pack(">I", value))


def attr_ipv4(attr_type: int, ip: str) -> bytes:
    return _attr(attr_type, socket.inet_aton(ip))


def attr_bytes(attr_type: int, value: bytes) -> bytes:
    return _attr(attr_type, value)


# ── Password encryption (RFC 2865 §5.2) ──────────────────────────────────────

def _encrypt_password(password: str, secret: str, auth: bytes) -> bytes:
    """
    Encrypt User-Password attribute value.
    Pads password to multiple of 16 bytes, then XORs with
    MD5(secret + auth) and MD5(secret + previous_cipher_block) for each block.
    """
    pw_bytes = password.encode("utf-8")
    # Pad to multiple of 16 bytes
    pad_len = (-len(pw_bytes)) % 16
    pw_bytes = pw_bytes + b"\x00" * pad_len

    secret_bytes = secret.encode("utf-8")
    result   = bytearray()
    last     = auth

    for i in range(0, len(pw_bytes), 16):
        b = hashlib.md5(secret_bytes + last).digest()
        block = bytes(x ^ y for x, y in zip(pw_bytes[i:i+16], b))
        result.extend(block)
        last = block

    return bytes(result)


# ── Accounting Authenticator (RFC 2866 §3) ────────────────────────────────────

def _accounting_auth(code: int, ident: int, attrs: bytes, secret: str) -> bytes:
    """
    Compute the Request Authenticator for Accounting-Request:
    MD5(Code + ID + Length + 16×0x00 + Attrs + Secret)
    """
    length = 20 + len(attrs)
    secret_b = secret.encode("utf-8")
    data = (bytes([code, ident])
            + struct.pack(">H", length)
            + b"\x00" * 16
            + attrs
            + secret_b)
    return hashlib.md5(data).digest()


# ── Message-Authenticator (RFC 3579 §3.2) ────────────────────────────────────

def _message_authenticator(packet_with_zeroed_ma: bytes, secret: str) -> bytes:
    """HMAC-MD5(packet, secret) — placed in attribute 80 (16 bytes)."""
    return hmac.new(secret.encode("utf-8"),
                    packet_with_zeroed_ma,
                    hashlib.md5).digest()


# ── Message builder ────────────────────────────────────────────────────────────

def _build(code: int, ident: int, auth: bytes, attrs: bytes) -> bytes:
    """Assemble a complete RADIUS message."""
    length = 20 + len(attrs)
    return (bytes([code, ident])
            + struct.pack(">H", length)
            + auth
            + attrs)


# ── Public message constructors ────────────────────────────────────────────────

def access_request(
    username:        str,
    password:        str,
    secret:          str,
    nas_ip:          str   = "127.0.0.1",
    nas_port:        int   = 0,
    nas_identifier:  str   = "AI-TrafficGen",
    calling_id:      str   = "",
    called_id:       str   = "",
    nas_port_type:   int   = NAS_PORT_WIFI,
    service_type:    int   = SERVICE_FRAMED,
    identifier:      int   = None,
    add_msg_auth:    bool  = True,
) -> tuple[bytes, bytes]:
    """
    Build an Access-Request packet (PAP authentication).

    Returns (packet_bytes, request_authenticator) so the caller
    can verify the response authenticator.
    """
    ident = (identifier if identifier is not None
             else random.randint(0, 255))
    request_auth = os.urandom(16)

    attrs  = attr_str(ATTR_USER_NAME, username)
    attrs += attr_bytes(ATTR_USER_PASSWORD,
                        _encrypt_password(password, secret, request_auth))
    attrs += attr_ipv4(ATTR_NAS_IP_ADDRESS, nas_ip)
    attrs += attr_uint32(ATTR_NAS_PORT, nas_port)
    attrs += attr_uint32(ATTR_SERVICE_TYPE, service_type)
    attrs += attr_str(ATTR_NAS_IDENTIFIER, nas_identifier)
    attrs += attr_uint32(ATTR_NAS_PORT_TYPE, nas_port_type)
    if calling_id:
        attrs += attr_str(ATTR_CALLING_STATION_ID, calling_id)
    if called_id:
        attrs += attr_str(ATTR_CALLED_STATION_ID, called_id)

    if add_msg_auth:
        # Append zeroed Message-Authenticator placeholder, compute HMAC
        ma_placeholder = _attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)
        packet_zeroed  = _build(CODE_ACCESS_REQUEST, ident,
                                request_auth, attrs + ma_placeholder)
        ma_value = _message_authenticator(packet_zeroed, secret)
        attrs += _attr(ATTR_MESSAGE_AUTHENTICATOR, ma_value)

    pkt = _build(CODE_ACCESS_REQUEST, ident, request_auth, attrs)
    return pkt, request_auth


def accounting_request_start(
    username:     str,
    session_id:   str,
    secret:       str,
    nas_ip:       str   = "127.0.0.1",
    nas_port:     int   = 0,
    nas_identifier: str = "AI-TrafficGen",
    framed_ip:    str   = "",
    nas_port_type: int  = NAS_PORT_WIFI,
    identifier:   int   = None,
) -> tuple[bytes, bytes]:
    """
    Build an Accounting-Request (Acct-Status-Type=Start).
    Returns (packet_bytes, request_authenticator).
    """
    ident = (identifier if identifier is not None
             else random.randint(0, 255))

    attrs  = attr_str(ATTR_USER_NAME,       username)
    attrs += attr_uint32(ATTR_ACCT_STATUS_TYPE, ACCT_START)
    attrs += attr_str(ATTR_ACCT_SESSION_ID, session_id)
    attrs += attr_uint32(ATTR_ACCT_DELAY_TIME, 0)
    attrs += attr_ipv4(ATTR_NAS_IP_ADDRESS,  nas_ip)
    attrs += attr_uint32(ATTR_NAS_PORT,      nas_port)
    attrs += attr_str(ATTR_NAS_IDENTIFIER,   nas_identifier)
    attrs += attr_uint32(ATTR_NAS_PORT_TYPE, nas_port_type)
    attrs += attr_uint32(ATTR_SERVICE_TYPE,  SERVICE_FRAMED)
    attrs += attr_uint32(ATTR_FRAMED_PROTOCOL, FRAMED_PPP)
    if framed_ip:
        attrs += attr_ipv4(ATTR_FRAMED_IP_ADDRESS, framed_ip)

    auth = _accounting_auth(CODE_ACCOUNTING_REQUEST, ident, attrs, secret)
    pkt  = _build(CODE_ACCOUNTING_REQUEST, ident, auth, attrs)
    return pkt, auth


def accounting_request_stop(
    username:        str,
    session_id:      str,
    secret:          str,
    nas_ip:          str   = "127.0.0.1",
    nas_port:        int   = 0,
    nas_identifier:  str   = "AI-TrafficGen",
    framed_ip:       str   = "",
    session_time_s:  int   = 0,
    input_octets:    int   = 0,
    output_octets:   int   = 0,
    input_packets:   int   = 0,
    output_packets:  int   = 0,
    nas_port_type:   int   = NAS_PORT_WIFI,
    identifier:      int   = None,
) -> tuple[bytes, bytes]:
    """
    Build an Accounting-Request (Acct-Status-Type=Stop) with session stats.
    Returns (packet_bytes, request_authenticator).
    """
    ident = (identifier if identifier is not None
             else random.randint(0, 255))

    attrs  = attr_str(ATTR_USER_NAME,        username)
    attrs += attr_uint32(ATTR_ACCT_STATUS_TYPE,  ACCT_STOP)
    attrs += attr_str(ATTR_ACCT_SESSION_ID,  session_id)
    attrs += attr_uint32(ATTR_ACCT_DELAY_TIME,    0)
    attrs += attr_uint32(ATTR_ACCT_SESSION_TIME,  session_time_s)
    attrs += attr_uint32(ATTR_ACCT_INPUT_OCTETS,  input_octets)
    attrs += attr_uint32(ATTR_ACCT_OUTPUT_OCTETS, output_octets)
    attrs += attr_uint32(ATTR_ACCT_INPUT_PACKETS, input_packets)
    attrs += attr_uint32(ATTR_ACCT_OUTPUT_PACKETS, output_packets)
    attrs += attr_ipv4(ATTR_NAS_IP_ADDRESS,  nas_ip)
    attrs += attr_uint32(ATTR_NAS_PORT,      nas_port)
    attrs += attr_str(ATTR_NAS_IDENTIFIER,   nas_identifier)
    attrs += attr_uint32(ATTR_NAS_PORT_TYPE, nas_port_type)
    attrs += attr_uint32(ATTR_SERVICE_TYPE,  SERVICE_FRAMED)
    if framed_ip:
        attrs += attr_ipv4(ATTR_FRAMED_IP_ADDRESS, framed_ip)

    auth = _accounting_auth(CODE_ACCOUNTING_REQUEST, ident, attrs, secret)
    pkt  = _build(CODE_ACCOUNTING_REQUEST, ident, auth, attrs)
    return pkt, auth


def accounting_request_interim(
    username:        str,
    session_id:      str,
    secret:          str,
    nas_ip:          str   = "127.0.0.1",
    input_octets:    int   = 0,
    output_octets:   int   = 0,
    session_time_s:  int   = 0,
    nas_identifier:  str   = "AI-TrafficGen",
    identifier:      int   = None,
) -> tuple[bytes, bytes]:
    """Accounting-Request (Acct-Status-Type=Interim-Update)."""
    ident = (identifier if identifier is not None
             else random.randint(0, 255))

    attrs  = attr_str(ATTR_USER_NAME,            username)
    attrs += attr_uint32(ATTR_ACCT_STATUS_TYPE,  ACCT_INTERIM_UPDATE)
    attrs += attr_str(ATTR_ACCT_SESSION_ID,      session_id)
    attrs += attr_uint32(ATTR_ACCT_DELAY_TIME,   0)
    attrs += attr_uint32(ATTR_ACCT_SESSION_TIME, session_time_s)
    attrs += attr_uint32(ATTR_ACCT_INPUT_OCTETS, input_octets)
    attrs += attr_uint32(ATTR_ACCT_OUTPUT_OCTETS, output_octets)
    attrs += attr_ipv4(ATTR_NAS_IP_ADDRESS,      nas_ip)
    attrs += attr_str(ATTR_NAS_IDENTIFIER,       nas_identifier)

    auth = _accounting_auth(CODE_ACCOUNTING_REQUEST, ident, attrs, secret)
    pkt  = _build(CODE_ACCOUNTING_REQUEST, ident, auth, attrs)
    return pkt, auth


# ── Response parser ────────────────────────────────────────────────────────────

def parse_response(data: bytes, request_auth: bytes, secret: str) -> dict:
    """
    Parse a RADIUS response and verify the Response Authenticator.

    Returns:
      code            : message code (2=Accept, 3=Reject, 5=Acct-Response, 11=Challenge)
      code_name       : human-readable
      identifier      : echo of request identifier
      auth_valid      : True if Response-Authenticator matches
      framed_ip       : Framed-IP-Address (if present)
      reply_message   : Reply-Message text (if present)
      attrs           : dict of attr_type → bytes (raw value)
    """
    if len(data) < 20:
        return {}

    code   = data[0]
    ident  = data[1]
    length = struct.unpack_from(">H", data, 2)[0]
    resp_auth = data[4:20]
    attrs_bytes = data[20:length]

    # Verify Response Authenticator:
    # MD5(Code + ID + Length + RequestAuth + Attrs + Secret)
    secret_b   = secret.encode("utf-8")
    check_data = (bytes([code, ident])
                  + struct.pack(">H", length)
                  + request_auth
                  + attrs_bytes
                  + secret_b)
    expected_auth = hashlib.md5(check_data).digest()
    auth_valid = (expected_auth == resp_auth)

    result = {
        "code":          code,
        "code_name":     CODE_NAMES.get(code, f"code={code}"),
        "identifier":    ident,
        "auth_valid":    auth_valid,
        "framed_ip":     None,
        "reply_message": None,
        "attrs":         {},
    }

    # Parse attributes
    pos = 0
    while pos + 2 <= len(attrs_bytes):
        a_type = attrs_bytes[pos]
        a_len  = attrs_bytes[pos + 1]
        if a_len < 2 or pos + a_len > len(attrs_bytes):
            break
        a_val = attrs_bytes[pos + 2: pos + a_len]
        result["attrs"][a_type] = a_val
        pos += a_len

        if a_type == ATTR_FRAMED_IP_ADDRESS and len(a_val) == 4:
            result["framed_ip"] = socket.inet_ntoa(a_val)
        elif a_type == ATTR_REPLY_MESSAGE:
            result["reply_message"] = a_val.decode("utf-8", errors="replace")

    return result
