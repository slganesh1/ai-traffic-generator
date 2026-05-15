"""
MQTT v3.1.1 message builder
OASIS MQTT Version 3.1.1 (docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/)
Transport: TCP port 1883 (plain), 8883 (TLS)

Packet format
─────────────
Every MQTT Control Packet has:
  Fixed header  (1–5 bytes)
    byte 0: bits 7-4 = Packet Type, bits 3-0 = Flags
    bytes 1+: Remaining Length (variable-length encoding)
  Variable header (type-dependent)
  Payload (type-dependent)

Variable-length encoding
  Each byte contributes 7 bits of value; MSB=1 means "more bytes follow".
  Maximum 4 bytes → up to 268,435,455 bytes payload.

Packet types (decimal)
──────────────────────
   1  CONNECT
   2  CONNACK
   3  PUBLISH
   4  PUBACK
   5  PUBREC
   6  PUBREL
   7  PUBCOMP
   8  SUBSCRIBE
   9  SUBACK
  10  UNSUBSCRIBE
  11  UNSUBACK
  12  PINGREQ
  13  PINGRESP
  14  DISCONNECT

CONNACK return codes
────────────────────
  0x00  Accepted
  0x01  Unacceptable protocol version
  0x02  Identifier rejected
  0x03  Server unavailable
  0x04  Bad user name or password
  0x05  Not authorized

QoS levels
──────────
  0  At most once  (no ACK)
  1  At least once (PUBACK)
  2  Exactly once  (PUBREC/PUBREL/PUBCOMP)
"""

import struct

# ── Packet type constants ──────────────────────────────────────────────────────
CONNECT     = 1
CONNACK     = 2
PUBLISH     = 3
PUBACK      = 4
PUBREC      = 5
PUBREL      = 6
PUBCOMP     = 7
SUBSCRIBE   = 8
SUBACK      = 9
UNSUBSCRIBE = 10
UNSUBACK    = 11
PINGREQ     = 12
PINGRESP    = 13
DISCONNECT  = 14

PTYPE_NAMES = {
    1:  "CONNECT",
    2:  "CONNACK",
    3:  "PUBLISH",
    4:  "PUBACK",
    5:  "PUBREC",
    6:  "PUBREL",
    7:  "PUBCOMP",
    8:  "SUBSCRIBE",
    9:  "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
}

# CONNACK return codes
RC_ACCEPTED         = 0x00
RC_BAD_PROTO        = 0x01
RC_ID_REJECTED      = 0x02
RC_SERVER_UNAVAIL   = 0x03
RC_BAD_CREDENTIALS  = 0x04
RC_NOT_AUTHORIZED   = 0x05

RC_NAMES = {
    0: "ACCEPTED",
    1: "BAD_PROTO_VERSION",
    2: "ID_REJECTED",
    3: "SERVER_UNAVAILABLE",
    4: "BAD_CREDENTIALS",
    5: "NOT_AUTHORIZED",
}

# SUBACK return codes
SUBACK_QOS0 = 0x00
SUBACK_QOS1 = 0x01
SUBACK_QOS2 = 0x02
SUBACK_FAIL = 0x80


# ── Low-level helpers ─────────────────────────────────────────────────────────

def _encode_remaining(n: int) -> bytes:
    """Encode MQTT variable-length remaining-length field (1–4 bytes)."""
    result = []
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            byte |= 0x80
        result.append(byte)
        if not n:
            break
    return bytes(result)


def _utf8(s: str) -> bytes:
    """MQTT UTF-8 string: 2-byte big-endian length prefix + UTF-8 bytes."""
    encoded = s.encode("utf-8")
    return struct.pack(">H", len(encoded)) + encoded


def _fixed_header(ptype: int, flags: int, remaining: bytes) -> bytes:
    """Build fixed header byte + remaining-length bytes."""
    return bytes([(ptype << 4) | (flags & 0x0F)]) + remaining


def _packet(ptype: int, flags: int, body: bytes) -> bytes:
    """Full MQTT packet: fixed-header + body."""
    return _fixed_header(ptype, flags, _encode_remaining(len(body))) + body


# ── Packet builders ───────────────────────────────────────────────────────────

def connect(
    client_id:      str   = "mqttclient",
    username:       str   = "",
    password:       str   = "",
    keep_alive:     int   = 60,
    clean_session:  bool  = True,
    will_topic:     str   = "",
    will_message:   bytes = b"",
    will_qos:       int   = 0,
    will_retain:    bool  = False,
) -> bytes:
    """
    MQTT CONNECT packet (type 1).

    Protocol: MQTT 3.1.1 (magic string "MQTT", level 0x04).
    Connect flags byte:
      bit 7 – Username flag
      bit 6 – Password flag
      bit 5 – Will Retain
      bits 4-3 – Will QoS
      bit 2 – Will Flag
      bit 1 – Clean Session
      bit 0 – reserved (0)
    """
    # Variable header: protocol name + level + flags + keep-alive
    proto_name  = _utf8("MQTT")
    proto_level = bytes([0x04])   # MQTT 3.1.1

    connect_flags = 0x00
    if clean_session:
        connect_flags |= 0x02
    if will_topic:
        connect_flags |= 0x04
        connect_flags |= (will_qos & 0x03) << 3
        if will_retain:
            connect_flags |= 0x20
    if username:
        connect_flags |= 0x80
    if password:
        connect_flags |= 0x40

    var_header = proto_name + proto_level + bytes([connect_flags]) + struct.pack(">H", keep_alive)

    # Payload: client_id (required), then will, username, password if flagged
    payload = _utf8(client_id)
    if will_topic:
        payload += _utf8(will_topic)
        payload += struct.pack(">H", len(will_message)) + will_message
    if username:
        payload += _utf8(username)
    if password:
        payload += _utf8(password)

    return _packet(CONNECT, 0, var_header + payload)


def publish(
    topic:          str,
    payload:        bytes | str,
    qos:            int  = 0,
    retain:         bool = False,
    dup:            bool = False,
    packet_id:      int  = 1,
) -> bytes:
    """
    MQTT PUBLISH packet (type 3).
    Flags byte: DUP(3) | QoS(2-1) | RETAIN(0)
    Variable header: topic + packet_id (QoS 1/2 only).
    """
    if isinstance(payload, str):
        payload = payload.encode("utf-8")

    flags = 0
    if retain:
        flags |= 0x01
    flags |= (qos & 0x03) << 1
    if dup:
        flags |= 0x08

    var_header = _utf8(topic)
    if qos > 0:
        var_header += struct.pack(">H", packet_id)

    return _packet(PUBLISH, flags, var_header + payload)


def puback(packet_id: int = 1) -> bytes:
    """MQTT PUBACK packet (type 4) — acknowledges QoS 1 PUBLISH."""
    return _packet(PUBACK, 0, struct.pack(">H", packet_id))


def subscribe(
    topics:    list[tuple[str, int]],   # [(topic_filter, qos), ...]
    packet_id: int = 1,
) -> bytes:
    """
    MQTT SUBSCRIBE packet (type 8, flags=0b0010).
    Variable header: packet_id.
    Payload: one or more topic-filter + QoS pairs.
    """
    var_header = struct.pack(">H", packet_id)
    payload = b""
    for topic_filter, qos in topics:
        payload += _utf8(topic_filter) + bytes([qos & 0x03])
    return _packet(SUBSCRIBE, 0b0010, var_header + payload)


def unsubscribe(
    topics:    list[str],
    packet_id: int = 1,
) -> bytes:
    """
    MQTT UNSUBSCRIBE packet (type 10, flags=0b0010).
    """
    var_header = struct.pack(">H", packet_id)
    payload = b""
    for topic_filter in topics:
        payload += _utf8(topic_filter)
    return _packet(UNSUBSCRIBE, 0b0010, var_header + payload)


def pingreq() -> bytes:
    """MQTT PINGREQ packet (type 12) — empty body."""
    return _packet(PINGREQ, 0, b"")


def disconnect() -> bytes:
    """MQTT DISCONNECT packet (type 14) — empty body."""
    return _packet(DISCONNECT, 0, b"")


# ── Response parser ────────────────────────────────────────────────────────────

def _decode_remaining(data: bytes, offset: int) -> tuple[int, int]:
    """
    Decode variable-length remaining-length starting at offset.
    Returns (value, bytes_consumed).
    """
    multiplier = 1
    value = 0
    consumed = 0
    while True:
        if offset + consumed >= len(data):
            return -1, 0
        byte = data[offset + consumed]
        value += (byte & 0x7F) * multiplier
        multiplier <<= 7
        consumed += 1
        if not (byte & 0x80):
            break
        if consumed >= 4:
            return -1, 0
    return value, consumed


def parse_packet(data: bytes, offset: int = 0) -> dict | None:
    """
    Parse one MQTT packet starting at offset.

    Returns dict with:
      ptype, ptype_name, flags, remaining_length, body,
      return_code (CONNACK), session_present (CONNACK),
      packet_id (PUBACK/SUBACK/UNSUBACK),
      granted_qos (list, SUBACK),
      topic (PUBLISH), payload (PUBLISH),
      next_offset
    Or None if data is too short / malformed.
    """
    if offset >= len(data):
        return None

    byte0 = data[offset]
    ptype = (byte0 >> 4) & 0x0F
    flags = byte0 & 0x0F

    remaining, consumed = _decode_remaining(data, offset + 1)
    if remaining < 0:
        return None

    header_len = 1 + consumed
    total_len  = header_len + remaining
    if offset + total_len > len(data):
        return None

    body = data[offset + header_len: offset + total_len]
    result = {
        "ptype":            ptype,
        "ptype_name":       PTYPE_NAMES.get(ptype, f"UNKNOWN({ptype})"),
        "flags":            flags,
        "remaining_length": remaining,
        "body":             body,
        "return_code":      None,
        "session_present":  False,
        "packet_id":        None,
        "granted_qos":      [],
        "topic":            "",
        "payload":          b"",
        "next_offset":      offset + total_len,
    }

    if ptype == CONNACK and len(body) >= 2:
        result["session_present"] = bool(body[0] & 0x01)
        result["return_code"]     = body[1]
        result["return_code_name"] = RC_NAMES.get(body[1], f"0x{body[1]:02X}")

    elif ptype == PUBLISH:
        # topic
        if len(body) >= 2:
            tlen = struct.unpack_from(">H", body, 0)[0]
            if 2 + tlen <= len(body):
                result["topic"] = body[2: 2 + tlen].decode("utf-8", errors="replace")
                pos = 2 + tlen
                qos = (flags >> 1) & 0x03
                if qos > 0 and pos + 2 <= len(body):
                    result["packet_id"] = struct.unpack_from(">H", body, pos)[0]
                    pos += 2
                result["payload"] = body[pos:]

    elif ptype in (PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK) and len(body) >= 2:
        result["packet_id"] = struct.unpack_from(">H", body, 0)[0]

    elif ptype == SUBACK and len(body) >= 3:
        result["packet_id"] = struct.unpack_from(">H", body, 0)[0]
        result["granted_qos"] = list(body[2:])

    return result


def parse_stream(data: bytes) -> list[dict]:
    """Parse all consecutive MQTT packets from a TCP stream buffer."""
    packets = []
    offset = 0
    while offset < len(data):
        pkt = parse_packet(data, offset)
        if pkt is None:
            break
        packets.append(pkt)
        offset = pkt["next_offset"]
    return packets
