"""
SMPP (Short Message Peer-to-Peer) v3.4 message builder
SMPP Protocol Specification v3.4 (www.smpp.org)
Transport: TCP port 2775

Message format
──────────────
Every SMPP PDU begins with a fixed 16-byte header:

  command_length   (4 bytes BE) — total PDU length including header
  command_id       (4 bytes BE) — identifies PDU type (see CMD_* constants)
  command_status   (4 bytes BE) — 0 = success; non-zero = error code
  sequence_number  (4 bytes BE) — request/response correlation

Field types
───────────
  C-Octet String : null-terminated UTF-8/ASCII string
  Octet String   : raw bytes with explicit preceding length field (1 byte)
  Integer        : unsigned big-endian; size varies (1, 2, or 4 bytes)

Command IDs (key subset)
────────────────────────
  0x00000001  bind_receiver
  0x00000002  bind_transmitter
  0x00000009  bind_transceiver
  0x80000009  bind_transceiver_resp
  0x00000004  submit_sm
  0x80000004  submit_sm_resp
  0x00000005  deliver_sm
  0x80000005  deliver_sm_resp
  0x00000006  unbind
  0x80000006  unbind_resp
  0x00000015  enquire_link
  0x80000015  enquire_link_resp
  0x80000000  generic_nack

Command status codes
────────────────────
  0x00000000  ESME_ROK          — no error
  0x00000001  ESME_RINVMSGLEN   — message length invalid
  0x00000005  ESME_RINVDSTADR   — invalid destination address
  0x00000008  ESME_RSYSERR      — system error
  0x0000000D  ESME_RBINDFAIL    — bind failed
  0x0000000E  ESME_RINVPASWD    — invalid password
  0x0000000F  ESME_RINVSYSID    — invalid system ID
  0x00000033  ESME_RTHROTTLED   — throttling error (exceed rate)
  0x00000061  ESME_RINVOPTPARSTREAM — optional parameter stream

Data coding
───────────
  0x00  SMSC default alphabet (GSM 03.38)
  0x01  IA5 (CCITT T.50) / ASCII
  0x03  Latin 1 (ISO 8859-1)
  0x08  UCS2 (ISO/IEC-10646)
  0xF5  Latin Hebrew
"""

import struct

# ── Command IDs ───────────────────────────────────────────────────────────────
CMD_BIND_RECEIVER           = 0x00000001
CMD_BIND_RECEIVER_RESP      = 0x80000001
CMD_BIND_TRANSMITTER        = 0x00000002
CMD_BIND_TRANSMITTER_RESP   = 0x80000002
CMD_BIND_TRANSCEIVER        = 0x00000009
CMD_BIND_TRANSCEIVER_RESP   = 0x80000009
CMD_SUBMIT_SM               = 0x00000004
CMD_SUBMIT_SM_RESP          = 0x80000004
CMD_DELIVER_SM              = 0x00000005
CMD_DELIVER_SM_RESP         = 0x80000005
CMD_UNBIND                  = 0x00000006
CMD_UNBIND_RESP             = 0x80000006
CMD_ENQUIRE_LINK            = 0x00000015
CMD_ENQUIRE_LINK_RESP       = 0x80000015
CMD_GENERIC_NACK            = 0x80000000

CMD_NAMES = {
    0x00000001: "bind_receiver",
    0x80000001: "bind_receiver_resp",
    0x00000002: "bind_transmitter",
    0x80000002: "bind_transmitter_resp",
    0x00000009: "bind_transceiver",
    0x80000009: "bind_transceiver_resp",
    0x00000004: "submit_sm",
    0x80000004: "submit_sm_resp",
    0x00000005: "deliver_sm",
    0x80000005: "deliver_sm_resp",
    0x00000006: "unbind",
    0x80000006: "unbind_resp",
    0x00000015: "enquire_link",
    0x80000015: "enquire_link_resp",
    0x80000000: "generic_nack",
}

# ── Status codes ──────────────────────────────────────────────────────────────
ESME_ROK        = 0x00000000
ESME_RINVMSGLEN = 0x00000001
ESME_RINVDSTADR = 0x00000005
ESME_RSYSERR    = 0x00000008
ESME_RBINDFAIL  = 0x0000000D
ESME_RINVPASWD  = 0x0000000E
ESME_RINVSYSID  = 0x0000000F
ESME_RTHROTTLED = 0x00000033

STATUS_NAMES = {
    0x00000000: "ESME_ROK",
    0x00000001: "ESME_RINVMSGLEN",
    0x00000005: "ESME_RINVDSTADR",
    0x00000008: "ESME_RSYSERR",
    0x0000000D: "ESME_RBINDFAIL",
    0x0000000E: "ESME_RINVPASWD",
    0x0000000F: "ESME_RINVSYSID",
    0x00000033: "ESME_RTHROTTLED",
}

# ── TON / NPI values ──────────────────────────────────────────────────────────
TON_UNKNOWN       = 0x00
TON_INTERNATIONAL = 0x01
TON_NATIONAL      = 0x02
TON_ALPHANUMERIC  = 0x05

NPI_UNKNOWN   = 0x00
NPI_ISDN_E164 = 0x01

# ── Data coding ───────────────────────────────────────────────────────────────
DATA_CODING_DEFAULT = 0x00   # GSM 03.38
DATA_CODING_ASCII   = 0x01
DATA_CODING_LATIN1  = 0x03
DATA_CODING_UCS2    = 0x08


# ── Low-level helpers ─────────────────────────────────────────────────────────

def _cstr(s: str) -> bytes:
    """Encode a C-Octet String (null-terminated UTF-8)."""
    return s.encode("ascii", errors="replace") + b"\x00"


def _header(command_id: int, command_status: int,
            sequence_number: int, body: bytes) -> bytes:
    """Build a complete SMPP PDU."""
    length = 16 + len(body)
    return struct.pack(">IIII", length, command_id, command_status,
                       sequence_number) + body


# ── PDU builders ──────────────────────────────────────────────────────────────

def bind_transceiver(
    system_id:         str = "smpptest",
    password:          str = "password",
    system_type:       str = "",
    interface_version: int = 0x34,    # SMPP v3.4
    addr_ton:          int = TON_UNKNOWN,
    addr_npi:          int = NPI_UNKNOWN,
    address_range:     str = "",
    sequence_number:   int = 1,
) -> bytes:
    """SMPP bind_transceiver PDU (CMD 0x00000009)."""
    body = (
        _cstr(system_id[:15])
        + _cstr(password[:8])
        + _cstr(system_type[:12])
        + bytes([interface_version, addr_ton, addr_npi])
        + _cstr(address_range[:40])
    )
    return _header(CMD_BIND_TRANSCEIVER, ESME_ROK, sequence_number, body)


def bind_transmitter(
    system_id:         str = "smpptest",
    password:          str = "password",
    system_type:       str = "",
    interface_version: int = 0x34,
    sequence_number:   int = 1,
) -> bytes:
    """SMPP bind_transmitter PDU (CMD 0x00000002)."""
    body = (
        _cstr(system_id[:15])
        + _cstr(password[:8])
        + _cstr(system_type[:12])
        + bytes([interface_version, TON_UNKNOWN, NPI_UNKNOWN])
        + _cstr("")
    )
    return _header(CMD_BIND_TRANSMITTER, ESME_ROK, sequence_number, body)


def submit_sm(
    source_addr:      str,
    destination_addr: str,
    short_message:    str,
    service_type:     str = "",
    source_addr_ton:  int = TON_INTERNATIONAL,
    source_addr_npi:  int = NPI_ISDN_E164,
    dest_addr_ton:    int = TON_INTERNATIONAL,
    dest_addr_npi:    int = NPI_ISDN_E164,
    esm_class:        int = 0x00,     # default message type
    protocol_id:      int = 0x00,
    priority_flag:    int = 0x00,
    registered_delivery: int = 0x01,  # request delivery receipt
    data_coding:      int = DATA_CODING_DEFAULT,
    sequence_number:  int = 1,
) -> bytes:
    """SMPP submit_sm PDU (CMD 0x00000004)."""
    msg_bytes = short_message.encode(
        "utf-16-be" if data_coding == DATA_CODING_UCS2 else "ascii",
        errors="replace"
    )
    msg_bytes = msg_bytes[:254]   # spec maximum

    body = (
        _cstr(service_type[:5])
        + bytes([source_addr_ton, source_addr_npi])
        + _cstr(source_addr[:20])
        + bytes([dest_addr_ton, dest_addr_npi])
        + _cstr(destination_addr[:20])
        + bytes([esm_class, protocol_id, priority_flag])
        + _cstr("")   # schedule_delivery_time (empty = immediate)
        + _cstr("")   # validity_period (empty = SMSC default)
        + bytes([registered_delivery, 0x00, data_coding, 0x00])
        + bytes([len(msg_bytes)])
        + msg_bytes
    )
    return _header(CMD_SUBMIT_SM, ESME_ROK, sequence_number, body)


def deliver_sm_resp(
    sequence_number: int = 1,
    message_id:      str = "",
) -> bytes:
    """SMPP deliver_sm_resp PDU (CMD 0x80000005)."""
    body = _cstr(message_id)
    return _header(CMD_DELIVER_SM_RESP, ESME_ROK, sequence_number, body)


def enquire_link(sequence_number: int = 1) -> bytes:
    """SMPP enquire_link PDU (CMD 0x00000015) — empty body."""
    return _header(CMD_ENQUIRE_LINK, ESME_ROK, sequence_number, b"")


def enquire_link_resp(sequence_number: int = 1) -> bytes:
    """SMPP enquire_link_resp PDU (CMD 0x80000015) — empty body."""
    return _header(CMD_ENQUIRE_LINK_RESP, ESME_ROK, sequence_number, b"")


def unbind(sequence_number: int = 1) -> bytes:
    """SMPP unbind PDU (CMD 0x00000006) — empty body."""
    return _header(CMD_UNBIND, ESME_ROK, sequence_number, b"")


# ── Response parser ────────────────────────────────────────────────────────────

def parse_pdu(data: bytes, offset: int = 0) -> dict | None:
    """
    Parse one SMPP PDU starting at offset.

    Returns dict with:
      command_length, command_id, command_name, command_status,
      status_name, sequence_number, body, message_id (from submit_sm_resp),
      system_id (from bind_resp), next_offset
    Or None if data is too short.
    """
    if len(data) - offset < 16:
        return None

    cmd_len, cmd_id, cmd_status, seq_num = struct.unpack_from(
        ">IIII", data, offset)

    if cmd_len < 16 or offset + cmd_len > len(data):
        return None

    body = data[offset + 16: offset + cmd_len]
    result = {
        "command_length":  cmd_len,
        "command_id":      cmd_id,
        "command_name":    CMD_NAMES.get(cmd_id, f"0x{cmd_id:08X}"),
        "command_status":  cmd_status,
        "status_name":     STATUS_NAMES.get(cmd_status, f"0x{cmd_status:08X}"),
        "sequence_number": seq_num,
        "body":            body,
        "message_id":      "",
        "system_id":       "",
        "next_offset":     offset + cmd_len,
    }

    # Extract message_id from submit_sm_resp body (first C-octet string)
    if cmd_id == CMD_SUBMIT_SM_RESP and body:
        null = body.find(b"\x00")
        if null >= 0:
            result["message_id"] = body[:null].decode("ascii", errors="replace")

    # Extract system_id from bind_*_resp body
    if cmd_id in (CMD_BIND_TRANSCEIVER_RESP, CMD_BIND_TRANSMITTER_RESP,
                  CMD_BIND_RECEIVER_RESP) and body:
        null = body.find(b"\x00")
        if null >= 0:
            result["system_id"] = body[:null].decode("ascii", errors="replace")

    return result


def parse_stream(data: bytes) -> list[dict]:
    """Parse all consecutive SMPP PDUs from a TCP stream buffer."""
    pdus = []
    offset = 0
    while offset < len(data):
        pdu = parse_pdu(data, offset)
        if pdu is None:
            break
        pdus.append(pdu)
        offset = pdu["next_offset"]
    return pdus
