"""
Diameter Base Protocol — RFC 6733
3GPP S6a (TS 29.272) and Gx (TS 29.212) message builder

Message format
──────────────
  Header (20 bytes):
    Version(1) | Msg-Length(3) | Flags(1) | Command-Code(3) |
    Application-ID(4) | Hop-by-Hop-ID(4) | End-to-End-ID(4)

  Flags byte:  R=0x80  P=0x40  E=0x20  T=0x10

AVP format
──────────
  AVP-Code(4) | Flags(1) | Length(3) | [Vendor-ID(4)] | Data | Pad-to-4

Interfaces supported
────────────────────
  S6a (App-ID 16777251) — MME ↔ HSS
    AIR/AIA  Authentication-Information   Cmd-Code 318
    ULR/ULA  Update-Location              Cmd-Code 316
    PUR/PUA  Purge-UE                     Cmd-Code 321

  Gx  (App-ID 16777238) — PCEF ↔ PCRF
    CCR/CCA  Credit-Control               Cmd-Code 272
             CC-Request-Type: INITIAL=1  UPDATE=2  TERMINATION=3
"""

import random
import socket
import struct

# ── Command codes ──────────────────────────────────────────────────────────────
CMD_CAPABILITIES_EXCHANGE = 257
CMD_DEVICE_WATCHDOG       = 280
CMD_DISCONNECT_PEER       = 282
CMD_CREDIT_CONTROL        = 272   # Gx CCR/CCA
CMD_AUTHENTICATION_INFO   = 318   # S6a AIR/AIA
CMD_UPDATE_LOCATION       = 316   # S6a ULR/ULA
CMD_PURGE_UE              = 321   # S6a PUR/PUA

# ── Application IDs ───────────────────────────────────────────────────────────
APP_S6A = 16777251   # 3GPP TS 29.272
APP_GX  = 16777238   # 3GPP TS 29.212

# ── Message flags ─────────────────────────────────────────────────────────────
FLAG_REQUEST    = 0x80
FLAG_PROXIABLE  = 0x40
FLAG_ERROR      = 0x20
FLAG_RETRANSMIT = 0x10

# ── AVP flags ─────────────────────────────────────────────────────────────────
AVP_FLAG_VENDOR    = 0x80
AVP_FLAG_MANDATORY = 0x40

# ── AVP codes (RFC 6733) ──────────────────────────────────────────────────────
AVP_SESSION_ID          = 263
AVP_ORIGIN_HOST         = 264
AVP_ORIGIN_REALM        = 296
AVP_DEST_HOST           = 293
AVP_DEST_REALM          = 283
AVP_RESULT_CODE         = 268
AVP_AUTH_APP_ID         = 258
AVP_AUTH_REQUEST_TYPE   = 277
AVP_USER_NAME           = 1
AVP_VENDOR_ID           = 266
AVP_SUPPORTED_VENDOR_ID = 265
AVP_VENDOR_SPECIFIC_APP = 260
AVP_FRAMED_IP_ADDRESS   = 8
AVP_CALLED_STATION_ID   = 30

# ── AVP codes (3GPP Vendor-ID 10415) ──────────────────────────────────────────
VENDOR_3GPP          = 10415
AVP_RAT_TYPE         = 1032
AVP_ULR_FLAGS        = 1405
AVP_ULA_FLAGS        = 1406
AVP_VISITED_PLMN_ID  = 1407

# ── AVP codes (Gx — RFC 4006 / 3GPP TS 29.212) ───────────────────────────────
AVP_CC_REQUEST_TYPE   = 416
AVP_CC_REQUEST_NUMBER = 415
AVP_SUBSCRIPTION_ID   = 443
AVP_SUBSCRIPTION_ID_TYPE = 450
AVP_SUBSCRIPTION_ID_DATA = 444

# ── Gx CC-Request-Type values ─────────────────────────────────────────────────
CCR_INITIAL     = 1
CCR_UPDATE      = 2
CCR_TERMINATION = 3

# ── Result codes ──────────────────────────────────────────────────────────────
DIAMETER_SUCCESS         = 2001
DIAMETER_LIMITED_SUCCESS = 2002
DIAMETER_COMMAND_UNSUPPORTED = 3001
DIAMETER_UNABLE_TO_DELIVER   = 3002
DIAMETER_APPLICATION_UNSUPPORTED = 3007
DIAMETER_UNABLE_TO_COMPLY    = 5012
DIAMETER_UNKNOWN_SESSION_ID  = 5002

RESULT_NAMES = {
    2001: "DIAMETER_SUCCESS",
    2002: "DIAMETER_LIMITED_SUCCESS",
    3001: "DIAMETER_COMMAND_UNSUPPORTED",
    3002: "DIAMETER_UNABLE_TO_DELIVER",
    3003: "DIAMETER_REALM_NOT_SERVED",
    3004: "DIAMETER_TOO_BUSY",
    3007: "DIAMETER_APPLICATION_UNSUPPORTED",
    5002: "DIAMETER_UNKNOWN_SESSION_ID",
    5012: "DIAMETER_UNABLE_TO_COMPLY",
}


# ── Low-level AVP builder ─────────────────────────────────────────────────────

def _pad4(n: int) -> int:
    return (n + 3) & ~3


def avp_raw(code: int, data: bytes, mandatory: bool = True,
            vendor_id: int = 0) -> bytes:
    """Build a single Diameter AVP with correct length and 4-byte padding."""
    flags = AVP_FLAG_MANDATORY if mandatory else 0
    if vendor_id:
        flags |= AVP_FLAG_VENDOR
        header_len = 12
    else:
        header_len = 8

    total_len = header_len + len(data)
    length_bytes = struct.pack(">I", total_len)[1:]   # 3 bytes big-endian

    if vendor_id:
        hdr = (struct.pack(">I", code)
               + bytes([flags])
               + length_bytes
               + struct.pack(">I", vendor_id))
    else:
        hdr = struct.pack(">I", code) + bytes([flags]) + length_bytes

    pad = b"\x00" * (_pad4(total_len) - total_len)
    return hdr + data + pad


def avp_uint32(code: int, value: int, mandatory: bool = True,
               vendor_id: int = 0) -> bytes:
    return avp_raw(code, struct.pack(">I", value), mandatory, vendor_id)


def avp_str(code: int, value: str, mandatory: bool = True,
            vendor_id: int = 0) -> bytes:
    return avp_raw(code, value.encode("utf-8"), mandatory, vendor_id)


def avp_grouped(code: int, *children: bytes, mandatory: bool = True,
                vendor_id: int = 0) -> bytes:
    return avp_raw(code, b"".join(children), mandatory, vendor_id)


def avp_ipv4(code: int, ip: str, mandatory: bool = True) -> bytes:
    """Address AVP: Address-Type=1 (IPv4, 2 bytes) + IPv4 (4 bytes)."""
    data = b"\x00\x01" + socket.inet_aton(ip)
    return avp_raw(code, data, mandatory)


# ── Diameter message header ────────────────────────────────────────────────────

def message(command_code: int, app_id: int, avps_bytes: bytes,
            request: bool = True, proxiable: bool = True,
            hop_by_hop: int = None, end_to_end: int = None) -> bytes:
    """
    Build a complete Diameter message.

    Header layout (20 bytes):
      0x01 (version=1)  |  length(3)  |  flags(1)  |  cmd_code(3)  |
      app_id(4)         |  hop_by_hop(4)            |  end_to_end(4)
    """
    flags = 0
    if request:
        flags |= FLAG_REQUEST
    if proxiable:
        flags |= FLAG_PROXIABLE

    hbh = hop_by_hop if hop_by_hop is not None else random.randint(0, 0xFFFF_FFFF)
    ete = end_to_end if end_to_end is not None else random.randint(0, 0xFFFF_FFFF)

    total_len    = 20 + len(avps_bytes)
    length_bytes = struct.pack(">I", total_len)[1:]          # 3 bytes
    cmd_bytes    = struct.pack(">I", command_code)[1:]       # 3 bytes

    header = (
        b"\x01"
        + length_bytes
        + bytes([flags])
        + cmd_bytes
        + struct.pack(">I", app_id)
        + struct.pack(">I", hbh)
        + struct.pack(">I", ete)
    )
    return header + avps_bytes


# ── Shared common AVPs ─────────────────────────────────────────────────────────

def _session_id_str(origin_host: str, seq: int) -> str:
    return f"{origin_host};{seq};{random.randint(0, 0xFFFF)}"


def _common_avps(origin_host: str, origin_realm: str,
                 dest_realm: str, dest_host: str,
                 app_id: int, seq: int) -> bytes:
    parts  = avp_str(AVP_SESSION_ID,    _session_id_str(origin_host, seq))
    parts += avp_str(AVP_ORIGIN_HOST,   origin_host)
    parts += avp_str(AVP_ORIGIN_REALM,  origin_realm)
    if dest_host:
        parts += avp_str(AVP_DEST_HOST, dest_host)
    parts += avp_str(AVP_DEST_REALM,    dest_realm)
    parts += avp_uint32(AVP_AUTH_APP_ID, app_id)
    return parts


def _plmn_id(mcc: str, mnc: str) -> bytes:
    """
    Encode MCC/MNC into 3-byte Visited-PLMN-Id per 3GPP TS 24.008 §10.5.1.13.
    MCC digits: d1 d2 d3  MNC digits: d4 d5 (or d4 d5 d6)
    Byte 0 = d2 d1, Byte 1 = d3 d4 (or d3 F if 2-digit MNC), Byte 2 = d6 d5
    """
    mcc = mcc.zfill(3)
    mnc = mnc.zfill(2)
    if len(mnc) == 2:
        b0 = int(mcc[1]) << 4 | int(mcc[0])
        b1 = 0xF0 | int(mcc[2])
        b2 = int(mnc[1]) << 4 | int(mnc[0])
    else:   # 3-digit MNC
        b0 = int(mcc[1]) << 4 | int(mcc[0])
        b1 = int(mnc[2]) << 4 | int(mcc[2])
        b2 = int(mnc[1]) << 4 | int(mnc[0])
    return bytes([b0, b1, b2])


# ── S6a messages (3GPP TS 29.272) ─────────────────────────────────────────────

def authentication_info_request(
    imsi:         str,
    origin_host:  str,
    origin_realm: str,
    dest_realm:   str,
    dest_host:    str   = "",
    mcc:          str   = "001",
    mnc:          str   = "01",
    seq:          int   = 1,
    hop_by_hop:   int   = None,
    end_to_end:   int   = None,
) -> bytes:
    """S6a Authentication-Information-Request (AIR), Cmd-Code 318."""
    avps  = _common_avps(origin_host, origin_realm, dest_realm, dest_host, APP_S6A, seq)
    avps += avp_uint32(AVP_AUTH_REQUEST_TYPE, 2)            # AUTHENTICATE_ONLY
    avps += avp_str(AVP_USER_NAME, imsi)
    avps += avp_raw(AVP_VISITED_PLMN_ID, _plmn_id(mcc, mnc),
                    mandatory=True, vendor_id=VENDOR_3GPP)
    # RAT-Type: EUTRAN=1004
    avps += avp_uint32(AVP_RAT_TYPE, 1004, mandatory=False, vendor_id=VENDOR_3GPP)
    return message(CMD_AUTHENTICATION_INFO, APP_S6A, avps,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


def update_location_request(
    imsi:         str,
    origin_host:  str,
    origin_realm: str,
    dest_realm:   str,
    dest_host:    str = "",
    mcc:          str = "001",
    mnc:          str = "01",
    rat_type:     int = 1004,    # EUTRAN
    seq:          int = 2,
    hop_by_hop:   int = None,
    end_to_end:   int = None,
) -> bytes:
    """S6a Update-Location-Request (ULR), Cmd-Code 316."""
    avps  = _common_avps(origin_host, origin_realm, dest_realm, dest_host, APP_S6A, seq)
    avps += avp_uint32(AVP_AUTH_REQUEST_TYPE, 2)
    avps += avp_str(AVP_USER_NAME, imsi)
    avps += avp_uint32(AVP_RAT_TYPE, rat_type, mandatory=False, vendor_id=VENDOR_3GPP)
    avps += avp_raw(AVP_VISITED_PLMN_ID, _plmn_id(mcc, mnc),
                    mandatory=True, vendor_id=VENDOR_3GPP)
    # ULR-Flags bit 2: S6a/S6d indicator
    avps += avp_uint32(AVP_ULR_FLAGS, 0x02, mandatory=True, vendor_id=VENDOR_3GPP)
    return message(CMD_UPDATE_LOCATION, APP_S6A, avps,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


def purge_ue_request(
    imsi:         str,
    origin_host:  str,
    origin_realm: str,
    dest_realm:   str,
    dest_host:    str = "",
    seq:          int = 3,
    hop_by_hop:   int = None,
    end_to_end:   int = None,
) -> bytes:
    """S6a Purge-UE-Request (PUR), Cmd-Code 321."""
    avps  = _common_avps(origin_host, origin_realm, dest_realm, dest_host, APP_S6A, seq)
    avps += avp_str(AVP_USER_NAME, imsi)
    return message(CMD_PURGE_UE, APP_S6A, avps,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


# ── Gx messages (3GPP TS 29.212 / RFC 4006) ───────────────────────────────────

def credit_control_request(
    imsi:             str,
    apn:              str,
    origin_host:      str,
    origin_realm:     str,
    dest_realm:       str,
    dest_host:        str = "",
    cc_request_type:  int = CCR_INITIAL,
    cc_request_num:   int = 0,
    ue_ip:            str = "",
    seq:              int = 1,
    hop_by_hop:       int = None,
    end_to_end:       int = None,
) -> bytes:
    """Gx Credit-Control-Request (CCR), Cmd-Code 272."""
    avps  = _common_avps(origin_host, origin_realm, dest_realm, dest_host, APP_GX, seq)
    avps += avp_uint32(AVP_AUTH_REQUEST_TYPE, 3)             # AUTHORIZE_AUTHENTICATE
    avps += avp_uint32(AVP_CC_REQUEST_TYPE,   cc_request_type)
    avps += avp_uint32(AVP_CC_REQUEST_NUMBER, cc_request_num)

    # Subscription-Id grouped AVP (IMSI)
    sub_data = (avp_uint32(AVP_SUBSCRIPTION_ID_TYPE, 1)      # END_USER_IMSI
                + avp_str(AVP_SUBSCRIPTION_ID_DATA, imsi))
    avps += avp_grouped(AVP_SUBSCRIPTION_ID, sub_data)

    avps += avp_str(AVP_CALLED_STATION_ID, apn, mandatory=False)

    if ue_ip:
        try:
            avps += avp_ipv4(AVP_FRAMED_IP_ADDRESS, ue_ip)
        except OSError:
            pass   # invalid IP — skip AVP

    return message(CMD_CREDIT_CONTROL, APP_GX, avps,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


# ── Response parser ────────────────────────────────────────────────────────────

def parse_response(data: bytes) -> dict:
    """
    Parse a Diameter answer message from raw bytes.

    Returns:
      version, length, flags, is_request, command_code, app_id,
      hop_by_hop, end_to_end, result_code (int or None), avps (code → bytes)
    """
    if len(data) < 20:
        return {}

    length     = struct.unpack_from(">I", b"\x00" + data[1:4])[0]
    flags      = data[4]
    cmd_code   = struct.unpack_from(">I", b"\x00" + data[5:8])[0]
    app_id     = struct.unpack_from(">I", data, 8)[0]
    hop_by_hop = struct.unpack_from(">I", data, 12)[0]
    end_to_end = struct.unpack_from(">I", data, 16)[0]

    result = {
        "version":      data[0],
        "length":       length,
        "flags":        flags,
        "is_request":   bool(flags & FLAG_REQUEST),
        "command_code": cmd_code,
        "app_id":       app_id,
        "hop_by_hop":   hop_by_hop,
        "end_to_end":   end_to_end,
        "result_code":  None,
        "avps":         {},
    }

    pos = 20
    while pos + 8 <= len(data):
        avp_code  = struct.unpack_from(">I", data, pos)[0]
        avp_flags = data[pos + 4]
        avp_len   = struct.unpack_from(">I", b"\x00" + data[pos+5:pos+8])[0]

        has_vendor = bool(avp_flags & AVP_FLAG_VENDOR)
        data_start = pos + (12 if has_vendor else 8)
        data_end   = pos + avp_len
        avp_data   = data[data_start:data_end]
        result["avps"][avp_code] = avp_data

        if avp_code == AVP_RESULT_CODE and len(avp_data) >= 4:
            result["result_code"] = struct.unpack_from(">I", avp_data)[0]

        pos += _pad4(avp_len)
        if pos <= 0:   # guard against malformed length
            break

    return result


# ── Capabilities Exchange (CER/CEA) — RFC 6733 §5.3 ──────────────────────────

AVP_HOST_IP_ADDRESS  = 257   # Address type
AVP_PRODUCT_NAME     = 269   # UTF8String
AVP_FIRMWARE_REV     = 267   # Unsigned32
APP_BASE             = 0     # Diameter base protocol

def capabilities_exchange_request(
        origin_host:  str,
        origin_realm: str,
        host_ip:      str   = "127.0.0.1",
        app_id:       int   = APP_S6A,
        vendor_id:    int   = VENDOR_3GPP,
        product_name: str   = "AI-Traffic-Generator/1.0",
        hop_by_hop:   int   = None,
        end_to_end:   int   = None,
) -> bytes:
    """
    RFC 6733 §5.3.1 — Capabilities-Exchange-Request (CER), Cmd 257.
    Must be the first message sent on every new Diameter TCP connection.
    """
    avps  = avp_str(AVP_ORIGIN_HOST,  origin_host)
    avps += avp_str(AVP_ORIGIN_REALM, origin_realm)
    avps += avp_ipv4(AVP_HOST_IP_ADDRESS, host_ip)
    avps += avp_uint32(AVP_VENDOR_ID, vendor_id)
    avps += avp_str(AVP_PRODUCT_NAME, product_name, mandatory=False)
    avps += avp_uint32(AVP_FIRMWARE_REV, 1, mandatory=False)
    # Announce supported application
    avps += avp_uint32(AVP_AUTH_APP_ID, app_id)
    # Supported-Vendor-Id (3GPP)
    avps += avp_uint32(AVP_SUPPORTED_VENDOR_ID, vendor_id, mandatory=False)
    return message(CMD_CAPABILITIES_EXCHANGE, APP_BASE, avps,
                   request=True, proxiable=False,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


# ── Device Watchdog (DWR/DWA) — RFC 6733 §5.5 ─────────────────────────────────

def device_watchdog_request(
        origin_host:  str,
        origin_realm: str,
        hop_by_hop:   int = None,
        end_to_end:   int = None,
) -> bytes:
    """
    RFC 6733 §5.5.1 — Device-Watchdog-Request (DWR), Cmd 280.
    Sent periodically to detect peer liveness.
    """
    avps  = avp_str(AVP_ORIGIN_HOST,  origin_host)
    avps += avp_str(AVP_ORIGIN_REALM, origin_realm)
    return message(CMD_DEVICE_WATCHDOG, APP_BASE, avps,
                   request=True, proxiable=False,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


# ── Disconnect Peer (DPR/DPA) — RFC 6733 §5.4 ─────────────────────────────────

AVP_DISCONNECT_CAUSE = 273   # Enumerated: REBOOTING=0, BUSY=1, DO_NOT_WANT_TO_TALK_TO_YOU=2

def disconnect_peer_request(
        origin_host:    str,
        origin_realm:   str,
        cause:          int = 0,   # 0=REBOOTING
        hop_by_hop:     int = None,
        end_to_end:     int = None,
) -> bytes:
    """RFC 6733 §5.4.1 — Disconnect-Peer-Request (DPR), Cmd 282."""
    avps  = avp_str(AVP_ORIGIN_HOST,  origin_host)
    avps += avp_str(AVP_ORIGIN_REALM, origin_realm)
    avps += avp_uint32(AVP_DISCONNECT_CAUSE, cause)
    return message(CMD_DISCONNECT_PEER, APP_BASE, avps,
                   request=True, proxiable=False,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)


# ── Re-Auth Answer (RAA) — RFC 6733 §8.3.2 ────────────────────────────────────

CMD_REAUTH = 258   # Re-Auth-Request / Re-Auth-Answer

def reauth_answer(
        origin_host:    str,
        origin_realm:   str,
        session_id:     str,
        result_code:    int = DIAMETER_SUCCESS,
        hop_by_hop:     int = None,
        end_to_end:     int = None,
) -> bytes:
    """
    RFC 6733 §8.3.2 — Re-Auth-Answer (RAA), Cmd 258, R=0.
    Sent by the client in response to a server-initiated RAR.
    """
    avps  = avp_str(AVP_SESSION_ID,   session_id)
    avps += avp_str(AVP_ORIGIN_HOST,  origin_host)
    avps += avp_str(AVP_ORIGIN_REALM, origin_realm)
    avps += avp_uint32(AVP_RESULT_CODE, result_code)
    return message(CMD_REAUTH, APP_BASE, avps,
                   request=False, proxiable=True,
                   hop_by_hop=hop_by_hop, end_to_end=end_to_end)
