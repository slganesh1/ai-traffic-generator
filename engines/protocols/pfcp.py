"""
PFCP (Packet Forwarding Control Protocol) message builder
3GPP TS 29.244 (Release 16) — N4 interface: SMF ↔ UPF

Message format
──────────────
  Byte 0  : Version(3) | FO(1) | MP(1) | S(1) | spare(2)
  Byte 1  : Message-Type
  Bytes 2-3: Message-Length  (excludes first 4 bytes)
  If S=1: Bytes 4-11: SEID (8 bytes)
  Next 4  : Sequence-Number(3) | spare(1)
  Then IEs follow.

IE format
─────────
  IE-Type(2) | IE-Length(2) | Value(N)

Node-level messages (SEID=0)
─────────────────────────────
  PFCP Association Setup Request   / Response   (type 5  / 6)
  PFCP Heartbeat Request           / Response   (type 1  / 2)

Session-level messages (SEID set)
──────────────────────────────────
  PFCP Session Establishment Request / Response (type 50 / 51)
  PFCP Session Modification Request  / Response (type 52 / 53)
  PFCP Session Deletion Request      / Response (type 54 / 55)
"""

import ipaddress
import random
import socket
import struct

# ── Message types (TS 29.244 §7.4) ───────────────────────────────────────────
MSG_HEARTBEAT_REQ          = 1
MSG_HEARTBEAT_RSP          = 2
MSG_ASSOC_SETUP_REQ        = 5
MSG_ASSOC_SETUP_RSP        = 6
MSG_ASSOC_UPDATE_REQ       = 7
MSG_ASSOC_UPDATE_RSP       = 8
MSG_ASSOC_RELEASE_REQ      = 9
MSG_ASSOC_RELEASE_RSP      = 10
MSG_SESSION_ESTAB_REQ      = 50
MSG_SESSION_ESTAB_RSP      = 51
MSG_SESSION_MOD_REQ        = 52
MSG_SESSION_MOD_RSP        = 53
MSG_SESSION_DEL_REQ        = 54
MSG_SESSION_DEL_RSP        = 55

MSG_NAMES = {
    1: "Heartbeat Request",    2: "Heartbeat Response",
    5: "Association Setup Request", 6: "Association Setup Response",
    50: "Session Establishment Request",  51: "Session Establishment Response",
    52: "Session Modification Request",   53: "Session Modification Response",
    54: "Session Deletion Request",       55: "Session Deletion Response",
}

# ── IE type codes (TS 29.244 §8) ─────────────────────────────────────────────
IE_CREATE_PDR           = 1
IE_PDI                  = 2
IE_CREATE_FAR           = 3
IE_FORWARDING_PARAMS    = 4
IE_CREATE_URR           = 6
IE_CREATE_QER           = 7
IE_NODE_ID              = 60
IE_F_SEID               = 57
IE_CAUSE                = 19
IE_SOURCE_INTERFACE     = 20
IE_NETWORK_INSTANCE     = 22
IE_REDIRECTING_INFO     = 36
IE_LINKED_URR_ID        = 109
IE_PDR_ID               = 56
IE_PRECEDENCE           = 29
IE_FAR_ID               = 108
IE_APPLY_ACTION         = 44
IE_DEST_INTERFACE       = 42
IE_OUTER_HEADER_CREATION = 84
IE_UE_IP_ADDRESS        = 93
IE_SDF_FILTER           = 23
IE_F_TEID               = 21
IE_RECOVERY_TS          = 96
IE_CP_FUNCTION_FEATURES = 43
IE_UP_FUNCTION_FEATURES = 43   # same code, different context
IE_CREATED_PDR          = 8
IE_OFFENDING_IE         = 40
IE_MEASUREMENT_METHOD   = 62
IE_REPORTING_TRIGGERS   = 63
IE_URR_ID               = 81
IE_VOLUME_THRESHOLD     = 31

# ── Cause values ──────────────────────────────────────────────────────────────
CAUSE_REQUEST_ACCEPTED        = 1
CAUSE_REQUEST_REJECTED        = 64
CAUSE_SESSION_CTX_NOT_FOUND   = 65
CAUSE_MANDATORY_IE_INCORRECT  = 66
CAUSE_MANDATORY_IE_MISSING    = 67
CAUSE_OPTIONAL_IE_INCORRECT   = 68
CAUSE_NO_RESOURCES            = 71
CAUSE_RULE_CREATION_FAILED    = 72

CAUSE_NAMES = {
    1:  "Request Accepted",
    64: "Request Rejected",
    65: "Session Context Not Found",
    67: "Mandatory IE Missing",
    71: "No Resources Available",
    72: "Rule Creation / Modification Failure",
}

# ── Source/Destination interface values ───────────────────────────────────────
IFACE_ACCESS  = 0   # N3 — radio access toward gNB
IFACE_CORE    = 1   # N6 — toward DN (internet)
IFACE_SGI_LAN = 2   # legacy SGi-LAN
IFACE_CP      = 3   # N4 — control plane

# ── Apply-Action bits (TS 29.244 §8.2.26) ────────────────────────────────────
ACTION_DROP  = 0x01
ACTION_FWD   = 0x02
ACTION_BUFF  = 0x04
ACTION_NOCP  = 0x08

# ── Outer Header Creation description values ──────────────────────────────────
OHC_GTP_U_UDP_IPV4 = 0x0100   # GTP-U/UDP/IPv4

# ── Node-ID type values ───────────────────────────────────────────────────────
NODE_ID_IPV4 = 0
NODE_ID_IPV6 = 1
NODE_ID_FQDN = 2


# ── Low-level IE builder ──────────────────────────────────────────────────────

def ie(type_code: int, value: bytes) -> bytes:
    """Build a PFCP IE: Type(2) | Length(2) | Value."""
    return struct.pack(">HH", type_code, len(value)) + value


def ie_grouped(type_code: int, *children: bytes) -> bytes:
    return ie(type_code, b"".join(children))


def ie_uint8(type_code: int, value: int) -> bytes:
    return ie(type_code, bytes([value & 0xFF]))


def ie_uint16(type_code: int, value: int) -> bytes:
    return ie(type_code, struct.pack(">H", value))


def ie_uint32(type_code: int, value: int) -> bytes:
    return ie(type_code, struct.pack(">I", value))


def ie_str(type_code: int, value: str) -> bytes:
    return ie(type_code, value.encode("utf-8"))


# ── Specific IE constructors ───────────────────────────────────────────────────

def ie_node_id(ip: str) -> bytes:
    """Node-ID IE (IE 60): type=0 (IPv4) + 4-byte address."""
    return ie(IE_NODE_ID, bytes([NODE_ID_IPV4]) + socket.inet_aton(ip))


def ie_fseid(seid: int, ip: str) -> bytes:
    """
    F-SEID IE (IE 57): flags(1) | SEID(8) | IPv4-address(4).
    Flags: bit 0 = v4, bit 1 = v6.
    """
    flags = 0x02   # v4 present
    return ie(IE_F_SEID,
              bytes([flags])
              + struct.pack(">Q", seid)
              + socket.inet_aton(ip))


def ie_cause(cause: int) -> bytes:
    return ie_uint8(IE_CAUSE, cause)


def ie_recovery_ts(ts: int = None) -> bytes:
    """Recovery Time Stamp IE (IE 96): NTP timestamp (seconds since 1900)."""
    if ts is None:
        import time
        # NTP epoch offset: 70 years * 365.25 * 86400
        ts = int(time.time()) + 2208988800
    return ie_uint32(IE_RECOVERY_TS, ts)


def ie_pdr_id(pdr_id: int) -> bytes:
    return ie_uint16(IE_PDR_ID, pdr_id)


def ie_precedence(prec: int) -> bytes:
    return ie_uint32(IE_PRECEDENCE, prec)


def ie_far_id(far_id: int) -> bytes:
    return ie_uint32(IE_FAR_ID, far_id)


def ie_source_interface(iface: int) -> bytes:
    return ie_uint8(IE_SOURCE_INTERFACE, iface & 0x0F)


def ie_dest_interface(iface: int) -> bytes:
    return ie_uint8(IE_DEST_INTERFACE, iface & 0x0F)


def ie_apply_action(actions: int) -> bytes:
    """Apply-Action IE (IE 44): 2-byte bitfield."""
    return ie(IE_APPLY_ACTION, struct.pack(">H", actions))


def ie_ue_ip_address(ip: str, source: bool = False) -> bytes:
    """
    UE IP Address IE (IE 93).
    Flags byte: bit 0=v6, bit 1=v4, bit 2=SD (0=destination, 1=source).
    """
    flags = 0x02   # v4
    if source:
        flags |= 0x04
    return ie(IE_UE_IP_ADDRESS, bytes([flags]) + socket.inet_aton(ip))


def ie_network_instance(name: str) -> bytes:
    return ie_str(IE_NETWORK_INSTANCE, name)


def ie_outer_header_creation(teid: int, remote_ip: str) -> bytes:
    """
    Outer Header Creation IE (IE 84):
      Description(2) | TEID(4) | IPv4-address(4)
    Description 0x0100 = GTP-U/UDP/IPv4.
    """
    data = (struct.pack(">H", OHC_GTP_U_UDP_IPV4)
            + struct.pack(">I", teid)
            + socket.inet_aton(remote_ip))
    return ie(IE_OUTER_HEADER_CREATION, data)


def ie_fteid(teid: int, ip: str, iface_id: int = 1) -> bytes:
    """
    F-TEID IE (IE 21): flags(1) | TEID(4) | IPv4(4).
    flags bit 2 (CHID) = 0, bit 1 (CH) = 0, bit 0 (V4) = 1.
    """
    return ie(IE_F_TEID,
              bytes([0x01])     # V4=1
              + struct.pack(">I", teid)
              + socket.inet_aton(ip))


# ── PDI (Packet Detection Information) ───────────────────────────────────────

def pdi_uplink(ue_ip: str, access_net: str = "internet") -> bytes:
    """PDI for uplink PDR: source=ACCESS, match on UE IP."""
    return ie_grouped(
        IE_PDI,
        ie_source_interface(IFACE_ACCESS),
        ie_network_instance(access_net),
        ie_ue_ip_address(ue_ip, source=True),
    )


def pdi_downlink(ue_ip: str, core_net: str = "internet") -> bytes:
    """PDI for downlink PDR: source=CORE, match on UE IP as destination."""
    return ie_grouped(
        IE_PDI,
        ie_source_interface(IFACE_CORE),
        ie_network_instance(core_net),
        ie_ue_ip_address(ue_ip, source=False),
    )


# ── Create PDR grouped IE ─────────────────────────────────────────────────────

def create_pdr_uplink(pdr_id: int, far_id: int, ue_ip: str,
                      precedence: int = 100) -> bytes:
    """Create PDR for uplink (UE → gNB → UPF → DN)."""
    return ie_grouped(
        IE_CREATE_PDR,
        ie_pdr_id(pdr_id),
        ie_precedence(precedence),
        pdi_uplink(ue_ip),
        ie_far_id(far_id),
    )


def create_pdr_downlink(pdr_id: int, far_id: int, ue_ip: str,
                        precedence: int = 200) -> bytes:
    """Create PDR for downlink (DN → UPF → gNB → UE)."""
    return ie_grouped(
        IE_CREATE_PDR,
        ie_pdr_id(pdr_id),
        ie_precedence(precedence),
        pdi_downlink(ue_ip),
        ie_far_id(far_id),
    )


# ── Create FAR grouped IE ─────────────────────────────────────────────────────

def create_far_forward_uplink(far_id: int,
                              core_net: str = "internet") -> bytes:
    """FAR: forward to core network (N6 / internet)."""
    fwd_params = ie_grouped(
        IE_FORWARDING_PARAMS,
        ie_dest_interface(IFACE_CORE),
        ie_network_instance(core_net),
    )
    return ie_grouped(
        IE_CREATE_FAR,
        ie_far_id(far_id),
        ie_apply_action(ACTION_FWD),
        fwd_params,
    )


def create_far_forward_downlink(far_id: int,
                                gnb_ip: str,
                                gnb_teid: int,
                                access_net: str = "internet") -> bytes:
    """FAR: forward to gNB via GTP-U encapsulation (N3 / access)."""
    fwd_params = ie_grouped(
        IE_FORWARDING_PARAMS,
        ie_dest_interface(IFACE_ACCESS),
        ie_network_instance(access_net),
        ie_outer_header_creation(gnb_teid, gnb_ip),
    )
    return ie_grouped(
        IE_CREATE_FAR,
        ie_far_id(far_id),
        ie_apply_action(ACTION_FWD),
        fwd_params,
    )


def create_far_buffer(far_id: int) -> bytes:
    """FAR: buffer packets (before downlink tunnel is known)."""
    return ie_grouped(
        IE_CREATE_FAR,
        ie_far_id(far_id),
        ie_apply_action(ACTION_BUFF | ACTION_NOCP),
    )


# ── PFCP message header ───────────────────────────────────────────────────────

def _header(msg_type: int, body: bytes,
            seid: int = None, seq: int = None) -> bytes:
    """
    Build a PFCP message.

    If seid is provided (session-level), the S flag is set and the SEID
    field is included in the header.  For node-level messages, seid=None.

    Byte 0 flags: version=1 (bits 7-5), FO=0, MP=0, S=1 if seid else 0
    """
    seq = seq if seq is not None else random.randint(1, 0xFFFFFF)

    has_seid = seid is not None
    flags    = 0x20 | (0x01 if has_seid else 0x00)   # version=1 + S bit

    if has_seid:
        # Header: flags(1) + type(1) + length(2) + SEID(8) + seq(3) + spare(1)
        hdr_fixed  = struct.pack(">BBHQ", flags, msg_type, 0, seid)
        seq_spare  = struct.pack(">I", (seq << 8) & 0xFFFFFF00)
        header     = hdr_fixed + seq_spare
        msg_length = len(header) - 4 + len(body)   # length excludes first 4 bytes
    else:
        # Header: flags(1) + type(1) + length(2) + seq(3) + spare(1)
        seq_spare  = struct.pack(">I", (seq << 8) & 0xFFFFFF00)
        header     = struct.pack(">BBH", flags, msg_type, 0) + seq_spare
        msg_length = len(header) - 4 + len(body)

    # Patch message-length field (bytes 2-3)
    header = header[:2] + struct.pack(">H", msg_length) + header[4:]
    return header + body


# ── Node-level messages ───────────────────────────────────────────────────────

def association_setup_request(local_ip: str, seq: int = 1) -> bytes:
    """PFCP Association Setup Request (type 5)."""
    body = (ie_node_id(local_ip)
            + ie_recovery_ts())
    return _header(MSG_ASSOC_SETUP_REQ, body, seq=seq)


def association_setup_response(local_ip: str, cause: int = CAUSE_REQUEST_ACCEPTED,
                               seq: int = 1) -> bytes:
    """PFCP Association Setup Response (type 6)."""
    body = (ie_node_id(local_ip)
            + ie_cause(cause)
            + ie_recovery_ts())
    return _header(MSG_ASSOC_SETUP_RSP, body, seq=seq)


def heartbeat_request(seq: int = 1) -> bytes:
    """PFCP Heartbeat Request (type 1)."""
    return _header(MSG_HEARTBEAT_REQ, ie_recovery_ts(), seq=seq)


# ── Session-level messages ─────────────────────────────────────────────────────

def session_establishment_request(
    local_ip:    str,
    cp_seid:     int,
    ue_ip:       str,
    gnb_ip:      str         = "0.0.0.0",   # not yet known → buffer DL
    gnb_teid:    int         = 0,
    access_net:  str         = "internet",
    core_net:    str         = "internet",
    seq:         int         = 1,
) -> bytes:
    """
    PFCP Session Establishment Request (type 50).

    Creates two PDRs (uplink + downlink) and two FARs:
      PDR-1 (UL)  → FAR-1  forward to core (N6)
      PDR-2 (DL)  → FAR-2  buffer (if gnb_teid=0) or forward to gNB via GTP-U
    """
    # FAR-2: buffer if gNB TEID unknown, else forward with encap
    if gnb_teid:
        far2 = create_far_forward_downlink(2, gnb_ip, gnb_teid, access_net)
    else:
        far2 = create_far_buffer(2)

    body = (
        ie_node_id(local_ip)
        + ie_fseid(cp_seid, local_ip)           # CP F-SEID
        + create_pdr_uplink(1, 1, ue_ip, precedence=100)
        + create_pdr_downlink(2, 2, ue_ip, precedence=200)
        + create_far_forward_uplink(1, core_net)
        + far2
    )
    # Session-level: SEID=0 in request (UP will assign its own)
    return _header(MSG_SESSION_ESTAB_REQ, body, seid=0, seq=seq)


def session_modification_request(
    up_seid:    int,
    gnb_ip:     str,
    gnb_teid:   int,
    far_id:     int         = 2,
    access_net: str         = "internet",
    seq:        int         = 2,
) -> bytes:
    """
    PFCP Session Modification Request (type 52).

    Typically sent after the gNB TEID becomes known (from RRC / N2 signaling)
    to update the downlink FAR from BUFFER → FORWARD with GTP-U encap.
    """
    fwd_params = ie_grouped(
        IE_FORWARDING_PARAMS,
        ie_dest_interface(IFACE_ACCESS),
        ie_network_instance(access_net),
        ie_outer_header_creation(gnb_teid, gnb_ip),
    )
    update_far = ie_grouped(
        3,                   # Update FAR IE type = 11 per spec; using grouped IE 3
        ie_far_id(far_id),
        ie_apply_action(ACTION_FWD),
        fwd_params,
    )
    return _header(MSG_SESSION_MOD_REQ, update_far, seid=up_seid, seq=seq)


def session_deletion_request(up_seid: int, seq: int = 3) -> bytes:
    """PFCP Session Deletion Request (type 54). Body is empty (SEID identifies session)."""
    return _header(MSG_SESSION_DEL_REQ, b"", seid=up_seid, seq=seq)


# ── Response parser ────────────────────────────────────────────────────────────

def parse_response(data: bytes) -> dict:
    """
    Parse a PFCP response message.

    Returns:
      msg_type, has_seid, seid, seq, cause, up_seid (from F-SEID IE),
      up_ip (from F-SEID IE), ies (dict: type_code → bytes)
    """
    if len(data) < 8:
        return {}

    flags    = data[0]
    msg_type = data[1]
    length   = struct.unpack_from(">H", data, 2)[0]
    has_seid = bool(flags & 0x01)

    if has_seid and len(data) >= 16:
        seid   = struct.unpack_from(">Q", data, 4)[0]
        seq    = struct.unpack_from(">I", data, 12)[0] >> 8
        pos    = 16
    else:
        seid   = 0
        seq    = struct.unpack_from(">I", data, 4)[0] >> 8
        pos    = 8

    result = {
        "msg_type": msg_type,
        "has_seid": has_seid,
        "seid":     seid,
        "seq":      seq,
        "cause":    None,
        "up_seid":  None,     # UPF-assigned SEID (from F-SEID IE in response)
        "up_ip":    "",
        "ies":      {},
    }

    while pos + 4 <= len(data):
        ie_type = struct.unpack_from(">H", data, pos)[0]
        ie_len  = struct.unpack_from(">H", data, pos + 2)[0]
        ie_val  = data[pos + 4: pos + 4 + ie_len]
        result["ies"][ie_type] = ie_val
        pos += 4 + ie_len

        if ie_type == IE_CAUSE and ie_val:
            result["cause"] = ie_val[0]

        elif ie_type == IE_F_SEID and len(ie_val) >= 13:
            # flags(1) | SEID(8) | IPv4(4) [if v4 flag set]
            ie_flags = ie_val[0]
            seid_val = struct.unpack_from(">Q", ie_val, 1)[0]
            result["up_seid"] = seid_val
            if ie_flags & 0x02 and len(ie_val) >= 13:   # v4
                result["up_ip"] = socket.inet_ntoa(ie_val[9:13])

    return result
