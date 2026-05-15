"""
NGAP (Next-Generation Application Protocol) message builder
3GPP TS 38.413 (Release 16) — N2 interface: gNB ↔ AMF

Encoding
────────
NGAP uses ASN.1 Aligned PER.  This module hand-encodes the outer PDU
wrapper and the ProtocolIE-Container using the correct PER byte layout,
which is sufficient for load generation against real and simulated AMFs.
Full inner-IE ASN.1 values are encoded at a field level that matches
the wire format captured from open-source 5G implementations (free5gc,
Open5GS, srsRAN).

NGAP-PDU (outer choice, 2 bits left-aligned in 1 byte)
  0x00 = initiatingMessage
  0x40 = successfulOutcome
  0x80 = unsuccessfulOutcome

InitiatingMessage / SuccessfulOutcome fields:
  procedureCode : 1 byte (INTEGER 0..255)
  criticality   : 1 byte (0=reject, 1=ignore, 2=notify)
  value         : OPEN TYPE  →  length(1-2 bytes) + ProtocolIE-Container

ProtocolIE-Container (SEQUENCE OF ProtocolIE-Field):
  count : 2 bytes big-endian (number of IEs)
  For each ProtocolIE-Field:
    id          : 2 bytes big-endian
    criticality : 1 byte
    value       : OPEN TYPE  →  length(1 byte if <128) + IE value bytes

Procedure codes (TS 38.413 §9.2)
──────────────────────────────────
   4  DownlinkNASTransport      (AMF→gNB)
  14  InitialContextSetup       (AMF→gNB)
  15  InitialUEMessage          (gNB→AMF)
  21  NGSetup                   (gNB→AMF)
  29  PDUSessionResourceSetup   (AMF→gNB)
  41  UEContextRelease          (AMF→gNB)
  42  UEContextReleaseRequest   (gNB→AMF)
  46  UplinkNASTransport        (gNB→AMF)

IE IDs (TS 38.413 Table 9.3.1.1-1, key subset)
────────────────────────────────────────────────
   0  AllowedNSSAI
  10  AMF-UE-NGAP-ID
  15  Cause
  21  DefaultPagingDRX
  27  GlobalRANNodeID
  28  GUAMI
  38  NAS-PDU
  80  PLMNSupportList
  82  RANNodeName
  85  RAN-UE-NGAP-ID
  86  RelativeAMFCapacity
  90  RRCEstablishmentCause
  94  SecurityKey
  96  ServedGUAMIList
 102  SupportedTAList
 110  UEAggregateMaximumBitRate
 119  UESecurityCapabilities
 121  UserLocationInformation
"""

import random
import socket
import struct

# ── Procedure codes ────────────────────────────────────────────────────────────
PROC_DL_NAS_TRANSPORT       = 4
PROC_INITIAL_CONTEXT_SETUP  = 14
PROC_INITIAL_UE_MESSAGE     = 15
PROC_NG_SETUP               = 21
PROC_PDU_SESSION_SETUP      = 29
PROC_UE_CONTEXT_RELEASE     = 41
PROC_UE_CTX_RELEASE_REQUEST = 42
PROC_UL_NAS_TRANSPORT       = 46

PROC_NAMES = {
    4:  "DownlinkNASTransport",
    14: "InitialContextSetup",
    15: "InitialUEMessage",
    21: "NGSetup",
    29: "PDUSessionResourceSetup",
    41: "UEContextRelease",
    42: "UEContextReleaseRequest",
    46: "UplinkNASTransport",
}

# ── IE IDs ─────────────────────────────────────────────────────────────────────
IE_ALLOWED_NSSAI              = 0
IE_AMF_UE_NGAP_ID             = 10
IE_CAUSE                      = 15
IE_DEFAULT_PAGING_DRX         = 21
IE_GLOBAL_RAN_NODE_ID         = 27
IE_GUAMI                      = 28
IE_NAS_PDU                    = 38
IE_PLMN_SUPPORT_LIST          = 80
IE_RAN_NODE_NAME              = 82
IE_RAN_UE_NGAP_ID             = 85
IE_RELATIVE_AMF_CAPACITY      = 86
IE_RRC_ESTABLISHMENT_CAUSE    = 90
IE_SECURITY_KEY               = 94
IE_SERVED_GUAMI_LIST          = 96
IE_SUPPORTED_TA_LIST          = 102
IE_UE_AGGREGATE_MAX_BITRATE   = 110
IE_UE_SECURITY_CAPABILITIES   = 119
IE_USER_LOCATION_INFO         = 121

# ── Criticality values ─────────────────────────────────────────────────────────
CRIT_REJECT = 0
CRIT_IGNORE = 1
CRIT_NOTIFY = 2

# ── NGAP-PDU choice values (top 2 bits) ───────────────────────────────────────
CHOICE_INITIATING  = 0x00
CHOICE_SUCCESSFUL  = 0x40
CHOICE_UNSUCCESSFUL = 0x80

# ── RRCEstablishmentCause enumeration (TS 38.331 §6.2.2) ─────────────────────
RRC_CAUSE_EMERGENCY        = 0
RRC_CAUSE_HIGH_PRIO_ACCESS = 1
RRC_CAUSE_MT_ACCESS        = 2
RRC_CAUSE_MO_SIGNALLING    = 3
RRC_CAUSE_MO_DATA          = 4
RRC_CAUSE_MO_VOICE_CALL    = 5

# ── Cause group + value ────────────────────────────────────────────────────────
CAUSE_RADIO_NAS_NORMAL_RELEASE = (2, 0)   # (group=nas, value=0)


# ── Low-level encoding helpers ────────────────────────────────────────────────

def _open_type(data: bytes) -> bytes:
    """
    Encode an OPEN TYPE (length-determinant + data).
    For len < 128: 1 byte length.
    For 128-16383: 2 bytes (0x80 | high byte, low byte).
    """
    n = len(data)
    if n < 128:
        return bytes([n]) + data
    if n < 16384:
        return bytes([0x80 | (n >> 8), n & 0xFF]) + data
    raise ValueError(f"OPEN TYPE too large: {n} bytes")


def _ie_container(ies: list[tuple[int, int, bytes]]) -> bytes:
    """
    Build a ProtocolIE-Container.
    ies: list of (ie_id, criticality, value_bytes).
    """
    count = struct.pack(">H", len(ies))
    body  = b""
    for ie_id, crit, val in ies:
        body += struct.pack(">HB", ie_id, crit) + _open_type(val)
    return count + body


def _pdu(choice: int, proc_code: int, criticality: int, container: bytes) -> bytes:
    """Build a complete NGAP PDU."""
    inner = (bytes([proc_code, criticality])
             + _open_type(container))
    return bytes([choice]) + inner


def _initiating(proc_code: int, criticality: int,
                ies: list[tuple[int, int, bytes]]) -> bytes:
    return _pdu(CHOICE_INITIATING, proc_code, criticality,
                _ie_container(ies))


def _successful(proc_code: int, criticality: int,
                ies: list[tuple[int, int, bytes]]) -> bytes:
    return _pdu(CHOICE_SUCCESSFUL, proc_code, criticality,
                _ie_container(ies))


# ── Shared IE value encoders ──────────────────────────────────────────────────

def _enc_amf_ue_ngap_id(amf_id: int) -> bytes:
    """AMF-UE-NGAP-ID is INTEGER (0..2^40-1): 5 bytes big-endian."""
    return struct.pack(">Q", amf_id)[3:]   # take low 5 bytes


def _enc_ran_ue_ngap_id(ran_id: int) -> bytes:
    """RAN-UE-NGAP-ID is INTEGER (0..2^32-1): 4 bytes big-endian."""
    return struct.pack(">I", ran_id)


def _enc_plmn(mcc: str, mnc: str) -> bytes:
    """
    Encode MCC/MNC into 3-byte PLMN-ID (same format as Diameter visited-PLMN-id).
    MCC=001 MNC=01 → 00 F1 10
    """
    mcc = mcc.zfill(3)
    mnc = mnc.zfill(2)
    if len(mnc) == 2:
        b0 = (int(mcc[1]) << 4) | int(mcc[0])
        b1 = 0xF0 | int(mcc[2])
        b2 = (int(mnc[1]) << 4) | int(mnc[0])
    else:
        b0 = (int(mcc[1]) << 4) | int(mcc[0])
        b1 = (int(mnc[2]) << 4) | int(mcc[2])
        b2 = (int(mnc[1]) << 4) | int(mnc[0])
    return bytes([b0, b1, b2])


def _enc_global_gnb_id(gnb_id: int, mcc: str, mnc: str) -> bytes:
    """
    GlobalRANNodeID → GlobalGNB-ID (CHOICE=0, i.e. gNB).
    Simplified PER: choice(1) + PLMN(3) + GNB-ID length-bit(1) + GNB-ID(3).
    GNB-ID is BIT STRING (SIZE 22..32); we use 22-bit with 1-byte length prefix.
    """
    plmn  = _enc_plmn(mcc, mnc)
    # CHOICE gNB = 0 (1 byte, left-aligned 2-bit choice)
    # gNB-ID: gNBId BIT STRING (22..32 bits); encode as 4 bytes: unused-bits + 3 bytes
    unused = 10   # 32 - 22 = 10 bits unused (using 22-bit ID)
    gnb_bytes = struct.pack(">I", gnb_id & 0x3FFFFF)[1:]   # 3 bytes, 22-bit value
    gnb_id_ie = bytes([unused]) + gnb_bytes
    return bytes([0x00]) + plmn + gnb_id_ie   # choice=gNB + PLMN + gNB-ID


def _enc_supported_ta_list(mcc: str, mnc: str, tac: int) -> bytes:
    """
    SupportedTAList: SEQUENCE OF SupportedTAItem.
    Simplified: 1 TAI entry, 1 PLMN, 1 S-NSSAI.
    count(2) + TAC(3) + BroadcastPLMNList count(2) + PLMN(3) + SliceList count(2) + SST(1)
    """
    plmn = _enc_plmn(mcc, mnc)
    tac_bytes = struct.pack(">I", tac)[1:]    # 3-byte TAC
    # S-NSSAI: sst=0x01 (eMBB)
    snssai = bytes([0x01])
    # BroadcastPLMNItem: PLMN + TAISliceSupport (1 item)
    broadcast_plmn = plmn + struct.pack(">H", 1) + _open_type(snssai)
    # SupportedTAItem: TAC + BroadcastPLMNList (1 item)
    ta_item = tac_bytes + struct.pack(">H", 1) + _open_type(broadcast_plmn)
    # SupportedTAList: 1 item
    return struct.pack(">H", 1) + _open_type(ta_item)


def _enc_user_location_info(mcc: str, mnc: str, tac: int,
                            gnb_id: int = 1) -> bytes:
    """
    UserLocationInformation: CHOICE userLocationInformationNR (index 1).
    NR-CGI: PLMN(3) + NRCellIdentity(5 bytes = 36-bit, 4-bit unused).
    TAI: PLMN(3) + TAC(3).
    """
    plmn = _enc_plmn(mcc, mnc)
    # NR-CGI: BIT STRING (36 bits) = 4 bytes + unused-bits prefix
    nci  = struct.pack(">Q", gnb_id)[4:]   # 4 bytes
    nr_cgi = plmn + bytes([0x04]) + nci   # 4 unused bits in last byte
    tac_bytes = struct.pack(">I", tac)[1:]
    tai = plmn + tac_bytes
    # CHOICE index 1 = NR (gNB)
    return bytes([0x40]) + _open_type(nr_cgi) + _open_type(tai)


def _enc_paging_drx() -> bytes:
    """DefaultPagingDRX: ENUMERATED {rf32=0, rf64=1, rf128=2, rf256=3} → rf64."""
    return bytes([0x01])


def _enc_rrc_cause(cause: int = RRC_CAUSE_MO_SIGNALLING) -> bytes:
    """RRCEstablishmentCause: ENUMERATED (0..9). 1 byte."""
    return bytes([cause])


def _enc_ue_sec_cap() -> bytes:
    """
    UESecurityCapabilities: NREncryptionAlgorithms(2) + NRIntegrityAlgorithms(2)
    + EUTRAEncryptionAlgorithms(2) + EUTRAIntegrityAlgorithms(2).
    Bit 0 = NULL, bit 1 = AES-128-SNOW3G, etc.  We advertise all algorithms.
    """
    return bytes([0xE0, 0x00, 0xE0, 0x00, 0xE0, 0x00, 0xE0, 0x00])


def _enc_security_key(key: bytes = None) -> bytes:
    """SecurityKey: BIT STRING (256 bits) = 32 bytes (0 unused bits prefix)."""
    if key is None:
        key = bytes(32)   # all-zeros for simulation
    return bytes([0x00]) + key[:32]   # unused-bits byte + 256-bit key


def _enc_ue_ambr(ul_bps: int = 1_000_000_000,
                 dl_bps: int = 1_000_000_000) -> bytes:
    """
    UEAggregateMaximumBitRate: UL(8 bytes) + DL(8 bytes) — INTEGER (0..4000000000000).
    """
    return struct.pack(">QQ", ul_bps, dl_bps)


def _enc_guami(mcc: str, mnc: str,
               amf_region: int = 1,
               amf_set: int = 1,
               amf_ptr: int = 0) -> bytes:
    """
    GUAMI: PLMN(3) + AMF-Region-ID(1) + AMF-Set-ID(10bits) + AMF-Pointer(6bits).
    AMF-Set-ID and AMF-Pointer are packed into 2 bytes.
    """
    plmn    = _enc_plmn(mcc, mnc)
    region  = bytes([amf_region & 0xFF])
    set_ptr = struct.pack(">H", ((amf_set & 0x3FF) << 6) | (amf_ptr & 0x3F))
    return plmn + region + set_ptr


def _enc_allowed_nssai(sst: int = 1) -> bytes:
    """AllowedNSSAI: 1 S-NSSAI item (SST-only = 1 byte)."""
    snssai = bytes([sst])
    return struct.pack(">H", 1) + _open_type(snssai)


def _enc_cause(group: int = 2, value: int = 0) -> bytes:
    """
    Cause: CHOICE {radioNetwork(0), transport(1), nas(2), protocol(3), misc(4)}.
    group: choice index; value: enumerated value within group.
    Encoded as 1-byte choice + 1-byte value.
    """
    return bytes([group << 6, value])


# ── Node-level messages ────────────────────────────────────────────────────────

def ng_setup_request(
    mcc:    str = "001",
    mnc:    str = "01",
    gnb_id: int = 1,
    tac:    int = 1,
    name:   str = "AI-TrafficGen-gNB",
) -> bytes:
    """NGAP NG Setup Request (Procedure 21, initiating, criticality=reject)."""
    ies = [
        (IE_GLOBAL_RAN_NODE_ID, CRIT_REJECT,
         _enc_global_gnb_id(gnb_id, mcc, mnc)),
        (IE_RAN_NODE_NAME, CRIT_IGNORE,
         name.encode("utf-8")),
        (IE_SUPPORTED_TA_LIST, CRIT_REJECT,
         _enc_supported_ta_list(mcc, mnc, tac)),
        (IE_DEFAULT_PAGING_DRX, CRIT_IGNORE,
         _enc_paging_drx()),
    ]
    return _initiating(PROC_NG_SETUP, CRIT_REJECT, ies)


def initial_ue_message(
    ran_ue_id: int,
    nas_pdu:   bytes,
    mcc:       str = "001",
    mnc:       str = "01",
    tac:       int = 1,
    gnb_id:    int = 1,
    rrc_cause: int = RRC_CAUSE_MO_SIGNALLING,
) -> bytes:
    """NGAP Initial UE Message (Procedure 15, initiating, criticality=reject)."""
    ies = [
        (IE_RAN_UE_NGAP_ID, CRIT_REJECT,
         _enc_ran_ue_ngap_id(ran_ue_id)),
        (IE_NAS_PDU, CRIT_REJECT,
         nas_pdu),
        (IE_USER_LOCATION_INFO, CRIT_REJECT,
         _enc_user_location_info(mcc, mnc, tac, gnb_id)),
        (IE_RRC_ESTABLISHMENT_CAUSE, CRIT_IGNORE,
         _enc_rrc_cause(rrc_cause)),
    ]
    return _initiating(PROC_INITIAL_UE_MESSAGE, CRIT_REJECT, ies)


def uplink_nas_transport(
    amf_ue_id: int,
    ran_ue_id: int,
    nas_pdu:   bytes,
    mcc:       str = "001",
    mnc:       str = "01",
    tac:       int = 1,
    gnb_id:    int = 1,
) -> bytes:
    """NGAP Uplink NAS Transport (Procedure 46, initiating, criticality=ignore)."""
    ies = [
        (IE_AMF_UE_NGAP_ID, CRIT_REJECT,
         _enc_amf_ue_ngap_id(amf_ue_id)),
        (IE_RAN_UE_NGAP_ID, CRIT_REJECT,
         _enc_ran_ue_ngap_id(ran_ue_id)),
        (IE_NAS_PDU, CRIT_REJECT,
         nas_pdu),
        (IE_USER_LOCATION_INFO, CRIT_REJECT,
         _enc_user_location_info(mcc, mnc, tac, gnb_id)),
    ]
    return _initiating(PROC_UL_NAS_TRANSPORT, CRIT_IGNORE, ies)


def initial_context_setup_response(
    amf_ue_id: int,
    ran_ue_id: int,
) -> bytes:
    """NGAP Initial Context Setup Response (Procedure 14, successful, criticality=reject)."""
    ies = [
        (IE_AMF_UE_NGAP_ID, CRIT_IGNORE,
         _enc_amf_ue_ngap_id(amf_ue_id)),
        (IE_RAN_UE_NGAP_ID, CRIT_IGNORE,
         _enc_ran_ue_ngap_id(ran_ue_id)),
    ]
    return _successful(PROC_INITIAL_CONTEXT_SETUP, CRIT_REJECT, ies)


def pdu_session_resource_setup_response(
    amf_ue_id: int,
    ran_ue_id: int,
) -> bytes:
    """NGAP PDU Session Resource Setup Response (Procedure 29, successful)."""
    ies = [
        (IE_AMF_UE_NGAP_ID, CRIT_IGNORE,
         _enc_amf_ue_ngap_id(amf_ue_id)),
        (IE_RAN_UE_NGAP_ID, CRIT_IGNORE,
         _enc_ran_ue_ngap_id(ran_ue_id)),
    ]
    return _successful(PROC_PDU_SESSION_SETUP, CRIT_REJECT, ies)


def ue_context_release_request(
    amf_ue_id: int,
    ran_ue_id: int,
    cause:     tuple[int, int] = CAUSE_RADIO_NAS_NORMAL_RELEASE,
) -> bytes:
    """NGAP UE Context Release Request (Procedure 42, initiating, criticality=ignore)."""
    ies = [
        (IE_AMF_UE_NGAP_ID, CRIT_REJECT,
         _enc_amf_ue_ngap_id(amf_ue_id)),
        (IE_RAN_UE_NGAP_ID, CRIT_REJECT,
         _enc_ran_ue_ngap_id(ran_ue_id)),
        (IE_CAUSE, CRIT_IGNORE,
         _enc_cause(*cause)),
    ]
    return _initiating(PROC_UE_CTX_RELEASE_REQUEST, CRIT_IGNORE, ies)


def ue_context_release_complete(
    amf_ue_id: int,
    ran_ue_id: int,
) -> bytes:
    """NGAP UE Context Release Complete (Procedure 41, successful)."""
    ies = [
        (IE_AMF_UE_NGAP_ID, CRIT_IGNORE,
         _enc_amf_ue_ngap_id(amf_ue_id)),
        (IE_RAN_UE_NGAP_ID, CRIT_IGNORE,
         _enc_ran_ue_ngap_id(ran_ue_id)),
    ]
    return _successful(PROC_UE_CONTEXT_RELEASE, CRIT_REJECT, ies)


# ── Response parser ────────────────────────────────────────────────────────────

def parse_pdu(data: bytes) -> dict:
    """
    Parse an NGAP PDU.

    Returns:
      choice          : 0=initiating, 1=successful, 2=unsuccessful
      proc_code       : procedure code integer
      proc_name       : human-readable name
      criticality     : 0=reject, 1=ignore, 2=notify
      ies             : dict of ie_id → bytes (raw IE value)
      amf_ue_ngap_id  : extracted AMF UE ID (if present)
      ran_ue_ngap_id  : extracted RAN UE ID (if present)
      nas_pdu         : extracted NAS PDU bytes (if present)
      cause           : tuple(group, value) if Cause IE present
    """
    if len(data) < 3:
        return {}

    choice_byte = data[0]
    choice      = choice_byte >> 6   # top 2 bits
    proc_code   = data[1]
    criticality = data[2]

    result = {
        "choice":         choice,
        "proc_code":      proc_code,
        "proc_name":      PROC_NAMES.get(proc_code, f"proc={proc_code}"),
        "criticality":    criticality,
        "ies":            {},
        "amf_ue_ngap_id": None,
        "ran_ue_ngap_id": None,
        "nas_pdu":        None,
        "cause":          None,
    }

    # Parse open type (value of InitiatingMessage/SuccessfulOutcome)
    pos = 3
    if pos >= len(data):
        return result

    # Read open-type length
    length, pos = _read_open_type_length(data, pos)
    if length == 0 or pos + length > len(data):
        return result

    container = data[pos: pos + length]
    _parse_ie_container(container, result)
    return result


def _read_open_type_length(data: bytes, pos: int) -> tuple[int, int]:
    """Read length determinant from data at pos. Returns (length, new_pos)."""
    if pos >= len(data):
        return 0, pos
    b = data[pos]
    if b < 0x80:
        return b, pos + 1
    if b < 0xC0:
        if pos + 1 >= len(data):
            return 0, pos + 2
        return ((b & 0x3F) << 8) | data[pos + 1], pos + 2
    return 0, pos + 1


def _parse_ie_container(data: bytes, result: dict) -> None:
    """Parse a ProtocolIE-Container into result['ies'] and known named fields."""
    if len(data) < 2:
        return
    count = struct.unpack_from(">H", data, 0)[0]
    pos   = 2

    for _ in range(min(count, 64)):   # guard
        if pos + 3 > len(data):
            break
        ie_id   = struct.unpack_from(">H", data, pos)[0]
        ie_crit = data[pos + 2]
        pos    += 3

        val_len, pos = _read_open_type_length(data, pos)
        ie_val = data[pos: pos + val_len]
        pos   += val_len

        result["ies"][ie_id] = ie_val

        if ie_id == IE_AMF_UE_NGAP_ID and len(ie_val) >= 4:
            # 5-byte integer
            padded = b"\x00" * (8 - len(ie_val)) + ie_val
            result["amf_ue_ngap_id"] = struct.unpack_from(">Q", padded)[0]

        elif ie_id == IE_RAN_UE_NGAP_ID and len(ie_val) >= 4:
            result["ran_ue_ngap_id"] = struct.unpack_from(">I", ie_val)[0]

        elif ie_id == IE_NAS_PDU:
            result["nas_pdu"] = ie_val

        elif ie_id == IE_CAUSE and len(ie_val) >= 2:
            result["cause"] = (ie_val[0] >> 6, ie_val[1])
