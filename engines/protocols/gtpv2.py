"""
GTPv2-C message builder — 3GPP TS 29.274 (Release 15)

Changes vs previous version
────────────────────────────
  • Exact IE ordering per Table 7.2.1-1 / 7.2.9.1-1 / 7.2.3-1
  • Added missing IEs:
      PCO  (IE 78)  — Protocol Configuration Options (DNS, IPCP, P-CSCF)
      UE Time Zone  (IE 114)
      Charging Characteristics (IE 95)
      Recovery  (IE 3)  — in Echo Request + CSR
  • Fixed instance numbers:
      S1-U eNB F-TEID in Bearer Context → instance 0  (was 1)
      Bearer QoS in Bearer Context      → instance 0
  • Bearer QoS: 22-byte format (5-byte bitrates per TS 29.274 §8.15 Rel-10+)
      ← backwards-compat: 18-byte format available via _bearer_qos_legacy()
  • IE validator: GTPv2Validator.check() returns list of validation issues
      covers mandatory IE presence, exact lengths, instance numbers
"""

import random
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

from .bcd import (encode_imsi, encode_msisdn, encode_imeisv,
                  encode_apn, encode_mcc_mnc)


# ────────────────────────────────────────────────────────────────────────────
# Message type codes  (TS 29.274 §8.1)
# ────────────────────────────────────────────────────────────────────────────
MSG_ECHO_REQ               = 1
MSG_ECHO_RSP               = 2
MSG_CREATE_SESSION_REQ     = 32
MSG_CREATE_SESSION_RSP     = 33
MSG_MODIFY_BEARER_REQ      = 34
MSG_MODIFY_BEARER_RSP      = 35
MSG_DELETE_SESSION_REQ     = 36
MSG_DELETE_SESSION_RSP     = 37
MSG_RELEASE_ACCESS_BEARERS = 170

MSG_NAMES = {
    1: "Echo Request", 2: "Echo Response",
    32: "Create Session Request",  33: "Create Session Response",
    34: "Modify Bearer Request",   35: "Modify Bearer Response",
    36: "Delete Session Request",  37: "Delete Session Response",
    170: "Release Access Bearers Request",
}


# ────────────────────────────────────────────────────────────────────────────
# IE type codes  (TS 29.274 §8)
# ────────────────────────────────────────────────────────────────────────────
IE_IMSI                     = 1
IE_CAUSE                    = 2
IE_RECOVERY                 = 3
IE_APN                      = 71
IE_AMBR                     = 72
IE_EBI                      = 73
IE_MEI                      = 75    # IMEI-SV
IE_MSISDN                   = 76
IE_INDICATION               = 77
IE_PCO                      = 78    # Protocol Configuration Options
IE_PAA                      = 79    # PDN Address Allocation
IE_BEARER_QOS               = 80
IE_RAT_TYPE                 = 82
IE_SERVING_NETWORK          = 83
IE_BEARER_TFT               = 84
IE_ULI                      = 86    # User Location Information
IE_FTEID                    = 87    # Fully Qualified TEID
IE_BEARER_CONTEXT           = 93    # Grouped IE
IE_CHARGING_CHARACTERISTICS = 95
IE_PDN_TYPE                 = 99
IE_SELECTION_MODE           = 128
IE_MAX_APN_RESTRICTION      = 148
IE_UE_TIME_ZONE             = 114

IE_NAMES = {
    1: "IMSI", 2: "Cause", 3: "Recovery",
    71: "APN", 72: "AMBR", 73: "EBI", 75: "MEI", 76: "MSISDN",
    77: "Indication", 78: "PCO", 79: "PAA", 80: "Bearer QoS",
    82: "RAT Type", 83: "Serving Network", 84: "Bearer TFT",
    86: "ULI", 87: "F-TEID", 93: "Bearer Context",
    95: "Charging Characteristics", 99: "PDN Type",
    114: "UE Time Zone", 128: "Selection Mode",
    148: "Max APN Restriction",
}

# Expected exact IE lengths for validation (None = variable)
_IE_FIXED_LEN: dict[int, int] = {
    IE_IMSI:                     8,    # 15-digit BCD, right-padded with 0xF
    IE_CAUSE:                    2,    # cause code + flags
    IE_RECOVERY:                 1,
    IE_AMBR:                     8,    # 4B UL + 4B DL
    IE_EBI:                      1,
    IE_MEI:                      8,    # 16-digit IMEI-SV BCD
    IE_INDICATION:               3,    # 3 flag bytes (minimum; may extend)
    IE_RAT_TYPE:                 1,
    IE_SERVING_NETWORK:          3,
    IE_FTEID:                    9,    # V4 only: flags(1)+TEID(4)+IPv4(4)
    IE_PDN_TYPE:                 1,
    IE_SELECTION_MODE:           1,
    IE_UE_TIME_ZONE:             2,
    IE_BEARER_QOS:              22,    # Rel-10+: ARP(1)+QCI(1)+MBR(10)+GBR(10)
    IE_CHARGING_CHARACTERISTICS: 2,
}

# Mandatory IEs per message type (type → set of IE type codes)
_MANDATORY_IES: dict[int, set[int]] = {
    MSG_CREATE_SESSION_REQ: {
        IE_IMSI, IE_RAT_TYPE, IE_FTEID, IE_APN,
        IE_PDN_TYPE, IE_AMBR, IE_BEARER_CONTEXT,
    },
    MSG_MODIFY_BEARER_REQ: {IE_BEARER_CONTEXT},
    MSG_DELETE_SESSION_REQ: {IE_EBI},
}

# Expected instance numbers (IE type, context) → instance
# "msg" = in the message body, "bearer" = inside Bearer Context
_INSTANCE_RULES: dict[tuple, int] = {
    # Message-level IEs
    (IE_IMSI,            "msg"):     0,
    (IE_MSISDN,          "msg"):     0,
    (IE_MEI,             "msg"):     0,
    (IE_ULI,             "msg"):     0,
    (IE_SERVING_NETWORK, "msg"):     0,
    (IE_RAT_TYPE,        "msg"):     0,
    (IE_INDICATION,      "msg"):     0,
    (IE_FTEID,           "msg"):     0,   # Sender C-plane F-TEID (S11 MME)
    (IE_APN,             "msg"):     0,
    (IE_SELECTION_MODE,  "msg"):     0,
    (IE_PDN_TYPE,        "msg"):     0,
    (IE_PAA,             "msg"):     0,
    (IE_AMBR,            "msg"):     0,
    (IE_PCO,             "msg"):     0,
    (IE_BEARER_CONTEXT,  "msg"):     0,   # Bearer Context to Create
    (IE_RECOVERY,        "msg"):     0,
    (IE_UE_TIME_ZONE,    "msg"):     0,
    (IE_CHARGING_CHARACTERISTICS, "msg"): 0,
    # Bearer Context inner IEs
    (IE_EBI,             "bearer"):  0,
    (IE_BEARER_QOS,      "bearer"):  0,
    (IE_FTEID,           "bearer"):  0,   # S1-U eNB F-TEID → instance 0
}


# ────────────────────────────────────────────────────────────────────────────
# RAT type values  (TS 29.274 §8.17)
# ────────────────────────────────────────────────────────────────────────────
RAT_UTRAN   = 1
RAT_GERAN   = 2
RAT_WLAN    = 3
RAT_GAN     = 4
RAT_HSPA    = 5
RAT_EUTRAN  = 6
RAT_VIRTUAL = 7
RAT_NR      = 11

# F-TEID interface types  (TS 29.274 §8.22 Table 8.22-1)
IFACE_S1U_ENB        = 0
IFACE_S1U_SGW        = 1
IFACE_S5S8_SGW_GTP_U = 4
IFACE_S5S8_PGW_GTP_U = 5
IFACE_S11_MME        = 7
IFACE_S11_S4_SGW     = 8
IFACE_N3_GNB         = 30

# PDN types
PDN_IPV4   = 1
PDN_IPV6   = 2
PDN_IPV4V6 = 3

# Cause codes  (TS 29.274 §8.4)
CAUSE_ACCEPTED            = 16
CAUSE_REQUEST_DENIED      = 17
CAUSE_CONTEXT_NOT_FOUND   = 64

CAUSE_NAMES = {
    16: "Request Accepted", 17: "Request Denied",
    18: "New PDN Type due to Network Preference",
    64: "Context Not Found", 74: "Invalid Message Format",
}


# ────────────────────────────────────────────────────────────────────────────
# IE building block
# ────────────────────────────────────────────────────────────────────────────

def _ie(type_: int, value: bytes, instance: int = 0) -> bytes:
    """
    Encode one GTPv2 IE per TS 29.274 §8.2.

    Wire format:
      Octet 1   : IE Type  (8 bits)
      Octet 2-3 : Length   (16 bits — value octets only; excludes type/len/instance)
      Octet 4   : Spare(4)=0 | Instance(4)
      Octets 5+ : Value
    """
    if instance not in range(16):
        raise ValueError(f"IE instance {instance} out of range 0-15")
    return struct.pack(">BHB", type_, len(value), instance & 0x0F) + value


# ────────────────────────────────────────────────────────────────────────────
# GTPv2-C header
# ────────────────────────────────────────────────────────────────────────────

def _header(msg_type: int, teid: int, seq: int, body: bytes) -> bytes:
    """
    GTPv2-C header (TEID present, T=1).

    Byte 0: 0x48 = Version(3)=010 | P=0 | T=1 | Spare(3)=000
    Byte 1: Message Type
    Bytes 2-3: Length = 8 (TEID+seq+spare) + len(body)
    Bytes 4-7: TEID (32-bit)
    Bytes 8-10: Sequence Number (24-bit)
    Byte 11: Spare = 0x00
    """
    length = 8 + len(body)
    seq_b  = struct.pack(">I", seq & 0xFFFFFF)[1:]   # 3 bytes
    return struct.pack(">BBHI", 0x48, msg_type, length, teid) + seq_b + b'\x00' + body


# ────────────────────────────────────────────────────────────────────────────
# IE value encoders
# ────────────────────────────────────────────────────────────────────────────

def _uli(mcc: str, mnc: str, tac: int = 1, eci: int = 0x1234) -> bytes:
    """
    User Location Information — TAI + ECGI per TS 29.274 §8.21.

    Flags byte: bit4=TAI(1) | bit3=ECGI(1) → 0x18
    TAI  (5 bytes): MCC/MNC(3) + TAC(2)
    ECGI (7 bytes): MCC/MNC(3) + ECI(4)  [top 4 bits spare in ECI]
    Total value: 1+5+7 = 13 bytes
    """
    plmn = encode_mcc_mnc(mcc, mnc)
    tai  = plmn + struct.pack(">H", tac)
    ecgi = plmn + struct.pack(">I", eci & 0x0FFFFFFF)
    return bytes([0x18]) + tai + ecgi


def _fteid(iface_type: int, teid: int, ip: str) -> bytes:
    """
    Fully Qualified TEID (IPv4) per TS 29.274 §8.22.

    Byte 0: V4(1)=1 | V6(1)=0 | Interface Type(6)
    Bytes 1-4: TEID/GRE key (32-bit)
    Bytes 5-8: IPv4 address
    Total: 9 bytes
    """
    return bytes([0x80 | (iface_type & 0x3F)]) + struct.pack(">I", teid) + socket.inet_aton(ip)


def _bearer_qos(qci:    int = 9,
                arp_pl: int = 9,
                pci:    int = 0,
                pvi:    int = 0,
                mbr_ul: int = 0,
                mbr_dl: int = 0,
                gbr_ul: int = 0,
                gbr_dl: int = 0) -> bytes:
    """
    Bearer QoS IE value per TS 29.274 §8.15 (Release 10+, 22-byte format).

    Byte  0: ARP → Spare(2) | PCI(1) | Priority Level(4) | Spare(1) | PVI(1)
    Byte  1: QCI label (1-9, 65-70, 75, 79-85, 128-254)
    Bytes 2-6:   Max-bitrate UL (5 octets, kbps)
    Bytes 7-11:  Max-bitrate DL (5 octets, kbps)
    Bytes 12-16: Guaranteed-bitrate UL (5 octets, kbps)
    Bytes 17-21: Guaranteed-bitrate DL (5 octets, kbps)
    Total: 22 bytes
    """
    arp = ((pci & 1) << 6) | ((arp_pl & 0x0F) << 2) | (pvi & 1)

    def _5b(v: int) -> bytes:
        return struct.pack(">Q", v)[-5:]   # take low 5 bytes of uint64

    return (bytes([arp, qci]) +
            _5b(mbr_ul) + _5b(mbr_dl) +
            _5b(gbr_ul) + _5b(gbr_dl))


def _bearer_qos_legacy(qci: int = 9, arp_pl: int = 9,
                        mbr_ul: int = 0, mbr_dl: int = 0,
                        gbr_ul: int = 0, gbr_dl: int = 0) -> bytes:
    """
    Bearer QoS — 18-byte format (pre-Release-10 / 4-byte bitrate fields).
    Kept for interop with older SGW implementations.
    """
    arp = ((arp_pl & 0x0F) << 2)
    return (bytes([arp, qci]) +
            struct.pack(">II", mbr_ul, mbr_dl) +
            struct.pack(">II", gbr_ul, gbr_dl))


def _pco_request(request_dns:   bool = True,
                 request_pcscf: bool = True) -> bytes:
    """
    Protocol Configuration Options — UE → network direction.
    Per TS 24.008 §10.5.6.3 + TS 29.274 §8.13.

    Structure:
      Byte 0: Ext(1)=1 | Spare(3) | Configuration Protocol(4)=0 (PPP-based)
      Repeated containers: Protocol/Container ID (2 bytes) | Length (1 byte) | Content

    Containers included:
      0x0001 IPCP Config-Request — requests Primary + Secondary DNS via PPP
      0x000A IP Address Allocation via NAS Signalling (empty, length=0)
      0x000D DNS Server IPv4 Address Request (empty, length=0)
      0x000C P-CSCF IPv4 Address Request  (empty, length=0) — for IMS/VoLTE
    """
    # Ext=1, Configuration Protocol=000 (PPP)
    hdr  = b'\x80'
    body = b''

    # Container: IP Address Allocation via NAS Signalling
    body += struct.pack(">HB", 0x000A, 0)

    # Container: DNS Server IPv4 Address Request
    if request_dns:
        body += struct.pack(">HB", 0x000D, 0)

    # Container: P-CSCF IPv4 Address Request (IMS voice call signalling)
    if request_pcscf:
        body += struct.pack(">HB", 0x000C, 0)

    # Container: IPCP Config-Request — Primary + Secondary DNS at 0.0.0.0
    ipcp = bytes([
        0x01,        # Code = Config-Request
        0x01,        # Identifier = 1
        0x00, 0x10,  # Length = 16
        0x81, 0x06, 0x00, 0x00, 0x00, 0x00,   # Option 129: Primary DNS = 0.0.0.0
        0x83, 0x06, 0x00, 0x00, 0x00, 0x00,   # Option 131: Secondary DNS = 0.0.0.0
    ])
    body += struct.pack(">HB", 0x0001, len(ipcp)) + ipcp

    return hdr + body


def _ue_time_zone(utc_offset_min: int = 0, dst: int = 0) -> bytes:
    """
    UE Time Zone IE value per TS 29.274 §8.44 (= TS 24.008 §10.5.3.8).

    2 bytes:
      Byte 1: Time Zone
        Encoding: units of 15-minute UTC offset in semi-octet BCD
          high nibble = tens digit
          low  nibble = units digit (bit3 = sign: 0=positive, 1=negative)
      Byte 2: DST adjustment
        bits 2-1: 00=no adjustment, 01=+1hr, 10=+2hr

    Examples:
      UTC+0:    utc_offset_min=0    → 0x00, 0x00
      UTC+5:30: utc_offset_min=330  → 0x22, 0x00   (22 × 15min = 330min)
      UTC-5:    utc_offset_min=-300 → 0x28, 0x00   (20 × 15min = 300min, sign=1)
      UTC+1+DST:utc_offset_min=60, dst=1 → 0x04, 0x01
    """
    units    = abs(utc_offset_min) // 15
    d1       = units % 10
    d2       = (units // 10) % 10
    negative = 1 if utc_offset_min < 0 else 0
    tz_byte  = (d2 << 4) | (negative << 3) | d1
    return bytes([tz_byte, dst & 0x03])


def _charging_characteristics(profile: int = 0x0800) -> bytes:
    """
    Charging Characteristics IE per TS 29.274 §8.30.
    2-byte big-endian value; bits indicate charging profile.
    Default 0x0800 = normal charging.
    """
    return struct.pack(">H", profile)


# ────────────────────────────────────────────────────────────────────────────
# Create Session Request  (Type=32)
# IE order: TS 29.274 Table 7.2.1-1
# ────────────────────────────────────────────────────────────────────────────

def create_session_request(
    imsi:       str = "001010000000001",
    msisdn:     str = "447000000001",
    imeisv:     str = "3569900000000001",
    mcc:        str = "001",
    mnc:        str = "01",
    apn:        str = "internet.mnc001.mcc001.gprs",
    rat_type:   int = RAT_EUTRAN,
    sender_ip:  str = "127.0.0.1",
    enb_ip:     str = "127.0.0.2",
    tac:        int = 1,
    eci:        int = 0x00001234,
    teid_cp:    int = None,
    seq:        int = None,
    qci:        int = 9,
    ambr_ul:    int = 50_000,      # kbps
    ambr_dl:    int = 100_000,     # kbps
    utc_offset: int = 0,           # UTC offset in minutes
    dst:        int = 0,           # DST: 0=none, 1=+1hr, 2=+2hr
    include_pco: bool = True,
) -> bytes:
    """
    GTPv2-C Create Session Request (Type=32) per TS 29.274 Table 7.2.1-1.

    IE ordering (mandatory + commonly-included conditional IEs):
      1.  IMSI                       instance=0  Mandatory
      2.  MSISDN                     instance=0  Conditional
      3.  MEI (IMEI-SV)              instance=0  Conditional
      4.  ULI (TAI + ECGI)          instance=0  Conditional
      5.  Serving Network            instance=0  Conditional
      6.  RAT Type                   instance=0  Mandatory
      7.  Indication Flags           instance=0  Conditional
      8.  Sender F-TEID (S11 MME)   instance=0  Mandatory
      9.  APN                        instance=0  Mandatory
      10. Selection Mode             instance=0  Conditional
      11. PDN Type                   instance=0  Mandatory
      12. PAA (0.0.0.0 dynamic)     instance=0  Conditional
      13. APN-AMBR                   instance=0  Mandatory
      14. PCO                        instance=0  Conditional
      15. Bearer Context to Create   instance=0  Mandatory
      16. Recovery                   instance=0  Conditional
      17. UE Time Zone               instance=0  Optional
      18. Charging Characteristics   instance=0  Conditional

    Bearer Context inner IE order (Table 7.2.1-2):
      EBI             instance=0  Mandatory
      Bearer QoS      instance=0  Mandatory
      S1-U eNB F-TEID instance=0  Conditional
    """
    if teid_cp is None:
        teid_cp = random.randint(1, 0xFFFF_FFFF)
    if seq is None:
        seq = random.randint(1, 0xFF_FFFF)

    body = b''

    # 1. IMSI
    body += _ie(IE_IMSI, encode_imsi(imsi))

    # 2. MSISDN
    body += _ie(IE_MSISDN, encode_msisdn(msisdn))

    # 3. MEI (IMEI-SV)
    body += _ie(IE_MEI, encode_imeisv(imeisv))

    # 4. ULI (TAI + ECGI)
    body += _ie(IE_ULI, _uli(mcc, mnc, tac, eci))

    # 5. Serving Network (MCC + MNC, 3 bytes)
    body += _ie(IE_SERVING_NETWORK, encode_mcc_mnc(mcc, mnc))

    # 6. RAT Type
    body += _ie(IE_RAT_TYPE, bytes([rat_type]))

    # 7. Indication Flags (3 bytes; all zero = standard initial attach, no handover)
    body += _ie(IE_INDICATION, b'\x00\x00\x00')

    # 8. Sender F-TEID for C-plane (S11 MME interface) — instance=0
    body += _ie(IE_FTEID, _fteid(IFACE_S11_MME, teid_cp, sender_ip), instance=0)

    # 9. APN
    body += _ie(IE_APN, encode_apn(apn))

    # 10. Selection Mode: 0x00 = UE/network provided subscription-verified APN
    body += _ie(IE_SELECTION_MODE, bytes([0x00]))

    # 11. PDN Type: IPv4
    body += _ie(IE_PDN_TYPE, bytes([PDN_IPV4]))

    # 12. PAA: IPv4, 0.0.0.0 (dynamic allocation requested)
    body += _ie(IE_PAA, bytes([PDN_IPV4]) + b'\x00\x00\x00\x00')

    # 13. APN-AMBR: UL + DL in kbps, 4+4 bytes
    body += _ie(IE_AMBR, struct.pack(">II", ambr_ul, ambr_dl))

    # 14. PCO: DNS, P-CSCF address, IPCP
    if include_pco:
        body += _ie(IE_PCO, _pco_request(request_dns=True, request_pcscf=True))

    # 15. Bearer Context to Create (grouped IE, instance=0)
    enb_teid = random.randint(1, 0xFFFF_FFFF)
    b_ctx  = b''
    # EBI = 5 (first default bearer), instance=0
    b_ctx += _ie(IE_EBI, bytes([5]), instance=0)
    # Bearer QoS (22-byte Rel-10+ format), instance=0
    b_ctx += _ie(IE_BEARER_QOS, _bearer_qos(qci=qci, arp_pl=9), instance=0)
    # S1-U eNB F-TEID, instance=0 per Table 7.2.1-2
    b_ctx += _ie(IE_FTEID, _fteid(IFACE_S1U_ENB, enb_teid, enb_ip), instance=0)
    body += _ie(IE_BEARER_CONTEXT, b_ctx, instance=0)

    # 16. Recovery (restart counter = 0)
    body += _ie(IE_RECOVERY, bytes([0]))

    # 17. UE Time Zone
    body += _ie(IE_UE_TIME_ZONE, _ue_time_zone(utc_offset, dst))

    # 18. Charging Characteristics (normal, profile 0x0800)
    body += _ie(IE_CHARGING_CHARACTERISTICS, _charging_characteristics())

    return _header(MSG_CREATE_SESSION_REQ, 0, seq, body)


# ────────────────────────────────────────────────────────────────────────────
# Delete Session Request  (Type=36)
# IE order: TS 29.274 Table 7.2.9.1-1
# ────────────────────────────────────────────────────────────────────────────

def delete_session_request(
    teid: int,
    ebi:  int = 5,
    seq:  int = None,
    sender_ip: str = "127.0.0.1",
    sender_teid: int = None,
) -> bytes:
    """
    GTPv2-C Delete Session Request (Type=36).
    Sent to the SGW TEID obtained from the Create Session Response.

    IE ordering (Table 7.2.9.1-1):
      EBI                         instance=0  Mandatory
      Indication                  instance=0  Conditional
      Sender F-TEID (S11 MME)    instance=0  Conditional
      ULI                         instance=0  Conditional
      ULI Timestamp               — omitted
    """
    if seq is None:
        seq = random.randint(1, 0xFF_FFFF)
    if sender_teid is None:
        sender_teid = random.randint(1, 0xFFFF_FFFF)

    body = b''
    body += _ie(IE_EBI, bytes([ebi & 0xFF]))
    # Indication: EBI flag (bit indicating EBI is included)
    body += _ie(IE_INDICATION, b'\x00\x00\x00')
    # Sender F-TEID so SGW knows where to send the response
    body += _ie(IE_FTEID, _fteid(IFACE_S11_MME, sender_teid, sender_ip), instance=0)

    return _header(MSG_DELETE_SESSION_REQ, teid, seq, body)


# ────────────────────────────────────────────────────────────────────────────
# Modify Bearer Request  (Type=34)
# IE order: TS 29.274 Table 7.2.3-1
# ────────────────────────────────────────────────────────────────────────────

def modify_bearer_request(
    teid:   int,
    enb_ip: str = "127.0.0.2",
    ebi:    int = 5,
    seq:    int = None,
) -> bytes:
    """
    GTPv2-C Modify Bearer Request (Type=34).
    Sent after handover/bearer modification.

    IE ordering (Table 7.2.3-1):
      Bearer Context        instance=0  Mandatory
        EBI                 instance=0
        S1-U eNB F-TEID     instance=0
    """
    if seq is None:
        seq = random.randint(1, 0xFF_FFFF)
    enb_teid = random.randint(1, 0xFFFF_FFFF)
    b_ctx  = _ie(IE_EBI, bytes([ebi]), instance=0)
    b_ctx += _ie(IE_FTEID, _fteid(IFACE_S1U_ENB, enb_teid, enb_ip), instance=0)
    body   = _ie(IE_BEARER_CONTEXT, b_ctx, instance=0)
    return _header(MSG_MODIFY_BEARER_REQ, teid, seq, body)


# ────────────────────────────────────────────────────────────────────────────
# Echo Request  (keepalive, Type=1)
# ────────────────────────────────────────────────────────────────────────────

def echo_request(seq: int = 1) -> bytes:
    """
    GTPv2-C Echo Request (Type=1).
    Header only — no TEID (T=0).  Recovery IE is included per TS 29.274 §7.1.
    """
    recovery = _ie(IE_RECOVERY, bytes([0]))
    length   = 4 + len(recovery)   # seq(3) + spare(1) + IEs
    seq_b    = struct.pack(">I", seq & 0xFFFFFF)[1:]
    hdr      = struct.pack(">BBH", 0x40, MSG_ECHO_REQ, length) + seq_b + b'\x00'
    return hdr + recovery


# ────────────────────────────────────────────────────────────────────────────
# IE validator
# ────────────────────────────────────────────────────────────────────────────

@dataclass
class ValidationIssue:
    severity:    str    # "ERROR" | "WARNING"
    ie_type:     int
    ie_name:     str
    instance:    int
    description: str

    def __str__(self) -> str:
        sev = f"[{self.severity}]"
        name = f"{self.ie_name}(inst={self.instance})"
        return f"{sev} {name}: {self.description}"


class GTPv2Validator:
    """
    Validates a raw GTPv2-C message against TS 29.274 rules:
      • Mandatory IE presence
      • Exact IE value lengths (for fixed-length IEs)
      • Instance number correctness
      • Bearer Context inner IE validation

    Usage:
        issues = GTPv2Validator.check(raw_bytes)
        for issue in issues:
            print(issue)
    """

    @staticmethod
    def check(data: bytes) -> list[ValidationIssue]:
        issues: list[ValidationIssue] = []

        if len(data) < 12:
            issues.append(ValidationIssue(
                "ERROR", 0, "Header", 0,
                f"Packet too short: {len(data)} bytes (minimum 12)"))
            return issues

        flags    = data[0]
        msg_type = data[1]
        has_teid = bool(flags & 0x08)

        if not has_teid:
            issues.append(ValidationIssue(
                "WARNING", 0, "Header", 0,
                "T flag not set — TEID absent; expected for most CSR/DSR messages"))

        pos = 12 if has_teid else 8
        seen_ie_types: set[int] = set()
        ie_instances:  list[tuple[int, int]] = []   # (type, instance)

        # Parse all top-level IEs
        while pos + 4 <= len(data):
            ie_type  = data[pos]
            ie_len   = struct.unpack_from(">H", data, pos + 1)[0]
            instance = data[pos + 3] & 0x0F
            ie_val   = data[pos + 4: pos + 4 + ie_len]
            ie_name  = IE_NAMES.get(ie_type, f"Unknown(0x{ie_type:02X})")
            pos     += 4 + ie_len

            seen_ie_types.add(ie_type)
            ie_instances.append((ie_type, instance))

            # ── Length check ──────────────────────────────────────────────
            expected_len = _IE_FIXED_LEN.get(ie_type)
            if expected_len is not None and ie_len != expected_len:
                # Bearer QoS: accept both 18-byte (legacy) and 22-byte (Rel-10+)
                if ie_type == IE_BEARER_QOS and ie_len == 18:
                    issues.append(ValidationIssue(
                        "WARNING", ie_type, ie_name, instance,
                        f"Length={ie_len} bytes (legacy 18-byte format; "
                        f"Rel-10+ expects 22)"))
                else:
                    issues.append(ValidationIssue(
                        "ERROR", ie_type, ie_name, instance,
                        f"Length={ie_len}, expected={expected_len}"))

            # ── Instance number check ─────────────────────────────────────
            expected_inst = _INSTANCE_RULES.get((ie_type, "msg"))
            if expected_inst is not None and instance != expected_inst:
                issues.append(ValidationIssue(
                    "ERROR", ie_type, ie_name, instance,
                    f"Instance={instance}, expected={expected_inst}"))

            # ── Bearer Context inner IE validation ────────────────────────
            if ie_type == IE_BEARER_CONTEXT:
                _GTPv2Validator_bearer(ie_val, instance, issues)

        # ── Mandatory IE check ─────────────────────────────────────────────
        mandatory = _MANDATORY_IES.get(msg_type, set())
        for mand_ie in mandatory:
            if mand_ie not in seen_ie_types:
                issues.append(ValidationIssue(
                    "ERROR", mand_ie,
                    IE_NAMES.get(mand_ie, f"IE-{mand_ie}"), 0,
                    "Mandatory IE missing"))

        return issues


def _GTPv2Validator_bearer(data: bytes, bearer_instance: int,
                            issues: list[ValidationIssue]) -> None:
    """Validate inner IEs of a Bearer Context grouped IE."""
    pos = 0
    seen: set[int] = set()

    while pos + 4 <= len(data):
        ie_type  = data[pos]
        ie_len   = struct.unpack_from(">H", data, pos + 1)[0]
        instance = data[pos + 3] & 0x0F
        ie_name  = IE_NAMES.get(ie_type, f"Unknown(0x{ie_type:02X})")
        pos     += 4 + ie_len
        seen.add(ie_type)

        # Length check for bearer IEs
        exp_len = _IE_FIXED_LEN.get(ie_type)
        if exp_len is not None and ie_len != exp_len:
            if ie_type == IE_BEARER_QOS and ie_len == 18:
                issues.append(ValidationIssue(
                    "WARNING", ie_type, f"Bearer/{ie_name}", instance,
                    f"Bearer QoS length={ie_len} (legacy; Rel-10+ expects 22)"))
            else:
                issues.append(ValidationIssue(
                    "ERROR", ie_type, f"Bearer/{ie_name}", instance,
                    f"Length={ie_len}, expected={exp_len}"))

        # Instance check for bearer IEs
        exp_inst = _INSTANCE_RULES.get((ie_type, "bearer"))
        if exp_inst is not None and instance != exp_inst:
            issues.append(ValidationIssue(
                "ERROR", ie_type, f"Bearer/{ie_name}", instance,
                f"Instance={instance}, expected={exp_inst}"))

    # Mandatory bearer IEs
    for mand in (IE_EBI, IE_BEARER_QOS):
        if mand not in seen:
            issues.append(ValidationIssue(
                "ERROR", mand, IE_NAMES.get(mand, f"IE-{mand}"), 0,
                f"Mandatory Bearer Context IE missing (bearer instance={bearer_instance})"))
