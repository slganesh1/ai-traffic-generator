"""
5G NAS (Non-Access Stratum) message builder.

References:
  3GPP TS 24.501 - NAS protocol for 5G System
  3GPP TS 23.003 - Numbering, addressing and identification (SUCI)
  3GPP TS 33.501 - Security architecture and procedures for 5G System

UE capability encoding: realistic multi-algorithm, S1-mode + LTE interwork.
NAS security: NULL (IA0/EA0) by default; AES-128-CMAC (IA2) if 'cryptography'
              is installed. Security context managed via NASSecurityContext.
"""

import struct
from .bcd import encode_mcc_mnc, encode_tbcd

# ── Extended Protocol Discriminators (EPD) ────────────────────────────────────
EPD_5GS_MM = 0x7E   # 5GS Mobility Management
EPD_5GS_SM = 0x2E   # 5GS Session Management

# ── 5GMM Message Types (TS 24.501 Table 9.7.1) ───────────────────────────────
MM_REGISTRATION_REQUEST      = 0x41
MM_REGISTRATION_ACCEPT       = 0x42
MM_REGISTRATION_COMPLETE     = 0x43
MM_REGISTRATION_REJECT       = 0x44
MM_DEREGISTRATION_REQUEST    = 0x45
MM_SERVICE_REQUEST           = 0x4C
MM_SERVICE_ACCEPT            = 0x4D
MM_AUTHENTICATION_REQUEST    = 0x56
MM_AUTHENTICATION_RESPONSE   = 0x57
MM_AUTHENTICATION_REJECT     = 0x58
MM_IDENTITY_REQUEST          = 0x5B
MM_IDENTITY_RESPONSE         = 0x5C
MM_SECURITY_MODE_COMMAND     = 0x5D
MM_SECURITY_MODE_COMPLETE    = 0x5E
MM_SECURITY_MODE_REJECT      = 0x5F
MM_UL_NAS_TRANSPORT          = 0x67

# ── 5GSM Message Types ────────────────────────────────────────────────────────
SM_PDU_SESSION_ESTAB_REQ     = 0xC1
SM_PDU_SESSION_ESTAB_ACC     = 0xC2

# ── 5GS Registration Types (TS 24.501 §9.11.3.7) ─────────────────────────────
REG_INITIAL    = 0x01
REG_MOBILITY   = 0x02
REG_PERIODIC   = 0x03
REG_EMERGENCY  = 0x04

# ── Mobile Identity types ─────────────────────────────────────────────────────
MOBILE_ID_SUCI   = 0x01
MOBILE_ID_GUTI   = 0x02
MOBILE_ID_IMEI   = 0x03
MOBILE_ID_IMEISV = 0x05

# ── PDU Session types ─────────────────────────────────────────────────────────
PDU_TYPE_IPV4   = 0x01
PDU_TYPE_IPV6   = 0x02
PDU_TYPE_IPV4V6 = 0x03
PDU_TYPE_UNSTR  = 0x04


# ── SUCI encoding (TS 24.501 §9.11.3.4) ──────────────────────────────────────

def _suci_null_scheme(imsi: str, mcc: str = "001", mnc: str = "01") -> bytes:
    """
    SUCI — null-scheme (no home-network public-key concealment).

    Structure:
      Byte 0     : SUPI-format(bits8-5)=0000 | type-of-identity(bits4-1)=0001 = 0x01
      Bytes 1-3  : MCC + MNC (3GPP BCD)
      Bytes 4-5  : Routing Indicator = 0x00 0xF0
      Byte 6     : Protection Scheme = 0x00 (null)
      Byte 7     : Home Network Public Key ID = 0x00
      Bytes 8+   : Scheme Output = MSIN in TBCD
    """
    mcc_mnc_len = 3 + len(mnc)
    msin        = imsi[mcc_mnc_len:]
    return (bytes([0x01]) +
            encode_mcc_mnc(mcc, mnc) +
            bytes([0x00, 0xF0]) +    # Routing Indicator = 0
            bytes([0x00, 0x00]) +    # null scheme + key-id 0
            encode_tbcd(msin))


def _mobile_id_ie(suci_or_guti: bytes) -> bytes:
    """5GS Mobile Identity IE value: 2-byte length (LV-E) + identity bytes."""
    return struct.pack(">H", len(suci_or_guti)) + suci_or_guti


def _encode_imeisv_id(imeisv: str) -> bytes:
    """
    Encode IMEISV as a 5GS mobile identity value (TS 24.501 §9.11.3.4).

    Byte 0   : spare(0000) | type-of-identity(0101=IMEISV) = 0x05
    Bytes 1-8: IMEISV digits as TBCD (16 digits → 8 bytes)
    Total    : 9 bytes
    """
    imeisv = imeisv[:16].zfill(16)
    return bytes([0x05]) + encode_tbcd(imeisv)


# ── UE Capability helpers ─────────────────────────────────────────────────────

def _gmm_capability_ie() -> bytes:
    """
    5GMM Capability IE (IEI=0x10, LV format).
    Per TS 24.501 §9.11.3.1 — 3 value bytes for a typical 5G NR smartphone.

    Byte 1 (mandatory, octet 3):
      bit8=SGC(0)  bit7=HC-CP-CIoT(0)  bit6=N3data(0)  bit5=CP-CIoT(0)
      bit4=RestrictEC(0)  bit3=LPP(1)  bit2=HO-Attach(1)  bit1=S1-mode(1)
      → 0x07

    Byte 2 (optional, octet 4):
      bit8=RACS(1)  bit7=NSSAI-Incl-Order(0)  bit6=5G-UP-CIoT(0)  bit5=5G-LCS(1)
      bit4=NAS-Release-Ind(0)  bit3=V2XCNPC5(0)  bit2=V2XCEPC5(0)  bit1=V2X(0)
      → 0x90

    Byte 3 (optional, octet 5):
      bit8=Multiple-USIM(0)  ... reserved → 0x00
    """
    value = bytes([0x07, 0x90, 0x00])
    return bytes([0x10, len(value)]) + value


def _ue_security_capability_ie() -> bytes:
    """
    UE Security Capability IE (IEI=0x2E, LV format).
    Per TS 24.501 §9.11.3.54.

    6-byte value (4 mandatory + 2 for EPS interworking):
      Byte 1 (5G-EA): EA0(null) + EA1(SNOW3G) + EA2(AES) + EA3(ZUC) = 0xF0
      Byte 2 (5G-IA): IA0(null) + IA1(SNOW3G) + IA2(AES-CMAC) + IA3(ZUC) = 0xF0
      Byte 3 (EEA):   EEA0 + EEA1 + EEA2 + EEA3 = 0xF0  (EPS ciphering)
      Byte 4 (EIA):   EIA0 + EIA1 + EIA2 + EIA3 = 0xF0  (EPS integrity)
      Byte 5 (misc):  UIA1(1) | UIA2(1) | 0s = 0x60      (UMTS)
      Byte 6 (misc):  UEA1(1) | UEA2(1) | 0s = 0x60      (UMTS cipher)

    Bitmap (per-byte): bit8=alg0, bit7=alg1, bit6=alg2, bit5=alg3; bits4-1 spare
    """
    value = bytes([
        0xF0,   # 5G-EA: EA0+EA1+EA2+EA3
        0xF0,   # 5G-IA: IA0+IA1+IA2+IA3
        0xF0,   # EEA:   EEA0+EEA1+EEA2+EEA3
        0xF0,   # EIA:   EIA0+EIA1+EIA2+EIA3
        0x60,   # UMTS UIA: UIA1+UIA2
        0x60,   # UMTS UEA: UEA1+UEA2
    ])
    return bytes([0x2E, len(value)]) + value


def _ue_status_ie(n1_mode: bool = False, s1_mode: bool = False) -> bytes:
    """
    UE Status IE (IEI=0x2D, TV format, 1 value byte).
    Per TS 24.501 §9.11.3.56.
      bit2: EMM-REGISTERED (registered on LTE / S1 mode)
      bit1: N1-MODE-REG-STATUS (registered on 5G)
    Send 0x00 for initial registration (UE not yet registered anywhere).
    """
    val = ((1 if n1_mode else 0) << 1) | (1 if s1_mode else 0)
    return bytes([0x2D, 0x01, val])


def _s1_ue_network_cap_ie() -> bytes:
    """
    S1 UE Network Capability IE (IEI=0x17, LV format).
    Per TS 24.501 §9.11.3.48 → TS 24.301 §9.9.3.34.
    Included when UE supports S1 mode (EPC interworking).

    Byte 1 (EEA): EEA0 + EEA1 + EEA2 + EEA3 = 0xF0
    Byte 2 (EIA): EIA0 + EIA1 + EIA2 + EIA3 = 0xF0
    Byte 3+:      additional LTE capabilities (zeros = no extras)
    """
    value = bytes([0xF0, 0xF0, 0x00, 0x00])
    return bytes([0x17, len(value)]) + value


# ── Registration Request ──────────────────────────────────────────────────────

def registration_request(
    imsi:     str = "001010000000001",
    mcc:      str = "001",
    mnc:      str = "01",
    reg_type: int = REG_INITIAL,
) -> bytes:
    """
    5G NAS Registration Request (TS 24.501 §8.2.6, Table 8.2.6.1-1).

    Plain NAS header (security header type = 0x00 = plain, before security
    context is established).

    Mandatory IEs (in order):
      1. 5GS Registration Type + ngKSI   (1 byte combined)
      2. 5GS Mobile Identity             (SUCI, null-scheme)

    Optional but commonly expected:
      3. 5GMM Capability        (IEI=0x10)  — 3 bytes of NR + LTE capability flags
      4. UE Security Capability (IEI=0x2E)  — EA0–EA3, IA0–IA3, EEA, EIA, UMTS
      5. UE Status              (IEI=0x2D)  — N1/S1 registration state
      6. S1 UE Network Capab.   (IEI=0x17)  — EPS ciphering + integrity support
    """
    # Byte: ngKSI(bits8-5) | 5GS-reg-type(bits4-1)
    # ngKSI=0x7 = "no key, no context" for initial registration
    reg_type_byte = (0x7 << 4) | (reg_type & 0x0F)

    suci         = _suci_null_scheme(imsi, mcc, mnc)
    mobile_id_ie = _mobile_id_ie(suci)

    body = (bytes([reg_type_byte]) +
            mobile_id_ie +
            _gmm_capability_ie() +
            _ue_security_capability_ie() +
            _ue_status_ie() +
            _s1_ue_network_cap_ie())

    # Plain NAS header: EPD | Security Header Type | Message Type
    hdr = bytes([EPD_5GS_MM, 0x00, MM_REGISTRATION_REQUEST])
    return hdr + body


# ── Authentication Response ───────────────────────────────────────────────────

def authentication_response(res_star: bytes = b'\x00' * 16) -> bytes:
    """
    5G NAS Authentication Response (TS 24.501 §8.2.2, Table 8.2.2.1-1).

    Sent after Authentication Request. In test/null-scheme mode, res_star
    is all zeros (no real USIM computation). An AMF in test mode typically
    accepts any RES*.

    Body: Authentication Response Parameter (mandatory, LV):
      Byte 0    : length of RES* = 16
      Bytes 1-16: RES* value
    """
    res_star = res_star[:16].ljust(16, b'\x00')
    body = bytes([len(res_star)]) + res_star
    hdr  = bytes([EPD_5GS_MM, 0x00, MM_AUTHENTICATION_RESPONSE])
    return hdr + body


# ── Security Mode Complete ────────────────────────────────────────────────────

def security_mode_complete(imeisv: str = "3569900000000001") -> bytes:
    """
    5G NAS Security Mode Complete (TS 24.501 §8.2.26, Table 8.2.26.1-1).

    Plain inner message — caller MUST wrap with protect_nas(new_security_context=True)
    to produce the integrity-protected form with SHT=0x03.

    Optional IE:
      IMEISV (IEI=0x77, TLV-E format: IEI + 2-byte length + value)
      Encoded as 5GS mobile identity type IMEISV (type=5).
    """
    imeisv_val = _encode_imeisv_id(imeisv)                        # 9 bytes
    imeisv_ie  = bytes([0x77]) + struct.pack(">H", len(imeisv_val)) + imeisv_val

    body = imeisv_ie
    hdr  = bytes([EPD_5GS_MM, 0x00, MM_SECURITY_MODE_COMPLETE])
    return hdr + body


# ── Identity Response ─────────────────────────────────────────────────────────

def identity_response(
    id_type: int = MOBILE_ID_IMEISV,
    imsi:    str = "001010000000001",
    mcc:     str = "001",
    mnc:     str = "01",
    imeisv:  str = "3569900000000001",
) -> bytes:
    """
    5G NAS Identity Response (TS 24.501 §8.2.13, Table 8.2.13.1-1).

    Responds to Identity Request by sending either SUCI or IMEISV.
    Body: 5GS Mobile Identity (LV-E): 2-byte length + identity
    """
    if id_type == MOBILE_ID_IMEISV:
        identity = _encode_imeisv_id(imeisv)
    else:
        identity = _suci_null_scheme(imsi, mcc, mnc)    # default: SUCI

    mobile_id_ie = _mobile_id_ie(identity)
    hdr  = bytes([EPD_5GS_MM, 0x00, MM_IDENTITY_RESPONSE])
    return hdr + mobile_id_ie


# ── PDU Session Establishment Request (wrapped in UL NAS Transport) ───────────

def pdu_session_establishment_request(
    pdu_session_id: int = 1,
    apn:            str = "internet",
    pdu_type:       int = PDU_TYPE_IPV4,
    ssc_mode:       int = 1,
) -> bytes:
    """
    5GS PDU Session Establishment Request (TS 24.501 §8.3.1),
    wrapped in UL NAS Transport (§8.2.20).

    SM Message inner IEs:
      - PDU session type (TV, nibble IEI=0x9)
      - SSC mode         (TV, nibble IEI=0xA)
      - DNN / APN        (TLV, IEI=0x25) — if provided
      - Integrity protection max data rate (mandatory, LV) — 2 bytes
    """
    from .bcd import encode_apn

    # Mandatory: Integrity protection max data rate (IEI none, LV)
    # Per Table 8.3.1.1-1: byte 0 = max rate UL, byte 1 = max rate DL
    # 0xFF = full data rate
    int_prot_ie = bytes([0x02, 0xFF, 0xFF])   # length=2, UL=full, DL=full

    # PDU session type: nibble IEI=0x9 | pdu_type nibble
    pdu_type_ie = bytes([(0x9 << 4) | (pdu_type & 0x0F)])

    # SSC mode: nibble IEI=0xA | ssc_mode nibble
    ssc_mode_ie = bytes([(0xA << 4) | (ssc_mode & 0x0F)])

    sm_msg = bytes([
        EPD_5GS_SM,
        pdu_session_id & 0xFF,
        0x01,                       # PTI = 1
        SM_PDU_SESSION_ESTAB_REQ,
    ]) + int_prot_ie + pdu_type_ie + ssc_mode_ie

    if apn:
        apn_enc  = encode_apn(apn)
        sm_msg  += bytes([0x25, len(apn_enc)]) + apn_enc

    # UL NAS Transport outer wrapper
    pct              = bytes([(0x1 << 4) | 0x0])          # Payload Container Type = N1 SM
    payload_container = struct.pack(">H", len(sm_msg)) + sm_msg
    psi_ie           = bytes([0x12, pdu_session_id & 0xFF])
    req_type_ie      = bytes([(0x8 << 4) | 0x1])          # Request type: initial

    body = pct + payload_container + psi_ie + req_type_ie
    hdr  = bytes([EPD_5GS_MM, 0x00, MM_UL_NAS_TRANSPORT])
    return hdr + body


# ── Service Request ───────────────────────────────────────────────────────────

def service_request(
    imsi: str = "001010000000001",
    mcc:  str = "001",
    mnc:  str = "01",
) -> bytes:
    """
    5G NAS Service Request (TS 24.501 §8.2.16).
    Used after Registration to re-establish user-plane.
    """
    service_type_ngksi = bytes([(0x7 << 4) | 0x0])   # service_type=0, ngKSI=7
    suci         = _suci_null_scheme(imsi, mcc, mnc)
    mobile_id_ie = _mobile_id_ie(suci)
    body = service_type_ngksi + mobile_id_ie
    hdr  = bytes([EPD_5GS_MM, 0x00, MM_SERVICE_REQUEST])
    return hdr + body
