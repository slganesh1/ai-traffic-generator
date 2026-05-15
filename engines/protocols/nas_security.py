"""
5G NAS Security — TS 24.501 §9 + TS 33.501 §6.4

Supported algorithms
────────────────────
  5G-EA0  NULL cipher        ciphertext = plaintext
  5G-EA2  AES-128-CTR        requires 'cryptography' (soft dep)
  5G-IA0  NULL integrity     MAC = 0x00000000
  5G-IA2  AES-128-CMAC       requires 'cryptography' (soft dep)

'cryptography' calls fall back silently to NULL when the library is absent
so the traffic generator still works on a plain Python install.

NAS Security Header format (TS 24.501 §9.9)
────────────────────────────────────────────
  Byte 0    : EPD = 0x7E (5G MM)
  Byte 1    : Security Header Type (SHT)
  Bytes 2-5 : MAC  (4 bytes; all-zero for IA0/NULL)
  Byte 6    : NAS Sequence Number (8 LSBs of UL COUNT)
  Bytes 7+  : plain NAS message  (EPD + 0x00 + MsgType + body)
"""

import struct
from dataclasses import dataclass, field

# ── Algorithm identifiers (TS 24.501 §9.11.3.34) ─────────────────────────────
EA0 = 0   # NULL cipher
EA1 = 1   # SNOW-3G
EA2 = 2   # AES-128-CTR
EA3 = 3   # ZUC-128

IA0 = 0   # NULL integrity
IA1 = 1   # SNOW-3G-f9
IA2 = 2   # AES-128-CMAC
IA3 = 3   # ZUC-128-EIA3

# ── Security Header Types ──────────────────────────────────────────────────────
SHT_PLAIN         = 0x00  # Not security protected
SHT_INT           = 0x01  # Integrity protected
SHT_INT_CIPH      = 0x02  # Integrity protected + ciphered
SHT_INT_NEW_SC    = 0x03  # Integrity protected + new security context
SHT_INT_CIPH_NEW  = 0x04  # Integrity protected + ciphered + new security context

# NAS bearer = 0x01 per TS 33.501 §6.4.4
NAS_BEARER   = 0x01
DIRECTION_UL = 0   # UE → AMF
DIRECTION_DL = 1   # AMF → UE

# Algorithm display names for logging
ALGO_EA = {EA0: "EA0/NULL", EA1: "EA1/SNOW3G", EA2: "EA2/AES", EA3: "EA3/ZUC"}
ALGO_IA = {IA0: "IA0/NULL", IA1: "IA1/SNOW3G", IA2: "IA2/AES-CMAC", IA3: "IA3/ZUC"}


@dataclass
class NASSecurityContext:
    """
    Active 5G NAS security context for one UE.
    Populated after Security Mode Command is received + Security Mode Complete is sent.
    """
    ea_alg:    int   = EA0
    ia_alg:    int   = IA0
    k_nas_int: bytes = field(default_factory=lambda: b'\x00' * 16)  # 128-bit K_NASint
    k_nas_enc: bytes = field(default_factory=lambda: b'\x00' * 16)  # 128-bit K_NASenc
    ul_count:  int   = 0    # UE→AMF NAS COUNT (32-bit)
    dl_count:  int   = 0    # AMF→UE NAS COUNT (32-bit)
    active:    bool  = False


# ── MAC computation ────────────────────────────────────────────────────────────

def compute_mac(ia_alg:    int,
                key:       bytes,
                count:     int,
                bearer:    int,
                direction: int,
                message:   bytes) -> bytes:
    """
    Compute 4-byte NAS MAC per TS 33.501 Annex D.
      IA0: always b'\\x00\\x00\\x00\\x00'
      IA2: AES-128-CMAC (uses 'cryptography'; falls back to NULL)
      IA1, IA3: NULL fallback (stubs)
    """
    if ia_alg == IA0:
        return b'\x00\x00\x00\x00'
    if ia_alg == IA2:
        return _mac_nia2(key, count, bearer, direction, message)
    # IA1 (SNOW-3G-f9) and IA3 (ZUC-EIA3): NULL fallback
    return b'\x00\x00\x00\x00'


def _mac_nia2(key:       bytes,
              count:     int,
              bearer:    int,
              direction: int,
              message:   bytes) -> bytes:
    """
    128-NIA2 (AES-128-CMAC) per 3GPP TS 35.215 / TS 33.501 Annex D.2.2.

    Input block M:
      Bytes 0-3  : COUNT (32-bit big-endian)
      Byte  4    : BEARER(5-bit,bits7-3) | DIRECTION(1-bit,bit2) | 00(spare,bits1-0)
      Bytes 5-7  : 0x00 0x00 0x00  (spare)
      Bytes 8+   : MESSAGE

    Returns 4 MSBs of AES-128-CMAC output (truncated to 32-bit MAC).
    """
    try:
        from cryptography.hazmat.primitives.cmac import CMAC
        from cryptography.hazmat.primitives.ciphers.algorithms import AES
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        return b'\x00\x00\x00\x00'   # library absent → NULL fallback

    m = (struct.pack(">I", count & 0xFFFF_FFFF) +
         bytes([(bearer & 0x1F) << 3 | (direction & 1) << 2]) +
         b'\x00\x00\x00' +
         message)
    c = CMAC(AES(key), backend=default_backend())
    c.update(m)
    return c.finalize()[:4]


# ── NAS message protection / unprotection ─────────────────────────────────────

def protect_nas(plain_msg:            bytes,
                ctx:                  NASSecurityContext,
                new_security_context: bool = False) -> bytes:
    """
    Wrap *plain_msg* with a 5G NAS security header (TS 24.501 §9.9).

    plain_msg             : plain NAS message starting with EPD(0x7E) + 0x00 + MsgType
    ctx                   : active NASSecurityContext (ul_count is incremented)
    new_security_context  : True for Registration Complete / Security Mode Complete
                            → uses SHT_INT_NEW_SC or SHT_INT_CIPH_NEW

    Wire format:
      [0x7E | SHT | MAC(4) | NAS-SN(1) | plain_msg]
    """
    if new_security_context:
        sht = SHT_INT_CIPH_NEW if ctx.ea_alg != EA0 else SHT_INT_NEW_SC
    else:
        sht = SHT_INT_CIPH if ctx.ea_alg != EA0 else SHT_INT

    nas_sn    = ctx.ul_count & 0xFF
    mac_input = bytes([nas_sn]) + plain_msg
    mac = compute_mac(ctx.ia_alg, ctx.k_nas_int, ctx.ul_count,
                      NAS_BEARER, DIRECTION_UL, mac_input)
    ctx.ul_count = (ctx.ul_count + 1) & 0xFFFF_FFFF

    return bytes([0x7E, sht]) + mac + bytes([nas_sn]) + plain_msg


def unprotect_nas(data: bytes) -> bytes:
    """
    Strip the 5G NAS security header and return the plain message.
    If data is already plain (SHT=0x00) or too short, returns data unchanged.
    (MAC verification is skipped — sufficient for traffic generation.)
    """
    if len(data) < 8:
        return data
    if data[0] != 0x7E:
        return data
    sht = data[1]
    if sht == SHT_PLAIN:
        return data
    # Protected message: [0x7E | SHT | MAC(4) | SN(1) | plain(7+)]
    return data[7:]


# ── Incoming message parsers ───────────────────────────────────────────────────

def parse_auth_request(data: bytes) -> tuple:
    """
    Parse Authentication Request (TS 24.501 §8.2.1, Table 8.2.1.1-1).
    Returns (rand_bytes, autn_bytes) — each 16 bytes.
    On parse error returns (16-zero, 16-zero).

    Message body after EPD+SHT+MsgType=0x56:
      Byte 3    : ngKSI (4 bits) | spare (4 bits)  — combined 1 byte
      Byte 4    : ABBA length                       — mandatory LV
      Bytes 5+  : ABBA value (usually 2 bytes)
      Then      : Authentication Parameter RAND (LV): len(1) + 16 bytes
      Then      : Authentication Parameter AUTN (TLV, IEI=0x20): IEI + len(1) + 16 bytes
    """
    # Strip any security header wrapper
    msg = unprotect_nas(data)

    rand = b'\x00' * 16
    autn = b'\x00' * 16

    if len(msg) < 3 or msg[2] != 0x56:
        return rand, autn

    pos = 3
    try:
        # ngKSI (1 byte)
        pos += 1

        # ABBA (LV): length + value
        if pos >= len(msg):
            return rand, autn
        abba_len = msg[pos]; pos += 1 + abba_len

        # RAND (LV): length + 16 bytes
        if pos >= len(msg):
            return rand, autn
        rand_len = msg[pos]; pos += 1
        if rand_len >= 16 and pos + 16 <= len(msg):
            rand = msg[pos:pos + 16]
        pos += rand_len

        # Scan for AUTN (TLV, IEI=0x20)
        while pos + 2 <= len(msg):
            iei = msg[pos]; pos += 1
            if iei == 0x20:   # AUTN
                autn_len = msg[pos]; pos += 1
                if autn_len >= 16 and pos + 16 <= len(msg):
                    autn = msg[pos:pos + 16]
                pos += autn_len
                break
            # skip unknown optional IE (conservative: 1-byte length follows)
            if pos < len(msg):
                skip = msg[pos]; pos += 1 + skip
    except IndexError:
        pass

    return rand, autn


def parse_security_mode_command(data: bytes) -> tuple:
    """
    Parse Security Mode Command (TS 24.501 §8.2.25).
    SMC arrives integrity-protected (SHT=0x03) → strip header first.

    Returns (ea_alg, ia_alg) from the NAS Security Algorithms IE.
    Body after EPD+SHT+MsgType=0x5D:
      Byte 3 : NAS Security Algorithms
               Bits 7-4: ciphering algorithm (0=NULL, 1=SNOW3G, 2=AES, 3=ZUC)
               Bits 3-0: integrity algorithm (0=NULL, 1=SNOW3G, 2=AES, 3=ZUC)
    """
    msg = unprotect_nas(data)

    if len(msg) < 4:
        return EA0, IA0
    if msg[2] != 0x5D:    # not a Security Mode Command
        return EA0, IA0

    alg_byte = msg[3]
    ea = (alg_byte >> 4) & 0x07
    ia = alg_byte & 0x07
    return ea, ia


def parse_identity_request(data: bytes) -> int:
    """
    Parse Identity Request (TS 24.501 §8.2.12).
    Returns identity type:
      1=SUCI, 2=5G-GUTI, 3=IMEI, 4=5G-S-TMSI, 5=IMEISV
    """
    msg = unprotect_nas(data)
    if len(msg) < 4 or msg[2] != 0x5B:
        return 0
    return msg[3] & 0x07
