"""
TLS Record Layer — wire-level encoder / decoder

Implements the TLS record protocol (RFC 5246 / RFC 8446) at the byte level,
enabling exact ClientHello construction for JA3 fingerprint mimicry.

Handles:
  Encoding
  ─────────
  TLS record framing               (RFC 5246 §6.2)
  ClientHello construction         (TLS 1.2 and 1.3)
  All standard extensions          (SNI, ALPN, key_share, supported_versions …)
  GREASE injection                 (RFC 8701 — Chrome / Edge pattern)

  Decoding
  ─────────
  Server record stream parser
  ServerHello field extraction     (version, cipher, extensions)
  Certificate chain parser         (DER → field dict, no external deps)
  X.509 minimal field extraction   (CN, SAN, validity, issuer, serial)
  JA3S computation from ServerHello

Intentionally NO crypto
───────────────────────
  We craft and send the ClientHello and read up to the Certificate message.
  We do NOT compute key material, MAC, or Finished — no handshake crypto is
  needed to generate realistic TLS traffic or to extract server certificate
  information.  For a full crypto handshake, the state machine can fall back
  to Python's ssl module (see tls_sm.py).
"""

from __future__ import annotations

import hashlib
import os
import random
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


# ══════════════════════════════════════════════════════════════════════════════
# Protocol constants
# ══════════════════════════════════════════════════════════════════════════════

# TLS protocol version values
TLS_10 = 0x0301
TLS_11 = 0x0302
TLS_12 = 0x0303
TLS_13 = 0x0304

# TLS record content types
CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT              = 21
CT_HANDSHAKE          = 22
CT_APPLICATION_DATA   = 23

# Handshake message types
HT_CLIENT_HELLO         = 1
HT_SERVER_HELLO         = 2
HT_HELLO_VERIFY_REQUEST = 3
HT_NEW_SESSION_TICKET   = 4
HT_ENCRYPTED_EXTENSIONS = 8
HT_CERTIFICATE          = 11
HT_SERVER_KEY_EXCHANGE  = 12
HT_CERTIFICATE_REQUEST  = 13
HT_SERVER_HELLO_DONE    = 14
HT_CERTIFICATE_VERIFY   = 15
HT_CLIENT_KEY_EXCHANGE  = 16
HT_FINISHED             = 20

_HT_NAME = {
    1: "ClientHello", 2: "ServerHello", 8: "EncryptedExtensions",
    11: "Certificate", 12: "ServerKeyExchange", 13: "CertificateRequest",
    14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange",
    20: "Finished",
}

# Extension type codes (IANA TLS Extension registry)
EXT_SNI                   = 0x0000
EXT_MAX_FRAGMENT_LENGTH   = 0x0001
EXT_STATUS_REQUEST        = 0x0005
EXT_SUPPORTED_GROUPS      = 0x000A
EXT_EC_POINT_FORMATS      = 0x000B
EXT_SIGNATURE_ALGORITHMS  = 0x000D
EXT_ALPN                  = 0x0010
EXT_SCT                   = 0x0012
EXT_EXTENDED_MASTER_SECRET= 0x0017
EXT_SESSION_TICKET        = 0x0023
EXT_SUPPORTED_VERSIONS    = 0x002B
EXT_COMPRESS_CERTIFICATE  = 0x001B
EXT_PSK_KEY_EXCHANGE_MODES= 0x002D
EXT_KEY_SHARE             = 0x0033
EXT_RENEGOTIATION_INFO    = 0xFF01
EXT_APPLICATION_SETTINGS  = 0x4469   # ALPS — Chrome/Edge

# Named groups (RFC 7919, RFC 8422)
GROUP_X25519    = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_SECP521R1 = 0x0019
GROUP_X448      = 0x001E
GROUP_FFDHE2048 = 0x0100
GROUP_FFDHE3072 = 0x0101

# Signature algorithm IDs (RFC 8446 §4.2.3)
SIG_RSA_PKCS1_SHA256       = 0x0401
SIG_RSA_PKCS1_SHA384       = 0x0501
SIG_RSA_PKCS1_SHA512       = 0x0601
SIG_ECDSA_SECP256R1_SHA256 = 0x0403
SIG_ECDSA_SECP384R1_SHA384 = 0x0503
SIG_ECDSA_SECP521R1_SHA512 = 0x0603
SIG_RSA_PSS_RSAE_SHA256    = 0x0804
SIG_RSA_PSS_RSAE_SHA384    = 0x0805
SIG_RSA_PSS_RSAE_SHA512    = 0x0806
SIG_ED25519                = 0x0807
SIG_ED448                  = 0x0808
SIG_RSA_PSS_PSS_SHA256     = 0x0809
SIG_RSA_PKCS1_SHA1         = 0x0201
SIG_ECDSA_SHA1             = 0x0203

# GREASE values (RFC 8701 §3.1)
GREASE_VALUES = frozenset({
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A,
    0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
})

# Named cipher suites (for logging)
CIPHER_NAMES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA",
    0xC014: "ECDHE-RSA-AES256-SHA",
    0x009C: "RSA-AES128-GCM-SHA256",
    0x009D: "RSA-AES256-GCM-SHA384",
    0x002F: "AES128-SHA",
    0x0035: "AES256-SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC023: "ECDHE-ECDSA-AES128-SHA256",
    0xC024: "ECDHE-ECDSA-AES256-SHA384",
    0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC028: "ECDHE-RSA-AES256-SHA384",
    0x009E: "DHE-RSA-AES128-GCM-SHA256",
    0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}


# ══════════════════════════════════════════════════════════════════════════════
# Primitive encoders
# ══════════════════════════════════════════════════════════════════════════════

def _u8(v: int) -> bytes:
    return struct.pack("B", v & 0xFF)

def _u16(v: int) -> bytes:
    return struct.pack("!H", v & 0xFFFF)

def _u24(v: int) -> bytes:
    return struct.pack("!I", v & 0xFFFFFF)[1:]  # drop leading zero byte

def _u32(v: int) -> bytes:
    return struct.pack("!I", v & 0xFFFFFFFF)

def _lp8(data: bytes) -> bytes:
    return _u8(len(data)) + data

def _lp16(data: bytes) -> bytes:
    return _u16(len(data)) + data

def _make_ext(ext_type: int, data: bytes) -> bytes:
    """TLS extension: type(2) + length(2) + data."""
    return _u16(ext_type) + _lp16(data)


def _pick_grease() -> int:
    """Return a random GREASE value for insertion (RFC 8701)."""
    return random.choice(sorted(GREASE_VALUES))


# ══════════════════════════════════════════════════════════════════════════════
# Extension builders
# ══════════════════════════════════════════════════════════════════════════════

def ext_sni(hostname: str) -> bytes:
    """Server Name Indication (RFC 6066 §3)."""
    name = hostname.encode("ascii")
    entry = _u8(0) + _lp16(name)          # name_type=host_name(0)
    return _make_ext(EXT_SNI, _lp16(entry))


def ext_supported_groups(groups: list[int]) -> bytes:
    """Supported elliptic curves / named groups (RFC 8422)."""
    return _make_ext(
        EXT_SUPPORTED_GROUPS,
        _lp16(b"".join(_u16(g) for g in groups))
    )


def ext_ec_point_formats(formats: list[int] = None) -> bytes:
    """EC point formats (RFC 8422 §5.1.2) — usually just uncompressed(0)."""
    if formats is None:
        formats = [0]
    return _make_ext(EXT_EC_POINT_FORMATS, _lp8(bytes(formats)))


def ext_signature_algorithms(algs: list[int]) -> bytes:
    """Signature algorithms (RFC 8446 §4.2.3)."""
    return _make_ext(
        EXT_SIGNATURE_ALGORITHMS,
        _lp16(b"".join(_u16(a) for a in algs))
    )


def ext_alpn(protocols: list[str]) -> bytes:
    """Application-Layer Protocol Negotiation (RFC 7301)."""
    entries = b"".join(_lp8(p.encode()) for p in protocols)
    return _make_ext(EXT_ALPN, _lp16(entries))


def ext_status_request() -> bytes:
    """OCSP status request (RFC 6066 §8). status_type=ocsp(1), empty lists."""
    return _make_ext(EXT_STATUS_REQUEST, _u8(1) + _u16(0) + _u16(0))


def ext_extended_master_secret() -> bytes:
    """Extended master secret (RFC 7627) — empty data."""
    return _make_ext(EXT_EXTENDED_MASTER_SECRET, b"")


def ext_session_ticket() -> bytes:
    """Session ticket (RFC 5077) — empty = request a new ticket."""
    return _make_ext(EXT_SESSION_TICKET, b"")


def ext_renegotiation_info() -> bytes:
    """Renegotiation info (RFC 5746) — initial: empty renegotiated_connection."""
    return _make_ext(EXT_RENEGOTIATION_INFO, _u8(0))


def ext_sct() -> bytes:
    """Signed Certificate Timestamp (RFC 6962) — empty = request SCTs."""
    return _make_ext(EXT_SCT, b"")


def ext_supported_versions(versions: list[int], client: bool = True) -> bytes:
    """Supported TLS versions (RFC 8446 §4.2.1)."""
    body = b"".join(_u16(v) for v in versions)
    if client:
        return _make_ext(EXT_SUPPORTED_VERSIONS, _lp8(body))
    return _make_ext(EXT_SUPPORTED_VERSIONS, _u16(versions[0]))   # server: single value


def ext_key_share(groups: list[int]) -> bytes:
    """
    Key share (RFC 8446 §4.2.8).
    Generates synthetic (random) key material — not cryptographically valid,
    but byte-structurally correct for fingerprint matching.
    """
    shares = bytearray()
    for g in groups:
        if g == GROUP_X25519:
            key = os.urandom(32)
        elif g in (GROUP_SECP256R1,):
            key = b"\x04" + os.urandom(64)   # uncompressed EC point
        elif g == GROUP_SECP384R1:
            key = b"\x04" + os.urandom(96)
        elif g == GROUP_SECP521R1:
            key = b"\x04" + os.urandom(132)
        else:
            key = os.urandom(32)              # generic fallback
        shares += _u16(g) + _lp16(key)
    return _make_ext(EXT_KEY_SHARE, _lp16(bytes(shares)))


def ext_psk_key_exchange_modes(modes: list[int] = None) -> bytes:
    """PSK key exchange modes (RFC 8446 §4.2.9): 0=psk_ke, 1=psk_dhe_ke."""
    if modes is None:
        modes = [1]
    return _make_ext(EXT_PSK_KEY_EXCHANGE_MODES, _lp8(bytes(modes)))


def ext_compress_certificate(algos: list[int] = None) -> bytes:
    """Certificate compression (RFC 8879): 1=zlib, 2=brotli."""
    if algos is None:
        algos = [2]   # brotli only (Chrome default)
    return _make_ext(EXT_COMPRESS_CERTIFICATE, _lp8(b"".join(_u16(a) for a in algos)))


def ext_application_settings(protocols: list[str] = None) -> bytes:
    """ALPS / Application Settings (draft-vvv-tls-alps) — Chrome specific."""
    if protocols is None:
        protocols = ["h2"]
    entries = b"".join(_lp16(p.encode()) for p in protocols)
    return _make_ext(EXT_APPLICATION_SETTINGS, _lp16(entries))


def ext_grease(ext_type: int = None) -> bytes:
    """A GREASE extension (RFC 8701 §3.1) with 1 zero byte of data."""
    if ext_type is None:
        ext_type = _pick_grease()
    return _make_ext(ext_type, _u8(0))


# ══════════════════════════════════════════════════════════════════════════════
# ClientHello builder
# ══════════════════════════════════════════════════════════════════════════════

def build_client_hello(
    cipher_suites:    list[int],
    extensions:       list[bytes],
    hostname:         str        = "",
    tls_version:      int        = TLS_12,
    session_id:       bytes      = b"",
    client_random:    bytes      = None,
    include_scsv:     bool       = True,
) -> tuple[bytes, bytes]:
    """
    Assemble a complete TLS ClientHello record.

    Parameters
    ──────────
    cipher_suites    : list of uint16 cipher IDs (in desired wire order)
    extensions       : list of pre-built extension blobs (in desired wire order)
    hostname         : server hostname for SNI (omit extension separately if empty)
    tls_version      : legacy version field (always TLS_12 per RFC 8446)
    session_id       : 0–32 bytes of session ID (empty = no resumption)
    client_random    : 32 random bytes; generated if None
    include_scsv     : append TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00FF)

    Returns
    ──────
    (record_bytes, client_random)
    """
    if client_random is None:
        client_random = os.urandom(32)

    assert len(client_random) == 32

    # Cipher suite list
    cs_wire = b"".join(_u16(c) for c in cipher_suites)
    if include_scsv:
        cs_wire += _u16(0x00FF)   # SCSV sentinel

    # Session ID (0 or up to 32 bytes)
    sid = (session_id or b"")[:32]

    # Concatenate all extensions
    ext_block = b"".join(extensions)

    # ClientHello body
    body = (
        _u16(TLS_12)                   +   # legacy_version = TLS 1.2
        client_random                   +   # 32 bytes
        _lp8(sid)                       +   # session_id
        _lp16(cs_wire)                  +   # cipher_suites
        _u8(1) + _u8(0)                +   # compression_methods = [null]
        _lp16(ext_block)                    # extensions
    )

    # Handshake header: type(1) + length(3)
    handshake = _u8(HT_CLIENT_HELLO) + _u24(len(body)) + body

    # TLS record: content_type(1) + legacy_record_version(2) + length(2)
    # Note: TLS 1.3 still uses 0x0301 here (RFC 8446 §5.1)
    record = _u8(CT_HANDSHAKE) + _u16(TLS_10) + _lp16(handshake)

    return record, client_random


# ══════════════════════════════════════════════════════════════════════════════
# Server record stream parser
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class TLSRecord:
    content_type: int
    version:      int
    data:         bytes

    @property
    def is_handshake(self) -> bool:
        return self.content_type == CT_HANDSHAKE

    @property
    def is_alert(self) -> bool:
        return self.content_type == CT_ALERT

    @property
    def is_change_cipher_spec(self) -> bool:
        return self.content_type == CT_CHANGE_CIPHER_SPEC


def parse_records(raw: bytes) -> tuple[list[TLSRecord], bytes]:
    """
    Parse as many complete TLS records as possible from raw bytes.
    Returns (records, leftover_bytes).
    """
    records: list[TLSRecord] = []
    pos = 0
    while pos + 5 <= len(raw):
        ct     = raw[pos]
        ver    = struct.unpack_from("!H", raw, pos + 1)[0]
        length = struct.unpack_from("!H", raw, pos + 3)[0]
        if pos + 5 + length > len(raw):
            break   # incomplete record
        data = raw[pos + 5: pos + 5 + length]
        records.append(TLSRecord(ct, ver, data))
        pos += 5 + length
    return records, raw[pos:]


@dataclass
class HandshakeMessage:
    msg_type: int
    body:     bytes

    @property
    def name(self) -> str:
        return _HT_NAME.get(self.msg_type, f"0x{self.msg_type:02X}")


def parse_handshake_messages(data: bytes) -> list[HandshakeMessage]:
    """
    Parse handshake messages from the payload of one or more Handshake records.
    Multiple handshake messages may be coalesced in one record.
    """
    messages: list[HandshakeMessage] = []
    pos = 0
    while pos + 4 <= len(data):
        msg_type = data[pos]
        length   = struct.unpack_from("!I", b"\x00" + data[pos + 1: pos + 4])[0]
        body     = data[pos + 4: pos + 4 + length]
        if pos + 4 + length > len(data):
            break
        messages.append(HandshakeMessage(msg_type, body))
        pos += 4 + length
    return messages


# ══════════════════════════════════════════════════════════════════════════════
# ServerHello decoder
# ══════════════════════════════════════════════════════════════════════════════

def parse_server_hello(body: bytes) -> dict:
    """
    Decode a ServerHello handshake body (RFC 5246 §7.4.1.3 / RFC 8446 §4.1.3).

    Returns a dict with:
      version            : legacy version from ServerHello (0x0303 for TLS1.2/1.3)
      negotiated_version : actual version (from supported_versions ext if present)
      server_random      : 32-byte hex string
      session_id         : hex string
      cipher_suite       : uint16
      cipher_name        : human-readable name
      compression        : uint8
      extensions         : list of {type, name, data}
    """
    pos = 0
    version = struct.unpack_from("!H", body, pos)[0]; pos += 2
    server_random = body[pos: pos + 32]; pos += 32
    sid_len = body[pos]; pos += 1
    session_id = body[pos: pos + sid_len]; pos += sid_len
    cipher = struct.unpack_from("!H", body, pos)[0]; pos += 2
    compression = body[pos]; pos += 1

    exts: list[dict] = []
    negotiated_version = version

    if pos + 2 <= len(body):
        ext_total = struct.unpack_from("!H", body, pos)[0]; pos += 2
        end = pos + ext_total
        while pos + 4 <= end:
            etype = struct.unpack_from("!H", body, pos)[0]; pos += 2
            elen  = struct.unpack_from("!H", body, pos)[0]; pos += 2
            edata = body[pos: pos + elen]; pos += elen
            exts.append({"type": etype, "data": edata})
            # Extract negotiated TLS version from supported_versions
            if etype == EXT_SUPPORTED_VERSIONS and len(edata) == 2:
                negotiated_version = struct.unpack_from("!H", edata)[0]

    return {
        "version":            version,
        "negotiated_version": negotiated_version,
        "version_name":       _version_name(negotiated_version),
        "server_random":      server_random.hex(),
        "session_id":         session_id.hex(),
        "cipher_suite":       cipher,
        "cipher_name":        CIPHER_NAMES.get(cipher, f"0x{cipher:04X}"),
        "compression":        compression,
        "extensions":         exts,
    }


def _version_name(v: int) -> str:
    return {TLS_10: "TLS 1.0", TLS_11: "TLS 1.1",
            TLS_12: "TLS 1.2", TLS_13: "TLS 1.3"}.get(v, f"0x{v:04X}")


# ══════════════════════════════════════════════════════════════════════════════
# X.509 Certificate DER parser  (no external dependencies)
# ══════════════════════════════════════════════════════════════════════════════

# OID byte-string → human name (partial table)
_OID_MAP: dict[bytes, str] = {
    bytes([0x55, 0x04, 0x03]):                   "CN",
    bytes([0x55, 0x04, 0x06]):                   "C",
    bytes([0x55, 0x04, 0x07]):                   "L",
    bytes([0x55, 0x04, 0x08]):                   "ST",
    bytes([0x55, 0x04, 0x09]):                   "STREET",
    bytes([0x55, 0x04, 0x0A]):                   "O",
    bytes([0x55, 0x04, 0x0B]):                   "OU",
    bytes([0x55, 0x1D, 0x11]):                   "subjectAltName",
    bytes([0x55, 0x1D, 0x13]):                   "basicConstraints",
    bytes([0x55, 0x1D, 0x0F]):                   "keyUsage",
    bytes([0x55, 0x1D, 0x25]):                   "extendedKeyUsage",
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
           0x01, 0x01, 0x0B]):                   "sha256WithRSAEncryption",
    bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04,
           0x03, 0x02]):                         "ecdsa-with-SHA256",
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
           0x01, 0x09, 0x01]):                   "emailAddress",
}


def _der_read(data: bytes, pos: int) -> tuple[int, int, bytes]:
    """
    Read one DER TLV triple starting at pos.
    Returns (tag, end_pos, value_bytes).
    end_pos points past the end of this TLV.
    """
    tag = data[pos]; pos += 1
    # Multi-byte tag (high-tag-number form) — skip for now
    while tag & 0x1F == 0x1F:
        tag = (tag << 8) | data[pos]; pos += 1

    # Length
    l0 = data[pos]; pos += 1
    if l0 < 0x80:
        length = l0
    elif l0 == 0x81:
        length = data[pos]; pos += 1
    elif l0 == 0x82:
        length = struct.unpack_from("!H", data, pos)[0]; pos += 2
    elif l0 == 0x83:
        length = struct.unpack_from("!I", b"\x00" + data[pos: pos + 3])[0]; pos += 3
    else:
        length = int.from_bytes(data[pos: pos + (l0 & 0x7F)], "big")
        pos += l0 & 0x7F

    value = data[pos: pos + length]
    return tag, pos + length, value


def _der_children(data: bytes) -> list[tuple[int, bytes]]:
    """Iterate over direct children of a DER SEQUENCE/SET."""
    children = []
    pos = 0
    while pos < len(data):
        try:
            tag, end, val = _der_read(data, pos)
        except (IndexError, struct.error):
            break
        children.append((tag, val))
        pos = end
    return children


def _decode_string(tag: int, val: bytes) -> str:
    """Decode a DER string value to Python str."""
    try:
        if tag in (0x0C, 0x13, 0x14, 0x16, 0x1A, 0x1B, 0x1C):
            return val.decode("utf-8", errors="replace")
        if tag == 0x1E:   # BMPString (UTF-16BE)
            return val.decode("utf-16-be", errors="replace")
        return val.decode("latin-1", errors="replace")
    except Exception:
        return val.hex()


def _decode_utctime(val: bytes) -> str:
    """
    Decode UTCTime (YYMMDDHHMMSSZ) to ISO-8601 string.
    Years 00–49 → 2000+; 50–99 → 1900+.
    """
    try:
        s = val.decode("ascii").rstrip("Z")
        yy, mm, dd, hh, mi, ss = (int(s[i:i+2]) for i in range(0, 12, 2))
        year = (2000 if yy < 50 else 1900) + yy
        return f"{year}-{mm:02d}-{dd:02d}T{hh:02d}:{mi:02d}:{ss:02d}Z"
    except Exception:
        return val.decode("ascii", errors="replace")


def _decode_generalizedtime(val: bytes) -> str:
    try:
        s = val.decode("ascii").rstrip("Z")
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14]}Z"
    except Exception:
        return val.decode("ascii", errors="replace")


def _parse_name(seq_val: bytes) -> dict[str, str]:
    """Parse an X.509 Name (SEQUENCE OF RDNSequence) into a flat dict."""
    result: dict[str, str] = {}
    for rdn_tag, rdn_val in _der_children(seq_val):
        for atv_tag, atv_val in _der_children(rdn_val):    # AttributeTypeAndValue
            children = _der_children(atv_val)
            if len(children) >= 2:
                oid_tag, oid_val = children[0]
                str_tag, str_val = children[1]
                name = _OID_MAP.get(oid_val, oid_val.hex())
                result[name] = _decode_string(str_tag, str_val)
    return result


def _parse_san(ext_val: bytes) -> list[str]:
    """
    Parse a SubjectAltName extension value into a list of dNSName strings.
    The extension value is an OCTET STRING wrapping a SEQUENCE of GeneralNames.
    """
    try:
        # ext_val is the raw extension extnValue (OCTET STRING wrapper omitted)
        # The content is a SEQUENCE of GeneralName
        tag, _, seq_val = _der_read(ext_val, 0)
        names = []
        for gn_tag, gn_val in _der_children(seq_val):
            if (gn_tag & 0x1F) == 2:     # [2] dNSName
                names.append(gn_val.decode("ascii", errors="replace"))
            elif (gn_tag & 0x1F) == 7:   # [7] iPAddress
                if len(gn_val) == 4:
                    names.append(".".join(str(b) for b in gn_val))
                elif len(gn_val) == 16:
                    # IPv6
                    parts = [f"{gn_val[i]:02x}{gn_val[i+1]:02x}"
                             for i in range(0, 16, 2)]
                    names.append(":".join(parts))
        return names
    except Exception:
        return []


@dataclass
class CertInfo:
    """Parsed X.509 certificate fields."""
    subject_cn:   str        = ""
    subject:      dict       = field(default_factory=dict)
    issuer_cn:    str        = ""
    issuer:       dict       = field(default_factory=dict)
    san:          list[str]  = field(default_factory=list)
    not_before:   str        = ""
    not_after:    str        = ""
    serial:       str        = ""
    sig_algo:     str        = ""
    is_ca:        bool       = False
    fingerprint_sha256: str  = ""

    def as_dict(self) -> dict:
        return {
            "subject_cn":    self.subject_cn,
            "subject":       self.subject,
            "issuer_cn":     self.issuer_cn,
            "issuer":        self.issuer,
            "san":           self.san,
            "not_before":    self.not_before,
            "not_after":     self.not_after,
            "serial":        self.serial,
            "sig_algo":      self.sig_algo,
            "is_ca":         self.is_ca,
            "fingerprint_sha256": self.fingerprint_sha256,
        }


def parse_certificate_der(der: bytes) -> CertInfo:
    """
    Parse a DER-encoded X.509 certificate into a CertInfo.
    No external dependencies — pure Python DER walking.
    """
    info = CertInfo()
    info.fingerprint_sha256 = hashlib.sha256(der).hexdigest()

    try:
        # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
        cert_tag, _, cert_val = _der_read(der, 0)
        cert_children = _der_children(cert_val)
        if not cert_children:
            return info

        tbs_tag, tbs_val = cert_children[0]
        tbs_children = _der_children(tbs_val)

        # TBSCertificate field order per RFC 5280 §4.1:
        # [0]version, serialNumber, signature, issuer, validity, subject,
        #  subjectPublicKeyInfo, [3]extensions
        idx = 0
        fields: list[tuple[int, bytes]] = tbs_children

        # Skip version field [0] if present
        if fields and (fields[0][0] & 0xE0) == 0xA0 and (fields[0][0] & 0x1F) == 0:
            idx += 1

        if idx < len(fields):   # serialNumber
            _, serial_val = fields[idx]; idx += 1
            info.serial = serial_val.hex()

        if idx < len(fields):   # signature AlgorithmIdentifier
            _, sig_seq = fields[idx]; idx += 1
            sc = _der_children(sig_seq)
            if sc:
                oid_tag, oid_val = sc[0]
                info.sig_algo = _OID_MAP.get(oid_val, oid_val.hex())

        if idx < len(fields):   # issuer Name
            _, issuer_val = fields[idx]; idx += 1
            info.issuer = _parse_name(issuer_val)
            info.issuer_cn = info.issuer.get("CN", "")

        if idx < len(fields):   # validity Sequence
            _, validity_val = fields[idx]; idx += 1
            vc = _der_children(validity_val)
            if len(vc) >= 2:
                nb_tag, nb_val = vc[0]
                na_tag, na_val = vc[1]
                info.not_before = (_decode_utctime(nb_val) if nb_tag == 0x17
                                   else _decode_generalizedtime(nb_val))
                info.not_after  = (_decode_utctime(na_val) if na_tag == 0x17
                                   else _decode_generalizedtime(na_val))

        if idx < len(fields):   # subject Name
            _, subject_val = fields[idx]; idx += 1
            info.subject = _parse_name(subject_val)
            info.subject_cn = info.subject.get("CN", "")

        # Skip subjectPublicKeyInfo
        idx += 1

        # Remaining fields: [1]issuerUniqueID, [2]subjectUniqueID, [3]extensions
        while idx < len(fields):
            tag, val = fields[idx]; idx += 1
            if (tag & 0xE0) == 0xA0 and (tag & 0x1F) == 3:
                # extensions [3] EXPLICIT SEQUENCE OF Extension
                ext_seq_tag, _, ext_seq_val = _der_read(val, 0)
                for ext_tag, ext_val in _der_children(ext_seq_val):
                    ext_fields = _der_children(ext_val)
                    if not ext_fields:
                        continue
                    oid_tag, oid_bytes = ext_fields[0]
                    oid_name = _OID_MAP.get(oid_bytes, "")
                    # Find the OCTET STRING value (may have critical bool before it)
                    for ef_tag, ef_val in ext_fields[1:]:
                        if ef_tag == 0x04:   # OCTET STRING
                            if oid_name == "subjectAltName":
                                info.san = _parse_san(ef_val)
                            elif oid_name == "basicConstraints":
                                bc = _der_children(ef_val)
                                if bc:
                                    bc2 = _der_children(bc[0][1])
                                    for bt, bv in bc2:
                                        if bt == 0x01:   # BOOLEAN
                                            info.is_ca = (len(bv) > 0 and bv[0] == 0xFF)
                            break

    except Exception:
        pass   # best-effort parsing; return whatever we collected

    return info


def parse_certificate_message(body: bytes) -> list[CertInfo]:
    """
    Parse a TLS Certificate handshake message body.

    TLS 1.2: uint24 cert_list_len, (uint24 cert_len, DER)...
    TLS 1.3: uint8 request_context_len, request_context,
             uint24 cert_list_len, (uint24 cert_len, DER, uint16 ext_len, exts)...
    """
    certs: list[CertInfo] = []
    pos = 0
    try:
        # Try to detect TLS 1.3 vs 1.2 by checking if first byte is plausibly
        # a request_context_len.  We try TLS 1.2 format first (more common).
        list_len = struct.unpack_from("!I", b"\x00" + body[pos: pos + 3])[0]; pos += 3
        end = pos + list_len
        while pos + 3 <= end:
            cert_len = struct.unpack_from("!I", b"\x00" + body[pos: pos + 3])[0]; pos += 3
            der      = body[pos: pos + cert_len]; pos += cert_len
            if der:
                certs.append(parse_certificate_der(der))
            # TLS 1.3 has per-cert extensions (uint16 ext_len + exts); skip if present
            if pos + 2 <= end:
                maybe_ext_len = struct.unpack_from("!H", body, pos)[0]
                # If the next 2 bytes look like a plausible extension block
                # (small value ≤ 1024), skip it
                if maybe_ext_len <= 1024 and pos + 2 + maybe_ext_len <= end:
                    pos += 2 + maybe_ext_len
    except Exception:
        pass
    return certs


# ══════════════════════════════════════════════════════════════════════════════
# JA3S — server fingerprint
# ══════════════════════════════════════════════════════════════════════════════

def compute_ja3s(server_hello: dict) -> str:
    """
    Compute JA3S hash from a parsed ServerHello dict (from parse_server_hello).

    JA3S format (RFC draft):
      SSLVersion,Ciphers,Extensions
    where each field uses '-' as intra-field separator, ',' between fields.
    GREASE values are excluded.

    Returns the MD5 hex digest.
    """
    version = server_hello.get("negotiated_version", server_hello.get("version", 0))
    cipher  = server_hello.get("cipher_suite", 0)
    exts    = [e["type"] for e in server_hello.get("extensions", [])
               if e["type"] not in GREASE_VALUES]

    ja3s_str = (
        f"{version},"
        f"{cipher},"
        + ("-".join(str(e) for e in exts) if exts else "")
    )
    return hashlib.md5(ja3s_str.encode()).hexdigest()
