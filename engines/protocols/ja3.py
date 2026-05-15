"""
JA3 / JA3S fingerprint computation and browser profile library.

JA3 string format (RFC-style description, Salesforce 2017):
    SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats

  - SSLVersion      : decimal TLS record version (769=TLS1.0 … 772=TLS1.3)
  - Ciphers         : dash-separated cipher suite decimal values
                      (GREASE 0x?A?A values excluded)
  - Extensions      : dash-separated extension type decimal values
                      (GREASE excluded, 0x0000 padding excluded)
  - EllipticCurves  : dash-separated supported_groups values
                      (GREASE excluded)
  - EllipticCurvePointFormats : dash-separated point format values

JA3S string format (server hello):
    SSLVersion,Cipher,Extensions

The MD5 hex of that string is the fingerprint.

Usage
-----
    from engines.protocols.ja3 import get_profile, build_client_hello_for_profile
    spec = get_profile("chrome_124")
    record_bytes, cr = build_client_hello_for_profile("chrome_124", hostname="example.com")
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from engines.protocols.tls_records import (
    # versions
    TLS_10, TLS_11, TLS_12, TLS_13,
    # extension type constants
    EXT_SNI, EXT_EXTENDED_MASTER_SECRET, EXT_RENEGOTIATION_INFO,
    EXT_SUPPORTED_GROUPS, EXT_EC_POINT_FORMATS, EXT_SESSION_TICKET,
    EXT_ALPN, EXT_STATUS_REQUEST, EXT_SCT, EXT_SIGNATURE_ALGORITHMS,
    EXT_SUPPORTED_VERSIONS, EXT_PSK_KEY_EXCHANGE_MODES, EXT_KEY_SHARE,
    EXT_COMPRESS_CERTIFICATE, EXT_APPLICATION_SETTINGS,
    # extension builders
    ext_sni, ext_supported_groups, ext_ec_point_formats,
    ext_signature_algorithms, ext_alpn, ext_status_request,
    ext_extended_master_secret, ext_session_ticket, ext_renegotiation_info,
    ext_sct, ext_supported_versions, ext_key_share,
    ext_psk_key_exchange_modes, ext_compress_certificate,
    ext_application_settings, ext_grease,
    # top-level builder
    build_client_hello,
    # GREASE filter
    GREASE_VALUES,
)

# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_grease(val: int) -> bool:
    return val in GREASE_VALUES

def _filter_grease(lst: List[int]) -> List[int]:
    return [v for v in lst if not _is_grease(v)]

def _join(lst: List[int]) -> str:
    return "-".join(str(v) for v in lst) if lst else ""


# ── JA3 computation ───────────────────────────────────────────────────────────

def compute_ja3(
    record_version:        int,
    cipher_suites:         List[int],
    extension_types:       List[int],
    supported_groups:      List[int],
    point_formats:         List[int],
) -> Tuple[str, str]:
    """
    Compute a JA3 fingerprint from ClientHello field lists.

    Parameters
    ----------
    record_version  : the version field in the TLS record / ClientHello
                      (e.g. TLS_12 = 0x0303 = 771)
    cipher_suites   : full list including GREASE (will be filtered)
    extension_types : extension type list in order (GREASE + padding filtered)
    supported_groups: supported_groups extension values (GREASE filtered)
    point_formats   : ec_point_formats values

    Returns
    -------
    (ja3_string, ja3_hash)
    """
    ciphers   = _filter_grease(cipher_suites)
    # Filter GREASE and 0x0000 (padding) from extension types
    exts      = [e for e in extension_types if not _is_grease(e) and e != 0x0000]
    groups    = _filter_grease(supported_groups)

    ja3_str = ",".join([
        str(record_version),
        _join(ciphers),
        _join(exts),
        _join(groups),
        _join(point_formats),
    ])
    ja3_hash = hashlib.md5(ja3_str.encode()).hexdigest()
    return ja3_str, ja3_hash


def compute_ja3s(
    record_version: int,
    cipher_suite:   int,
    extension_types: List[int],
) -> Tuple[str, str]:
    """
    Compute a JA3S fingerprint from ServerHello fields.

    Returns
    -------
    (ja3s_string, ja3s_hash)
    """
    exts = [e for e in extension_types if not _is_grease(e) and e != 0x0000]
    ja3s_str  = f"{record_version},{cipher_suite},{_join(exts)}"
    ja3s_hash = hashlib.md5(ja3s_str.encode()).hexdigest()
    return ja3s_str, ja3s_hash


# ── ClientHello specification dataclass ──────────────────────────────────────

@dataclass
class ClientHelloSpec:
    """
    Full specification for a TLS ClientHello that produces a specific JA3 hash.

    Fields
    ------
    name             : human-readable profile name
    record_version   : TLS record/legacy_version field (usually TLS_12 for all)
    cipher_suites    : ordered list including GREASE placeholders (use 0xAAAA)
    compression      : compression methods list (always [0] = no-compression)
    extension_order  : list of extension type integers in wire order
                       (use 0xAAAA for GREASE extension slots)
    supported_groups : supported_groups (named curves) list with GREASE
    point_formats    : ec_point_formats list
    sig_algorithms   : signature_algorithms list
    alpn_protocols   : ALPN protocol strings, e.g. ["h2", "http/1.1"]
    include_sni      : inject SNI extension (requires hostname at build time)
    include_session  : include non-empty session_id
    psk_modes        : PSK key exchange modes for TLS 1.3
    key_share_groups : groups for key_share extension
    supported_versions: TLS versions for supported_versions extension
    compress_cert    : certificate compression algorithms
    alps_protocols   : Application-Layer Protocol Settings (ALPS) protocols
    """
    name:               str
    record_version:     int               = TLS_12
    cipher_suites:      List[int]         = field(default_factory=list)
    compression:        List[int]         = field(default_factory=lambda: [0])
    extension_order:    List[int]         = field(default_factory=list)
    supported_groups:   List[int]         = field(default_factory=list)
    point_formats:      List[int]         = field(default_factory=lambda: [0])
    sig_algorithms:     List[int]         = field(default_factory=list)
    alpn_protocols:     List[str]         = field(default_factory=list)
    include_sni:        bool              = True
    include_session:    bool              = True
    psk_modes:          List[int]         = field(default_factory=lambda: [1])
    key_share_groups:   List[int]         = field(default_factory=lambda: [0x001d])
    supported_versions: List[int]         = field(default_factory=lambda: [TLS_13, TLS_12])
    compress_cert:      List[int]         = field(default_factory=list)
    alps_protocols:     List[str]         = field(default_factory=list)

    def expected_ja3(self, include_grease: bool = True) -> Tuple[str, str]:
        """Compute the expected JA3 hash for this spec (no hostname needed)."""
        ext_types = self.extension_order[:]
        # Synthesise extension list: replace 0xAAAA with first GREASE if not already
        cs = self.cipher_suites[:]
        grp = self.supported_groups[:]
        return compute_ja3(
            self.record_version, cs, ext_types, grp, self.point_formats
        )


# ── Browser profiles ──────────────────────────────────────────────────────────

# GREASE placeholder — we use 0x8A8A as a representative GREASE value in
# cipher suite positions; the actual GREASE byte pair is randomised per
# connection in build_client_hello_for_profile().
_GR = 0x8A8A   # will be swapped for a random GREASE value at build time

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Chrome 124  (TLS 1.3 preferred, GREASE everywhere)
# └─────────────────────────────────────────────────────────────────────────────
_CHROME_124 = ClientHelloSpec(
    name = "chrome_124",
    record_version = TLS_12,
    cipher_suites = [
        _GR,
        0x1301, 0x1302, 0x1303,   # TLS 1.3 AES-GCM, ChaCha
        0xC02B, 0xC02F,           # ECDHE-ECDSA/RSA AES-128-GCM
        0xC02C, 0xC030,           # ECDHE-ECDSA/RSA AES-256-GCM
        0xCCA9, 0xCCA8,           # ECDHE-ECDSA/RSA ChaCha20
        0xC013, 0xC014,           # ECDHE-RSA AES-128/256-CBC
        0x009C, 0x009D,           # RSA AES-128/256-GCM
        0x002F, 0x0035,           # RSA AES-128/256-CBC
    ],
    extension_order = [
        _GR,                      # GREASE
        EXT_SNI,                  # 0
        0x0011,                   # status_request v2 (17)  -- actually EC pt fmt?
        EXT_STATUS_REQUEST,       # 5
        EXT_SUPPORTED_GROUPS,     # 10
        EXT_EC_POINT_FORMATS,     # 11
        EXT_SIGNATURE_ALGORITHMS, # 13
        EXT_ALPN,                 # 16
        0x0012,                   # signed_certificate_timestamp (18)
        EXT_EXTENDED_MASTER_SECRET, # 23
        EXT_COMPRESS_CERTIFICATE, # 27
        EXT_SESSION_TICKET,       # 35
        _GR,                      # GREASE
        0x4469,                   # ALPS (application_settings) — 17513
        EXT_RENEGOTIATION_INFO,   # 65281
        EXT_SUPPORTED_VERSIONS,   # 43
        EXT_PSK_KEY_EXCHANGE_MODES, # 45
        EXT_KEY_SHARE,            # 51
    ],
    supported_groups = [
        _GR,
        0x001d,   # x25519
        0x0017,   # secp256r1
        0x0018,   # secp384r1
    ],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
        0x0601, 0x0201,
    ],
    alpn_protocols   = ["h2", "http/1.1"],
    supported_versions = [_GR, TLS_13, TLS_12],
    psk_modes        = [1],
    key_share_groups = [_GR, 0x001d],
    compress_cert    = [2],       # brotli
    alps_protocols   = ["h2"],
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Firefox 125
# └─────────────────────────────────────────────────────────────────────────────
_FIREFOX_125 = ClientHelloSpec(
    name = "firefox_125",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1303, 0x1302,   # TLS 1.3
        0xC02B, 0xC02F,
        0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D,
        0x002F, 0x0035,
    ],
    extension_order = [
        EXT_SNI,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_RENEGOTIATION_INFO,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SESSION_TICKET,
        EXT_ALPN,
        EXT_STATUS_REQUEST,
        EXT_KEY_SHARE,
        EXT_SUPPORTED_VERSIONS,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_PSK_KEY_EXCHANGE_MODES,
        0x001c,   # record_size_limit (28)
        EXT_SCT,
    ],
    supported_groups = [
        0x001d,   # x25519
        0x0017,   # secp256r1
        0x0018,   # secp384r1
        0x0019,   # secp521r1
        0x0100,   # ffdhe2048
        0x0101,   # ffdhe3072
    ],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
        0x0303, 0x0203,
        0x0301, 0x0201,
    ],
    alpn_protocols   = ["h2", "http/1.1"],
    supported_versions = [TLS_13, TLS_12, TLS_11, TLS_10],
    psk_modes        = [1],
    key_share_groups = [0x001d, 0x0017],
    compress_cert    = [],
    include_session  = False,
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Safari 17 / macOS Sonoma
# └─────────────────────────────────────────────────────────────────────────────
_SAFARI_17 = ClientHelloSpec(
    name = "safari_17",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1302, 0x1303,
        0xC02C, 0xC02B,
        0xC024, 0xC023,
        0xC00A, 0xC009,
        0xC030, 0xC02F,
        0xC028, 0xC027,
        0xC014, 0xC013,
        0x009D, 0x009C,
        0x003D, 0x003C,
        0x0035, 0x002F,
        0x00FF,
    ],
    extension_order = [
        EXT_SNI,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_RENEGOTIATION_INFO,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_ALPN,
        EXT_STATUS_REQUEST,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_SCT,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SUPPORTED_VERSIONS,
        0x001c,   # record_size_limit
    ],
    supported_groups = [
        0x001d, 0x0017, 0x0018, 0x0019,
    ],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
        0x0302, 0x0303,
        0x0301, 0x0302,
        0x0201, 0x0202,
    ],
    alpn_protocols   = ["h2", "http/1.1"],
    supported_versions = [TLS_13, TLS_12, TLS_11, TLS_10],
    psk_modes        = [1],
    key_share_groups = [0x001d],
    compress_cert    = [],
    include_session  = True,
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Edge 124  (Chromium-based — almost identical to Chrome but different ALPS)
# └─────────────────────────────────────────────────────────────────────────────
_EDGE_124 = ClientHelloSpec(
    name = "edge_124",
    record_version = TLS_12,
    cipher_suites = [
        _GR,
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F,
        0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D,
        0x002F, 0x0035,
    ],
    extension_order = [
        _GR,
        EXT_SNI,
        EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_ALPN,
        EXT_SCT,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_COMPRESS_CERTIFICATE,
        EXT_SESSION_TICKET,
        _GR,
        EXT_RENEGOTIATION_INFO,
        EXT_SUPPORTED_VERSIONS,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_KEY_SHARE,
    ],
    supported_groups = [
        _GR, 0x001d, 0x0017, 0x0018,
    ],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0804, 0x0401, 0x0503,
        0x0805, 0x0501, 0x0806, 0x0601,
    ],
    alpn_protocols   = ["h2", "http/1.1"],
    supported_versions = [_GR, TLS_13, TLS_12],
    psk_modes        = [1],
    key_share_groups = [_GR, 0x001d],
    compress_cert    = [2],
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ curl 8.x (OpenSSL backend)
# └─────────────────────────────────────────────────────────────────────────────
_CURL_8 = ClientHelloSpec(
    name = "curl_8",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F, 0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D,
        0x002F, 0x0035,
    ],
    extension_order = [
        EXT_SNI,
        EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_ALPN,
        EXT_SCT,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_SESSION_TICKET,
        EXT_SUPPORTED_VERSIONS,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
    ],
    supported_groups = [0x001d, 0x0017, 0x0018],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
    ],
    alpn_protocols   = ["http/1.1"],
    supported_versions = [TLS_13, TLS_12],
    psk_modes        = [1],
    key_share_groups = [0x001d],
    compress_cert    = [],
    include_session  = False,
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Python requests / urllib3 (uses Python ssl / OpenSSL)
# └─────────────────────────────────────────────────────────────────────────────
_PYTHON_REQUESTS = ClientHelloSpec(
    name = "python_requests",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F,
        0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D,
        0x002F, 0x0035,
    ],
    extension_order = [
        EXT_SNI,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_RENEGOTIATION_INFO,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SESSION_TICKET,
        EXT_STATUS_REQUEST,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_SUPPORTED_VERSIONS,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
    ],
    supported_groups = [0x001d, 0x0017, 0x0018],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
    ],
    alpn_protocols   = ["http/1.1"],
    supported_versions = [TLS_13, TLS_12],
    psk_modes        = [1],
    key_share_groups = [0x001d],
    compress_cert    = [],
    include_session  = False,
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Go net/http (crypto/tls)
# └─────────────────────────────────────────────────────────────────────────────
_GO_HTTP = ClientHelloSpec(
    name = "go_http",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02F,
        0xC02C, 0xC030,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0x009C, 0x009D,
        0x002F, 0x0035,
    ],
    extension_order = [
        EXT_SNI,
        EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_ALPN,
        EXT_SCT,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_SESSION_TICKET,
        EXT_SUPPORTED_VERSIONS,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        0x001c,  # record_size_limit
    ],
    supported_groups = [0x001d, 0x0017, 0x0018],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
        0x0201,
    ],
    alpn_protocols   = ["h2", "http/1.1"],
    supported_versions = [TLS_13, TLS_12],
    psk_modes        = [1],
    key_share_groups = [0x001d],
    compress_cert    = [],
    include_session  = False,
)

# ┌─────────────────────────────────────────────────────────────────────────────
# │ Java 17 (JSSE / SunJSSE)
# └─────────────────────────────────────────────────────────────────────────────
_JAVA_17 = ClientHelloSpec(
    name = "java_17",
    record_version = TLS_12,
    cipher_suites = [
        0x1301, 0x1302, 0x1303,
        0xC02B, 0xC02C,
        0xC023, 0xC024,
        0xC02F, 0xC030,
        0xC027, 0xC028,
        0xCCA9, 0xCCA8,
        0xC013, 0xC014,
        0xC009, 0xC00A,
        0x009C, 0x009D,
        0x002F, 0x0035,
        0x000A,
    ],
    extension_order = [
        EXT_SNI,
        EXT_STATUS_REQUEST,
        EXT_SUPPORTED_GROUPS,
        EXT_EC_POINT_FORMATS,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_EXTENDED_MASTER_SECRET,
        EXT_SESSION_TICKET,
        EXT_SUPPORTED_VERSIONS,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_RENEGOTIATION_INFO,
    ],
    supported_groups = [0x001d, 0x0017, 0x0018, 0x0019],
    point_formats    = [0],
    sig_algorithms   = [
        0x0403, 0x0503, 0x0603,
        0x0804, 0x0805, 0x0806,
        0x0401, 0x0501, 0x0601,
        0x0302, 0x0303,
        0x0201,
    ],
    alpn_protocols   = [],
    supported_versions = [TLS_13, TLS_12, TLS_11, TLS_10],
    psk_modes        = [1],
    key_share_groups = [0x001d],
    compress_cert    = [],
    include_session  = True,
)

# ── Profile registry ──────────────────────────────────────────────────────────

_PROFILES: dict[str, ClientHelloSpec] = {
    p.name: p for p in [
        _CHROME_124,
        _FIREFOX_125,
        _SAFARI_17,
        _EDGE_124,
        _CURL_8,
        _PYTHON_REQUESTS,
        _GO_HTTP,
        _JAVA_17,
    ]
}

# Aliases
_PROFILES["chrome"]  = _CHROME_124
_PROFILES["firefox"] = _FIREFOX_125
_PROFILES["safari"]  = _SAFARI_17
_PROFILES["edge"]    = _EDGE_124
_PROFILES["curl"]    = _CURL_8
_PROFILES["python"]  = _PYTHON_REQUESTS
_PROFILES["go"]      = _GO_HTTP
_PROFILES["java"]    = _JAVA_17


def list_profiles() -> List[str]:
    """Return canonical profile names (no aliases)."""
    return [p.name for p in [
        _CHROME_124, _FIREFOX_125, _SAFARI_17, _EDGE_124,
        _CURL_8, _PYTHON_REQUESTS, _GO_HTTP, _JAVA_17,
    ]]


def get_profile(name: str) -> ClientHelloSpec:
    """Return a ClientHelloSpec by name (case-insensitive). KeyError if unknown."""
    key = name.lower().replace("-", "_")
    if key not in _PROFILES:
        raise KeyError(
            f"Unknown JA3 profile {name!r}. "
            f"Available: {list_profiles()}"
        )
    return _PROFILES[key]


# ── GREASE randomisation ──────────────────────────────────────────────────────

import random as _random

_GREASE_POOL = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A,
    0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
]

def _pick_grease() -> int:
    return _random.choice(_GREASE_POOL)

def _resolve_grease(lst: List[int], grease_val: int) -> List[int]:
    """Replace _GR placeholder (0x8A8A) with a specific GREASE value."""
    return [grease_val if v == _GR else v for v in lst]


# ── Extension builder dispatch ────────────────────────────────────────────────

def _build_extensions(
    spec:     ClientHelloSpec,
    hostname: str,
    grease:   int,
) -> bytes:
    """
    Walk spec.extension_order and call the matching extension builder.
    Returns concatenated extension data (without the outer 2-byte total length).
    """
    EXT_MAP = {
        EXT_SNI:                    lambda: ext_sni(hostname) if hostname else b"",
        EXT_SUPPORTED_GROUPS:       lambda: ext_supported_groups(_resolve_grease(spec.supported_groups, grease)),
        EXT_EC_POINT_FORMATS:       lambda: ext_ec_point_formats(spec.point_formats),
        EXT_SIGNATURE_ALGORITHMS:   lambda: ext_signature_algorithms(spec.sig_algorithms),
        EXT_ALPN:                   lambda: ext_alpn(spec.alpn_protocols) if spec.alpn_protocols else b"",
        EXT_STATUS_REQUEST:         lambda: ext_status_request(),
        EXT_EXTENDED_MASTER_SECRET: lambda: ext_extended_master_secret(),
        EXT_SESSION_TICKET:         lambda: ext_session_ticket(),
        EXT_RENEGOTIATION_INFO:     lambda: ext_renegotiation_info(),
        EXT_SCT:                    lambda: ext_sct(),
        EXT_SUPPORTED_VERSIONS:     lambda: ext_supported_versions(_resolve_grease(spec.supported_versions, grease)),
        EXT_PSK_KEY_EXCHANGE_MODES: lambda: ext_psk_key_exchange_modes(spec.psk_modes),
        EXT_KEY_SHARE:              lambda: ext_key_share(_resolve_grease(spec.key_share_groups, grease)),
        EXT_COMPRESS_CERTIFICATE:   lambda: ext_compress_certificate(spec.compress_cert) if spec.compress_cert else b"",
        0x4469:                     lambda: ext_application_settings(spec.alps_protocols) if spec.alps_protocols else b"",
        0x001c:                     lambda: _ext_record_size_limit(16385),
    }

    result = bytearray()
    for ext_type in spec.extension_order:
        if _is_grease(ext_type) or ext_type == _GR:
            data = ext_grease(_pick_grease())
        else:
            builder = EXT_MAP.get(ext_type)
            if builder is None:
                continue   # unknown extension — skip
            data = builder()
        if data:
            result += data

    return bytes(result)


def _ext_record_size_limit(limit: int) -> bytes:
    """record_size_limit extension (type 0x001c)."""
    return bytes([0x00, 0x1c, 0x00, 0x02,
                  (limit >> 8) & 0xFF, limit & 0xFF])


# ── Public build helper ───────────────────────────────────────────────────────

def build_client_hello_for_profile(
    profile_name: str,
    hostname:     str = "",
    session_id:   bytes = b"",
) -> Tuple[bytes, bytes]:
    """
    Build a complete TLS ClientHello record for a named browser profile.

    Parameters
    ----------
    profile_name : one of list_profiles() or an alias
    hostname     : SNI hostname (empty = no SNI)
    session_id   : explicit session_id bytes (empty = auto-generate if spec says so)

    Returns
    -------
    (record_bytes, client_random_32_bytes)
    """
    spec   = get_profile(profile_name)
    grease = _pick_grease()

    cipher_suites = _resolve_grease(spec.cipher_suites, grease)
    ext_bytes     = _build_extensions(spec, hostname, grease)

    record_bytes, client_random = build_client_hello(
        cipher_suites   = cipher_suites,
        extensions      = [ext_bytes],
        hostname        = hostname if spec.include_sni else "",
        tls_version     = spec.record_version,
        session_id      = session_id,
        include_scsv    = True,
    )
    return record_bytes, client_random


def ja3_from_profile(profile_name: str) -> Tuple[str, str]:
    """
    Compute the expected JA3 string and hash for a named profile.

    Note: The JA3 hash will be the same regardless of GREASE randomisation
    because GREASE values are filtered out before hashing.

    Returns
    -------
    (ja3_string, ja3_md5_hash)
    """
    spec = get_profile(profile_name)
    return spec.expected_ja3()
