"""
TLS 1.2 / 1.3 Session State Machine

Two operating modes
-------------------
  PROBE mode (default)
    Sends a hand-crafted ClientHello (with exact JA3 fingerprint), reads the
    server's raw TLS records, extracts:
      - ServerHello (negotiated cipher, version)
      - Certificate chain (subject CN, SAN, issuer, validity, SHA-256 fingerprint)
      - JA3S hash
    No cryptographic secret material is ever computed — this is purely a
    wire-format parser.  The TCP connection is closed cleanly after the
    Certificate record arrives (or after timeout).

  FULL mode
    Uses Python's standard ssl module to perform a real TLS handshake.
    The JA3 fingerprint cannot be *exactly* controlled in full mode (Python's
    ssl doesn't expose extension ordering), but the cipher preference list and
    ALPN are applied as closely as possible.

States
------
  INIT → TCP_CONNECTING → TLS_HANDSHAKING → CERT_EXCHANGE
       → COMPLETED | ERROR

strict=False  On any error: log and return False.
strict=True   Raises TLSSessionError so the batch runner can abort.

Dependencies
------------
  engines.protocols.tls_records   — wire format encode/decode (no external dep)
  engines.protocols.ja3           — JA3 profile registry + ClientHello builder
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import log_transition
from engines.protocols.tls_records import (
    TLS_12, TLS_13,
    parse_records, parse_handshake_messages,
    parse_server_hello, parse_certificate_message,
    CertInfo,
)
from engines.protocols.ja3 import (
    build_client_hello_for_profile,
    compute_ja3, compute_ja3s,
    get_profile,
    list_profiles,
)


# ── States ────────────────────────────────────────────────────────────────────

class TLSState(Enum):
    # ── Transport ─────────────────────────────────────────────────────────────
    INIT               = "INIT"
    TCP_CONNECTING     = "TCP_CONNECTING"
    # ── Handshake (shared) ───────────────────────────────────────────────────
    TLS_HANDSHAKING    = "TLS_HANDSHAKING"    # legacy alias kept for compat
    WAIT_SERVER_HELLO  = "WAIT_SERVER_HELLO"  # ClientHello sent; awaiting ServerHello
    # ── TLS 1.2 per-message states ────────────────────────────────────────────
    WAIT_CERTIFICATE         = "WAIT_CERTIFICATE"
    WAIT_SERVER_KEY_EXCHANGE = "WAIT_SERVER_KEY_EXCHANGE"  # DHE/ECDHE suites
    WAIT_SERVER_HELLO_DONE   = "WAIT_SERVER_HELLO_DONE"
    WAIT_CCS                 = "WAIT_CCS"                  # ChangeCipherSpec
    WAIT_FINISHED_12         = "WAIT_FINISHED_12"
    # ── TLS 1.3 per-message states ────────────────────────────────────────────
    WAIT_ENCRYPTED_EXT = "WAIT_ENCRYPTED_EXT"   # ServerHello received; rest encrypted
    WAIT_FINISHED_13   = "WAIT_FINISHED_13"
    TICKET_RECEIVED    = "TICKET_RECEIVED"       # NewSessionTicket arrived
    # ── Post-handshake ────────────────────────────────────────────────────────
    CERT_EXCHANGE      = "CERT_EXCHANGE"         # legacy alias (probe: cert parsed)
    RESUMING           = "RESUMING"              # session/PSK resumption in progress
    APPLICATION_DATA   = "APPLICATION_DATA"      # full mode: handshake done
    CLOSING            = "CLOSING"               # close_notify exchange
    COMPLETED          = "COMPLETED"
    ERROR              = "ERROR"


class TLSSessionError(Exception):
    pass


# ── KPIs ──────────────────────────────────────────────────────────────────────

@dataclass
class TLSSessionKPI:
    tcp_connect_ms:     float = 0.0
    tls_handshake_ms:   float = 0.0
    total_ms:           float = 0.0

    # Negotiated parameters
    tls_version:        str   = ""    # "TLS 1.3", "TLS 1.2", etc.
    cipher_suite:       str   = ""
    cipher_id:          int   = 0
    resumed:            bool  = False  # True if session resumption was used
    psk_used:           bool  = False  # True if PSK (TLS 1.3 0-RTT/1-RTT resumption)
    session_ticket:     bool  = False  # NewSessionTicket received

    # Per-message timing (milliseconds from start of TLS handshake)
    t_client_hello_ms:     float = 0.0
    t_server_hello_ms:     float = 0.0
    t_certificate_ms:      float = 0.0
    t_server_hello_done_ms:float = 0.0  # TLS 1.2
    t_finished_ms:         float = 0.0
    t_session_ticket_ms:   float = 0.0

    # TLS 1.2 handshake message counters
    has_server_key_exchange: bool = False
    has_certificate_request: bool = False

    # Alert tracking
    alerts_received:    int   = 0
    last_alert_level:   int   = 0   # 1=warning, 2=fatal
    last_alert_desc:    int   = 0

    # JA3 fingerprints
    ja3_string:         str   = ""
    ja3_hash:           str   = ""
    ja3s_string:        str   = ""
    ja3s_hash:          str   = ""

    # Certificate chain info (first leaf cert)
    cert_subject_cn:    str   = ""
    cert_issuer_cn:     str   = ""
    cert_san:           List[str] = field(default_factory=list)
    cert_not_before:    str   = ""
    cert_not_after:     str   = ""
    cert_fingerprint:   str   = ""
    cert_chain_depth:   int   = 0

    # Profile used
    ja3_profile:        str   = ""

    def as_dict(self) -> dict:
        return {
            "tcp_connect_ms":          round(self.tcp_connect_ms, 2),
            "tls_handshake_ms":        round(self.tls_handshake_ms, 2),
            "total_ms":                round(self.total_ms, 2),
            "tls_version":             self.tls_version,
            "cipher_suite":            self.cipher_suite,
            "cipher_id":               self.cipher_id,
            "resumed":                 self.resumed,
            "psk_used":                self.psk_used,
            "session_ticket":          self.session_ticket,
            "t_server_hello_ms":       round(self.t_server_hello_ms, 2),
            "t_certificate_ms":        round(self.t_certificate_ms, 2),
            "t_finished_ms":           round(self.t_finished_ms, 2),
            "has_server_key_exchange": self.has_server_key_exchange,
            "has_certificate_request": self.has_certificate_request,
            "alerts_received":         self.alerts_received,
            "ja3_string":              self.ja3_string,
            "ja3_hash":                self.ja3_hash,
            "ja3s_string":             self.ja3s_string,
            "ja3s_hash":               self.ja3s_hash,
            "cert_subject_cn":         self.cert_subject_cn,
            "cert_issuer_cn":          self.cert_issuer_cn,
            "cert_san":                self.cert_san,
            "cert_not_before":         self.cert_not_before,
            "cert_not_after":          self.cert_not_after,
            "cert_fingerprint":        self.cert_fingerprint,
            "cert_chain_depth":        self.cert_chain_depth,
            "ja3_profile":             self.ja3_profile,
        }


# ── State machine ─────────────────────────────────────────────────────────────

class TLSSessionMachine:
    """
    TLS 1.2 / 1.3 handshake simulator.

    Parameters
    ----------
    target_ip       : server IP (or hostname for SNI / full mode)
    port            : TCP port (default 443)
    hostname        : SNI hostname (default = target_ip)
    mode            : "probe" or "full"
    ja3_profile     : one of engines.protocols.ja3.list_profiles()
                      (default "chrome_124")
    alpn_protocols  : ALPN override (default from profile)
    timeout         : socket timeout in seconds (default 5.0)
    strict          : True = raise on error
    ue_id           : label for log lines
    recv_buf        : bytes to read per recv() call in probe mode
    """

    COMPONENT = "TLSSession"

    def __init__(self,
                 target_ip:      str,
                 port:           int           = 443,
                 hostname:       str           = "",
                 mode:           str           = "probe",
                 ja3_profile:    str           = "chrome_124",
                 alpn_protocols: List[str]     = None,
                 timeout:        float         = 5.0,
                 strict:         bool          = False,
                 ue_id:          str           = "ue0",
                 recv_buf:       int           = 16384):

        self.target_ip      = target_ip
        self.port           = port
        self.hostname       = hostname or target_ip
        self.mode           = mode.lower()
        self.ja3_profile    = ja3_profile
        self.alpn_protocols = alpn_protocols   # None → use profile default
        self.timeout        = timeout
        self.strict         = strict
        self.ue_id          = ue_id
        self.recv_buf       = recv_buf

        self.state = TLSState.INIT
        self.kpi   = TLSSessionKPI(ja3_profile=ja3_profile)
        self._t0   = 0.0

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        self._t0 = time.monotonic()
        try:
            if self.mode == "full":
                ok = self._run_full_mode()
            else:
                ok = self._run_probe_mode()
            return ok
        except TLSSessionError:
            raise
        except Exception as exc:
            self._set_state(TLSState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            if self.strict:
                raise TLSSessionError(str(exc)) from exc
            return False
        finally:
            self.kpi.total_ms = (time.monotonic() - self._t0) * 1000

    # ── PROBE mode ─────────────────────────────────────────────────────────────

    def _run_probe_mode(self) -> bool:
        """
        Send hand-crafted ClientHello, parse server records, extract certs.
        No actual encryption — pure wire-format analysis.
        """
        # ── TCP connect ──────────────────────────────────────────────────────
        self._set_state(TLSState.TCP_CONNECTING,
                        f"{self.target_ip}:{self.port}")
        t_tcp = time.monotonic()
        try:
            sock = socket.create_connection(
                (self.target_ip, self.port),
                timeout=self.timeout,
            )
        except (OSError, ConnectionRefusedError) as exc:
            return self._fail(f"TCP connect failed: {exc}")
        self.kpi.tcp_connect_ms = (time.monotonic() - t_tcp) * 1000
        increment_packets()

        try:
            sock.settimeout(self.timeout)
            return self._probe_handshake(sock)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _probe_handshake(self, sock: socket.socket) -> bool:
        """
        Send hand-crafted ClientHello; parse server records with full per-message
        state tracking for TLS 1.2 and TLS 1.3.

        TLS 1.2 (unencrypted messages visible in probe mode):
          WAIT_SERVER_HELLO -> WAIT_CERTIFICATE -> WAIT_SERVER_KEY_EXCHANGE (DHE)
          -> WAIT_SERVER_HELLO_DONE -> WAIT_CCS -> WAIT_FINISHED_12 -> COMPLETED

        TLS 1.3 (only ServerHello is plaintext; rest is encrypted):
          WAIT_SERVER_HELLO -> WAIT_ENCRYPTED_EXT -> WAIT_FINISHED_13
          -> [TICKET_RECEIVED] -> COMPLETED
        """
        # Build and send ClientHello
        record_bytes, client_random = build_client_hello_for_profile(
            self.ja3_profile,
            hostname   = self.hostname,
            session_id = b"",
        )
        spec = get_profile(self.ja3_profile)
        from engines.protocols.ja3 import _resolve_grease, _pick_grease
        grease  = _pick_grease()
        cs      = _resolve_grease(spec.cipher_suites, grease)
        ext_ord = _resolve_grease(spec.extension_order, grease)
        groups  = _resolve_grease(spec.supported_groups, grease)
        ja3_str, ja3_hash = compute_ja3(
            record_version   = spec.record_version,
            cipher_suites    = cs,
            extension_types  = ext_ord,
            supported_groups = groups,
            point_formats    = spec.point_formats,
        )
        self.kpi.ja3_string = ja3_str
        self.kpi.ja3_hash   = ja3_hash
        capture("TLS", self.target_ip, self.port, record_bytes[:64],
                {"event": "ClientHello", "ja3": ja3_hash, "profile": self.ja3_profile})
        try:
            sock.sendall(record_bytes)
        except OSError as exc:
            return self._fail("send ClientHello: %s" % exc)
        increment_packets()
        t_hs = time.monotonic()
        self.kpi.t_client_hello_ms = 0.0

        # State: WAIT_SERVER_HELLO
        self._set_state(TLSState.WAIT_SERVER_HELLO,
                        "ClientHello sent; profile=%s" % self.ja3_profile)

        buf      = bytearray()
        is_tls13 = False
        got_sh   = False
        got_cert = False
        got_ske  = False
        got_shd  = False
        got_ccs  = False
        got_fin  = False

        _HANDSHAKE = 0x16
        _CCS       = 0x14
        _ALERT     = 0x15
        _APP_DATA  = 0x17

        try:
            while True:
                chunk = sock.recv(self.recv_buf)
                if not chunk:
                    break
                buf += chunk
                records, buf = parse_records(bytes(buf))
                for rec in records:

                    if rec.content_type == _ALERT:
                        level = rec.data[0] if rec.data else 0
                        desc  = rec.data[1] if len(rec.data) > 1 else 0
                        self.kpi.alerts_received += 1
                        self.kpi.last_alert_level = level
                        self.kpi.last_alert_desc  = desc
                        log("DEBUG", self.COMPONENT,
                            "[%s] TLS Alert level=%d desc=%d" % (self.ue_id, level, desc))
                        if level == 2:
                            return self._fail("TLS fatal alert desc=%d" % desc)
                        continue

                    if rec.content_type == _CCS:
                        got_ccs = True
                        if not is_tls13:
                            self._set_state(TLSState.WAIT_CCS, "ChangeCipherSpec received")
                            self._set_state(TLSState.WAIT_FINISHED_12, "awaiting server Finished")
                        continue

                    if rec.content_type == _APP_DATA and is_tls13:
                        if self.state == TLSState.WAIT_ENCRYPTED_EXT:
                            self._set_state(TLSState.WAIT_FINISHED_13,
                                            "encrypted handshake records flowing")
                        elif self.state == TLSState.WAIT_FINISHED_13:
                            got_fin = True
                            self.kpi.t_finished_ms = (time.monotonic() - t_hs) * 1000
                            self._set_state(TLSState.TICKET_RECEIVED, "possible NewSessionTicket")
                            self.kpi.session_ticket = True
                        elif self.state == TLSState.TICKET_RECEIVED:
                            break
                        continue

                    if rec.content_type == _HANDSHAKE:
                        messages = parse_handshake_messages(rec.data)
                        for msg in messages:
                            htype = msg.handshake_type

                            if htype == 0x02 and not got_sh:   # ServerHello
                                sh_dict = parse_server_hello(msg.body)
                                got_sh  = True
                                self._apply_server_hello(sh_dict)
                                self.kpi.t_server_hello_ms = (time.monotonic() - t_hs) * 1000
                                neg_ver = sh_dict.get("negotiated_version",
                                          sh_dict.get("version", 0))
                                is_tls13 = (neg_ver == 0x0304)
                                capture("TLS", self.target_ip, self.port, rec.data[:64],
                                        {"event": "ServerHello",
                                         "version": self.kpi.tls_version,
                                         "ja3s": self.kpi.ja3s_hash})
                                # PSK / resumption detection
                                for ext_type, _ in sh_dict.get("extensions", []):
                                    if ext_type == 0x0029:   # pre_shared_key
                                        self.kpi.psk_used = True
                                        self.kpi.resumed  = True
                                        self._set_state(TLSState.RESUMING,
                                                        "PSK resumption detected")
                                if is_tls13:
                                    if not self.kpi.resumed:
                                        self._set_state(TLSState.WAIT_ENCRYPTED_EXT,
                                                        "TLS 1.3: handshake encrypted from here")
                                else:
                                    self._set_state(TLSState.WAIT_CERTIFICATE,
                                                    "TLS 1.2: awaiting Certificate")

                            elif htype == 0x0B and not got_cert and not is_tls13:  # Certificate
                                self._set_state(TLSState.CERT_EXCHANGE,
                                                "parsing certificate chain")
                                certs = parse_certificate_message(msg.body)
                                self._apply_certs(certs)
                                got_cert = True
                                self.kpi.t_certificate_ms = (time.monotonic() - t_hs) * 1000
                                capture("TLS", self.target_ip, self.port, rec.data[:64],
                                        {"event": "Certificate",
                                         "cn": self.kpi.cert_subject_cn,
                                         "depth": self.kpi.cert_chain_depth})
                                self._set_state(TLSState.WAIT_SERVER_KEY_EXCHANGE,
                                                "may follow for DHE/ECDHE")

                            elif htype == 0x0C and not got_ske and not is_tls13:  # ServerKeyExchange
                                got_ske = True
                                self.kpi.has_server_key_exchange = True
                                self._set_state(TLSState.WAIT_SERVER_KEY_EXCHANGE,
                                                "ServerKeyExchange received (DHE/ECDHE)")
                                self._set_state(TLSState.WAIT_SERVER_HELLO_DONE,
                                                "awaiting ServerHelloDone")

                            elif htype == 0x0D:   # CertificateRequest
                                self.kpi.has_certificate_request = True

                            elif htype == 0x0E and not got_shd and not is_tls13:  # ServerHelloDone
                                got_shd = True
                                self.kpi.t_server_hello_done_ms = (time.monotonic() - t_hs) * 1000
                                self._set_state(TLSState.WAIT_SERVER_HELLO_DONE,
                                                "ServerHelloDone received")
                                self._set_state(TLSState.WAIT_CCS,
                                                "awaiting ChangeCipherSpec")

                            elif htype == 0x14 and not got_fin:   # Finished
                                got_fin = True
                                self.kpi.t_finished_ms = (time.monotonic() - t_hs) * 1000
                                state_fin = (TLSState.WAIT_FINISHED_13 if is_tls13
                                             else TLSState.WAIT_FINISHED_12)
                                self._set_state(state_fin, "Finished received")

                            elif htype == 0x04:   # NewSessionTicket
                                self.kpi.session_ticket = True
                                self.kpi.t_session_ticket_ms = (time.monotonic() - t_hs) * 1000
                                self._set_state(TLSState.TICKET_RECEIVED,
                                                "NewSessionTicket received")

                # Break conditions
                if is_tls13 and got_fin:
                    break
                if not is_tls13 and got_sh and got_cert:
                    break

        except socket.timeout:
            if not got_sh:
                return self._fail("TLS handshake timeout (no ServerHello)")
            # Timeout after ServerHello acceptable in probe mode
        except OSError as exc:
            if not got_sh:
                return self._fail("recv error: %s" % exc)

        # CLOSING: send close_notify
        self._set_state(TLSState.CLOSING, "sending close_notify")
        try:
            close_notify = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
            sock.sendall(close_notify)
        except OSError:
            pass

        self.kpi.tls_handshake_ms = (time.monotonic() - t_hs) * 1000

        if not got_sh:
            return self._fail("No ServerHello received")

        self._set_state(TLSState.COMPLETED,
                        "%s %s ja3=%s... ja3s=%s..." % (
                            self.kpi.tls_version, self.kpi.cipher_suite,
                            self.kpi.ja3_hash[:8], self.kpi.ja3s_hash[:8]))
        return True

    def _apply_server_hello(self, sh: dict) -> None:
        """Extract fields from parsed ServerHello dict into KPI."""
        # Negotiated TLS version (prefer negotiated_version from extensions)
        ver_int = sh.get("negotiated_version") or sh.get("version", 0)
        ver_map = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2",
                   0x0302: "TLS 1.1", 0x0301: "TLS 1.0",
                   0x0300: "SSL 3.0"}
        self.kpi.tls_version = ver_map.get(ver_int, f"0x{ver_int:04x}")

        cs_id   = sh.get("cipher_suite", 0)
        cs_name = sh.get("cipher_name", f"0x{cs_id:04x}")
        self.kpi.cipher_suite = cs_name
        self.kpi.cipher_id    = cs_id

        # JA3S
        ext_types = [t for t, _ in sh.get("extensions", [])]
        ja3s_str, ja3s_hash = compute_ja3s(
            record_version = sh.get("version", TLS_12),
            cipher_suite   = cs_id,
            extension_types= ext_types,
        )
        self.kpi.ja3s_string = ja3s_str
        self.kpi.ja3s_hash   = ja3s_hash

    def _apply_certs(self, certs: List[CertInfo]) -> None:
        self.kpi.cert_chain_depth = len(certs)
        if certs:
            leaf = certs[0]
            self.kpi.cert_subject_cn  = leaf.subject_cn
            self.kpi.cert_issuer_cn   = leaf.issuer_cn
            self.kpi.cert_san         = leaf.san
            self.kpi.cert_not_before  = leaf.not_before
            self.kpi.cert_not_after   = leaf.not_after
            self.kpi.cert_fingerprint = leaf.fingerprint_sha256
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Cert[0] CN={leaf.subject_cn} "
                f"SAN={leaf.san[:3]}… "
                f"fp={leaf.fingerprint_sha256[:16]}…")

    # ── FULL mode ──────────────────────────────────────────────────────────────

    def _run_full_mode(self) -> bool:
        """
        Real TLS handshake via Python ssl module.
        JA3 control is limited (extension order not configurable), but
        cipher preference, ALPN, and version range are applied.
        """
        self._set_state(TLSState.TCP_CONNECTING,
                        f"{self.target_ip}:{self.port}")
        t_tcp = time.monotonic()
        try:
            raw_sock = socket.create_connection(
                (self.target_ip, self.port),
                timeout=self.timeout,
            )
        except (OSError, ConnectionRefusedError) as exc:
            return self._fail(f"TCP connect failed: {exc}")
        self.kpi.tcp_connect_ms = (time.monotonic() - t_tcp) * 1000
        increment_packets()

        # ── Configure ssl context ────────────────────────────────────────────
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE

        spec = get_profile(self.ja3_profile)

        # Set cipher list (TLS 1.2 and below)
        try:
            from engines.protocols.tls_records import CIPHER_NAMES
            tls12_ciphers = [
                CIPHER_NAMES.get(c, "").replace("-", "_")
                for c in spec.cipher_suites
                if c in CIPHER_NAMES and not (c >= 0x1300 and c <= 0x1305)
            ]
            ossl_ciphers = ":".join(
                c for c in tls12_ciphers if c
            ) or "DEFAULT"
            ctx.set_ciphers(ossl_ciphers)
        except ssl.SSLError:
            pass  # Fall back to system defaults

        # ALPN
        alpn = self.alpn_protocols or spec.alpn_protocols
        if alpn:
            try:
                ctx.set_alpn_protocols(alpn)
            except AttributeError:
                pass

        # TLS version range
        min_ver_int = min(spec.supported_versions, default=TLS_12)
        if min_ver_int <= 0x0303:
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            except AttributeError:
                pass
        try:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        except AttributeError:
            pass

        # ── Perform handshake ────────────────────────────────────────────────
        self._set_state(TLSState.TLS_HANDSHAKING,
                        f"mode=full profile={self.ja3_profile}")
        t_hs = time.monotonic()
        try:
            raw_sock.settimeout(self.timeout)
            tls_sock = ctx.wrap_socket(
                raw_sock,
                server_hostname = self.hostname,
                do_handshake_on_connect = True,
            )
        except ssl.SSLError as exc:
            raw_sock.close()
            return self._fail(f"TLS handshake failed: {exc}")
        except socket.timeout:
            raw_sock.close()
            return self._fail("TLS handshake timeout")
        except OSError as exc:
            raw_sock.close()
            return self._fail(f"socket error: {exc}")

        self.kpi.tls_handshake_ms = (time.monotonic() - t_hs) * 1000
        increment_packets()

        # ── Extract negotiated parameters ────────────────────────────────────
        try:
            cipher_info = tls_sock.cipher()
            if cipher_info:
                self.kpi.cipher_suite = cipher_info[0]
            ver = tls_sock.version() or ""
            self.kpi.tls_version = ver

            self._set_state(TLSState.CERT_EXCHANGE, "reading DER cert chain")
            der_certs = tls_sock.getpeercert(binary_form=True)
            if der_certs:
                from engines.protocols.tls_records import parse_certificate_der
                cert_info = parse_certificate_der(der_certs)
                self._apply_certs([cert_info])
                self.kpi.cert_chain_depth = 1  # ssl.getpeercert gives leaf only

            capture("TLS", self.target_ip, self.port,
                    b"full-mode-handshake",
                    {"event":   "Handshake",
                     "version": self.kpi.tls_version,
                     "cipher":  self.kpi.cipher_suite,
                     "profile": self.ja3_profile})
        finally:
            try:
                tls_sock.close()
            except OSError:
                pass

        self._set_state(TLSState.COMPLETED,
                        f"{self.kpi.tls_version} {self.kpi.cipher_suite} "
                        f"cn={self.kpi.cert_subject_cn}")
        return True

    # ── Helpers ────────────────────────────────────────────────────────────────

    def _fail(self, reason: str) -> bool:
        self._set_state(TLSState.ERROR, reason)
        log("WARNING", self.COMPONENT,
            f"[{self.ue_id}] {reason}")
        if self.strict:
            raise TLSSessionError(reason)
        return False

    def _set_state(self, new: TLSState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def result(self) -> dict:
        return {
            "ue":    self.ue_id,
            "state": self.state.value,
            "ok":    self.state == TLSState.COMPLETED,
            **self.kpi.as_dict(),
        }
