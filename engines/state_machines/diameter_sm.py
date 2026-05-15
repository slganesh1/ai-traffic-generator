"""
Diameter State Machine — S6a and Gx interfaces
3GPP TS 29.272 (S6a) | 3GPP TS 29.212 (Gx) | RFC 6733

Supported flows
───────────────
  S6a (MME → HSS, port 3868):
    IDLE → AUTH_INFO → LOCATION_UPDATE → PURGING → COMPLETED

      AIR  → AIA   Authentication-Information   (Cmd 318)
      ULR  → ULA   Update-Location              (Cmd 316)
      PUR  → PUA   Purge-UE (optional)          (Cmd 321)

  Gx (PCEF → PCRF, port 3868):
    IDLE → CCR_INITIAL → CCR_UPDATE → CCR_TERMINATE → COMPLETED

      CCR(INITIAL)     → CCA   bearer session created
      CCR(UPDATE)      → CCA   mid-session policy refresh
      CCR(TERMINATION) → CCA   session deleted

Transport
─────────
  Diameter uses TCP (port 3868).  Each UE flow opens a dedicated TCP
  connection, sends its request(s), reads the answer(s), and closes.
  strict=False (default): advance state on timeout/refusal (load mode).
  strict=True:            abort flow on any transport error.

KPIs (DiameterSessionKPI)
──────────────────────────
  Per-command round-trip times (ms) and the overall session wall-clock.
"""

import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets
from .base import FlowResult, log_transition
from engines.protocols.diameter import APP_S6A, APP_GX


# ── State enum ────────────────────────────────────────────────────────────────

class DiameterState(Enum):
    # shared
    IDLE         = "IDLE"
    CER_CEA      = "CER_CEA"          # Capabilities Exchange (mandatory first exchange)
    OPEN         = "OPEN"             # Peer connection established
    WATCHDOG     = "WATCHDOG"         # DWR/DWA liveness check
    REAUTH       = "REAUTH"           # RAR received — sending RAA
    DISCONNECTING= "DISCONNECTING"    # DPR/DPA graceful shutdown
    COMPLETED    = "COMPLETED"
    ERROR        = "ERROR"
    # S6a
    AUTH_INFO       = "AUTH_INFO"
    LOCATION_UPDATE = "LOCATION_UPDATE"
    PURGING         = "PURGING"
    # Gx
    CCR_INITIAL     = "CCR_INITIAL"
    CCR_UPDATE      = "CCR_UPDATE"
    CCR_TERMINATE   = "CCR_TERMINATE"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class DiameterSessionKPI:
    # Base protocol
    cer_rtt_ms: float = 0.0    # CER → CEA round-trip
    dwr_rtt_ms: float = 0.0    # DWR → DWA round-trip (0 if no watchdog)
    dpr_rtt_ms: float = 0.0    # DPR → DPA round-trip (0 if skipped)
    rar_count:  int   = 0      # number of server-initiated RARs handled
    # S6a
    air_rtt_ms: float = 0.0    # AIR → AIA round-trip
    ulr_rtt_ms: float = 0.0    # ULR → ULA round-trip
    pur_rtt_ms: float = 0.0    # PUR → PUA round-trip (0 if skipped)
    # Gx
    ccr_i_rtt_ms: float = 0.0  # CCR-Initial → CCA-Initial
    ccr_u_rtt_ms: float = 0.0  # CCR-Update → CCA-Update
    ccr_t_rtt_ms: float = 0.0  # CCR-Termination → CCA-Termination
    # common
    total_ms: float = 0.0      # wall-clock IDLE → COMPLETED

    def as_dict(self) -> dict:
        return {k: round(v, 2) if isinstance(v, float) else v
                for k, v in self.__dict__.items()}


# ── TCP helper ────────────────────────────────────────────────────────────────

class _TCPExchange:
    """Minimal TCP client for a single Diameter request/answer exchange."""

    def __init__(self, host: str, port: int, timeout: float):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock.settimeout(timeout)
        self._sock.connect((host, port))

    def send(self, data: bytes) -> None:
        self._sock.sendall(data)
        increment_packets()

    def recv_message(self, bufsize: int = 65536) -> Optional[bytes]:
        """
        Read one Diameter message.  The first 4 bytes contain the total
        message length (bytes 1-3 = 3-byte big-endian length field at
        offset 1), so we read the 20-byte header first, then the rest.
        """
        # Read fixed 20-byte header
        header = self._recv_exactly(20)
        if not header:
            return None
        total_len = struct.unpack_from(">I", b"\x00" + header[1:4])[0]
        body = self._recv_exactly(total_len - 20)
        if body is None:
            return None
        return header + body

    def _recv_exactly(self, n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self._sock.recv(n - len(buf))
            except socket.timeout:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def exchange(self, request: bytes) -> tuple[Optional[bytes], FlowResult]:
        try:
            self.send(request)
            data = self.recv_message()
            if data:
                return data, FlowResult.OK
            return None, FlowResult.TIMEOUT
        except ConnectionRefusedError:
            return None, FlowResult.ERROR
        except socket.timeout:
            return None, FlowResult.TIMEOUT
        except OSError as exc:
            log("ERROR", "Diameter-TCP", str(exc))
            return None, FlowResult.ERROR

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


# ── State machine ─────────────────────────────────────────────────────────────

class DiameterStateMachine:
    """
    Diameter session state machine for one UE / subscriber.

    Parameters
    ----------
    target_ip    : IP address of HSS (S6a) or PCRF (Gx)
    port         : TCP port (default 3868)
    interface    : "s6a" or "gx"
    imsi         : subscriber IMSI (15 digits)
    apn          : APN (Gx only)
    mcc / mnc    : PLMN identifiers (S6a only)
    origin_host  : Diameter Origin-Host (this node's FQDN or IP)
    origin_realm : Diameter Origin-Realm
    dest_realm   : Diameter Destination-Realm
    dest_host    : Diameter Destination-Host (optional; omit for realm routing)
    skip_purge   : S6a: skip PUR/PUA step (default False)
    ccr_updates  : Gx: number of CCR-Update messages to send (default 1)
    ue_ip        : Gx: UE's allocated IP for Framed-IP-Address AVP
    timeout      : per-exchange socket timeout (seconds)
    strict       : abort on first timeout/error (default False = sim mode)
    """

    COMPONENT = "Diameter"

    def __init__(self,
                 target_ip:     str,
                 port:          int   = 3868,
                 interface:     str   = "s6a",
                 imsi:          str   = "001010000000001",
                 apn:           str   = "internet",
                 mcc:           str   = "001",
                 mnc:           str   = "01",
                 origin_host:   str   = "mme.mnc001.mcc001.3gppnetwork.org",
                 origin_realm:  str   = "mnc001.mcc001.3gppnetwork.org",
                 dest_realm:    str   = "mnc001.mcc001.3gppnetwork.org",
                 dest_host:     str   = "",
                 skip_purge:    bool  = False,
                 ccr_updates:   int   = 1,
                 ue_ip:         str   = "",
                 send_watchdog: bool  = True,   # send DWR/DWA after CER/CEA
                 send_dpr:      bool  = True,   # send DPR/DPA before closing
                 timeout:       float = 5.0,
                 strict:        bool  = False,
                 ue_id:         str   = ""):
        self.target_ip     = target_ip
        self.port          = port
        self.interface     = interface.lower()
        self.imsi          = imsi
        self.apn           = apn
        self.mcc           = mcc
        self.mnc           = mnc
        self.origin_host   = origin_host
        self.origin_realm  = origin_realm
        self.dest_realm    = dest_realm
        self.dest_host     = dest_host
        self.skip_purge    = skip_purge
        self.ccr_updates   = max(0, int(ccr_updates))
        self.ue_ip         = ue_ip
        self.send_watchdog = send_watchdog
        self.send_dpr      = send_dpr
        self.timeout       = timeout
        self.strict        = strict
        self.ue_id         = ue_id or "IMSI-%s" % imsi

        self.state      = DiameterState.IDLE
        self.kpi        = DiameterSessionKPI()
        self._seq       = 1
        self._host_ip   = "127.0.0.1"   # resolved at connect time

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the full Diameter session lifecycle for the configured interface.
        Returns True if all requests were accepted (or simulated in non-strict mode).
        """
        t0 = time.monotonic()
        try:
            if self.interface == "s6a":
                ok = self._run_s6a()
            elif self.interface == "gx":
                ok = self._run_gx()
            else:
                log("ERROR", self.COMPONENT,
                    f"[{self.ue_id}] Unknown interface '{self.interface}'"
                    f" — use 's6a' or 'gx'")
                self._trans(DiameterState.ERROR, f"unknown interface")
                return False
        except Exception as exc:
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] Unhandled: {exc}")
            self._trans(DiameterState.ERROR, str(exc))
            ok = False
        finally:
            self.kpi.total_ms = (time.monotonic() - t0) * 1000

        return ok

    # ── Base protocol helpers ──────────────────────────────────────────────────

    def _do_cer_cea(self, conn: "_TCPExchange", app_id: int) -> bool:
        """
        RFC 6733 §5.3 — Capabilities Exchange.
        Must be the first exchange on every new Diameter TCP connection.
        Returns True if CEA received (or simulated).
        """
        from engines.protocols.diameter import (
            capabilities_exchange_request, APP_BASE, DIAMETER_SUCCESS, RESULT_NAMES,
        )
        self._trans(DiameterState.CER_CEA, "sending CER (Cmd 257)")

        cer = capabilities_exchange_request(
            origin_host  = self.origin_host,
            origin_realm = self.origin_realm,
            host_ip      = self._host_ip,
            app_id       = app_id,
        )
        capture("Diameter-Base", self.target_ip, self.port, cer, {
            "direction": "TX", "msg": "CER (257)",
            "origin_host": self.origin_host, "app_id": str(app_id),
        })
        t = time.monotonic()
        data, result = conn.exchange(cer)
        self.kpi.cer_rtt_ms = (time.monotonic() - t) * 1000
        self._seq += 1

        if data:
            from engines.protocols.diameter import parse_response
            rsp = parse_response(data)
            rc  = rsp.get("result_code", DIAMETER_SUCCESS)
            rc_name = RESULT_NAMES.get(rc, "code=%s" % rc)
            capture("Diameter-Base", self.target_ip, self.port, data, {
                "direction": "RX", "msg": "CEA (257)", "result": rc_name,
            })
            self._trans(DiameterState.OPEN,
                        "CEA  result=%s  rtt=%.1fms" % (rc_name, self.kpi.cer_rtt_ms))
            if rc != DIAMETER_SUCCESS and self.strict:
                self._trans(DiameterState.ERROR, "CEA rejected: %s" % rc_name)
                return False
        else:
            # No response — sim mode: assume OPEN
            self._trans(DiameterState.OPEN, "CEA (sim-mode, no response)")
            if self.strict and result == FlowResult.TIMEOUT:
                self._trans(DiameterState.ERROR, "CER timeout")
                return False

        log("DEBUG", self.COMPONENT,
            "[%s] CER/CEA complete  rtt=%.1fms" % (self.ue_id, self.kpi.cer_rtt_ms))
        return True

    def _do_dwr_dwa(self, conn: "_TCPExchange") -> None:
        """
        RFC 6733 §5.5 — Device Watchdog exchange.
        Optional periodic liveness check; called once per session here.
        """
        from engines.protocols.diameter import device_watchdog_request
        self._trans(DiameterState.WATCHDOG, "sending DWR (Cmd 280)")

        dwr = device_watchdog_request(
            origin_host  = self.origin_host,
            origin_realm = self.origin_realm,
        )
        capture("Diameter-Base", self.target_ip, self.port, dwr, {
            "direction": "TX", "msg": "DWR (280)",
        })
        t = time.monotonic()
        data, _ = conn.exchange(dwr)
        self.kpi.dwr_rtt_ms = (time.monotonic() - t) * 1000
        self._seq += 1

        if data:
            capture("Diameter-Base", self.target_ip, self.port, data, {
                "direction": "RX", "msg": "DWA (280)",
                "rtt_ms": round(self.kpi.dwr_rtt_ms, 1),
            })
        log("DEBUG", self.COMPONENT,
            "[%s] DWR/DWA  rtt=%.1fms" % (self.ue_id, self.kpi.dwr_rtt_ms))

    def _do_dpr_dpa(self, conn: "_TCPExchange") -> None:
        """RFC 6733 §5.4 — Disconnect Peer (graceful session termination)."""
        from engines.protocols.diameter import disconnect_peer_request
        self._trans(DiameterState.DISCONNECTING, "sending DPR (Cmd 282)")

        dpr = disconnect_peer_request(
            origin_host  = self.origin_host,
            origin_realm = self.origin_realm,
            cause        = 0,   # REBOOTING
        )
        capture("Diameter-Base", self.target_ip, self.port, dpr, {
            "direction": "TX", "msg": "DPR (282)",
        })
        t = time.monotonic()
        data, _ = conn.exchange(dpr)
        self.kpi.dpr_rtt_ms = (time.monotonic() - t) * 1000
        self._seq += 1

        if data:
            capture("Diameter-Base", self.target_ip, self.port, data, {
                "direction": "RX", "msg": "DPA (282)",
                "rtt_ms": round(self.kpi.dpr_rtt_ms, 1),
            })

    def _check_and_handle_rar(self, conn: "_TCPExchange",
                               data: bytes) -> bool:
        """
        Check if an inbound message is a server-initiated RAR (Cmd 258, R=1).
        If so, send RAA and return True so the caller can re-receive.
        """
        if len(data) < 8:
            return False
        flags    = data[4]
        cmd_bytes = data[5:8]
        cmd_code = struct.unpack(">I", b"\x00" + cmd_bytes)[0]
        is_req   = bool(flags & 0x80)
        if cmd_code != 258 or not is_req:
            return False

        # Extract Session-Id for the RAA
        from engines.protocols.diameter import (
            reauth_answer, parse_response, DIAMETER_SUCCESS, AVP_SESSION_ID,
        )
        parsed = parse_response(data)
        session_avp = parsed.get("avps", {}).get(263, b"")
        session_id  = session_avp.decode("utf-8", errors="replace")

        self._trans(DiameterState.REAUTH,
                    "RAR received  session=%s" % (session_id[:40] or "(no ID)"))
        self.kpi.rar_count += 1
        capture("Diameter-Base", self.target_ip, self.port, data, {
            "direction": "RX", "msg": "RAR (258)", "session_id": session_id,
        })

        raa = reauth_answer(
            origin_host  = self.origin_host,
            origin_realm = self.origin_realm,
            session_id   = session_id,
            result_code  = DIAMETER_SUCCESS,
        )
        conn.send(raa)
        capture("Diameter-Base", self.target_ip, self.port, raa, {
            "direction": "TX", "msg": "RAA (258)", "result": "DIAMETER_SUCCESS",
        })
        return True

    # ── S6a flow ───────────────────────────────────────────────────────────────

    def _run_s6a(self) -> bool:
        from engines.protocols.diameter import (
            authentication_info_request,
            update_location_request,
            purge_ue_request,
            parse_response,
            DIAMETER_SUCCESS,
            RESULT_NAMES,
        )

        try:
            conn = _TCPExchange(self.target_ip, self.port, self.timeout)
            # Capture routable local IP for Host-IP-Address AVP
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((self.target_ip, 1))
                self._host_ip = s.getsockname()[0]
                s.close()
            except Exception:
                self._host_ip = "127.0.0.1"
        except (ConnectionRefusedError, OSError) as exc:
            log("WARNING", self.COMPONENT,
                "[%s] TCP connect failed: %s" % (self.ue_id, exc))
            if self.strict:
                self._trans(DiameterState.ERROR, "connect failed")
                return False
            # Simulate the full flow without a real server
            return self._simulate_s6a()

        ok = True
        with conn._sock:
            # ── 0. CER → CEA (mandatory first exchange) ───────────────────────
            if not self._do_cer_cea(conn, app_id=APP_S6A):
                return False

            # ── DWR → DWA (optional watchdog after capabilities exchange) ─────
            if self.send_watchdog:
                self._do_dwr_dwa(conn)

            # ── 1. AIR → AIA ─────────────────────────────────────────────────
            self._trans(DiameterState.AUTH_INFO, "sending AIR")
            air = authentication_info_request(
                imsi=self.imsi, origin_host=self.origin_host,
                origin_realm=self.origin_realm, dest_realm=self.dest_realm,
                dest_host=self.dest_host, mcc=self.mcc, mnc=self.mnc,
                seq=self._seq,
            )
            capture("Diameter-S6a", self.target_ip, self.port, air, {
                "direction": "TX", "msg": "AIR (318)", "imsi": self.imsi,
            })
            t = time.monotonic()
            data, result = conn.exchange(air)
            self.kpi.air_rtt_ms = (time.monotonic() - t) * 1000
            self._seq += 1

            if data:
                rsp = parse_response(data)
                rc  = rsp.get("result_code")
                rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                capture("Diameter-S6a", self.target_ip, self.port, data, {
                    "direction": "RX", "msg": "AIA (318)", "result": rc_name,
                })
                if rc != DIAMETER_SUCCESS and self.strict:
                    self._trans(DiameterState.ERROR, f"AIA {rc_name}")
                    return False
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] AIA  result={rc_name}"
                    f"  rtt={self.kpi.air_rtt_ms:.1f}ms")
            elif result == FlowResult.TIMEOUT:
                if self.strict:
                    self._trans(DiameterState.ERROR, "AIR timeout")
                    return False
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] AIR timeout (sim-mode)")

            # ── 2. ULR → ULA ─────────────────────────────────────────────────
            self._trans(DiameterState.LOCATION_UPDATE, "sending ULR")
            ulr = update_location_request(
                imsi=self.imsi, origin_host=self.origin_host,
                origin_realm=self.origin_realm, dest_realm=self.dest_realm,
                dest_host=self.dest_host, mcc=self.mcc, mnc=self.mnc,
                seq=self._seq,
            )
            capture("Diameter-S6a", self.target_ip, self.port, ulr, {
                "direction": "TX", "msg": "ULR (316)", "imsi": self.imsi,
            })
            t = time.monotonic()
            data, result = conn.exchange(ulr)
            self.kpi.ulr_rtt_ms = (time.monotonic() - t) * 1000
            self._seq += 1

            if data:
                rsp = parse_response(data)
                rc  = rsp.get("result_code")
                rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                capture("Diameter-S6a", self.target_ip, self.port, data, {
                    "direction": "RX", "msg": "ULA (316)", "result": rc_name,
                })
                if rc != DIAMETER_SUCCESS and self.strict:
                    self._trans(DiameterState.ERROR, f"ULA {rc_name}")
                    return False
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] ULA  result={rc_name}"
                    f"  rtt={self.kpi.ulr_rtt_ms:.1f}ms")
            elif result == FlowResult.TIMEOUT and self.strict:
                self._trans(DiameterState.ERROR, "ULR timeout")
                return False

            # ── 3. PUR → PUA (optional) ──────────────────────────────────────
            if not self.skip_purge:
                self._trans(DiameterState.PURGING, "sending PUR")
                pur = purge_ue_request(
                    imsi=self.imsi, origin_host=self.origin_host,
                    origin_realm=self.origin_realm, dest_realm=self.dest_realm,
                    dest_host=self.dest_host, seq=self._seq,
                )
                capture("Diameter-S6a", self.target_ip, self.port, pur, {
                    "direction": "TX", "msg": "PUR (321)", "imsi": self.imsi,
                })
                t = time.monotonic()
                data, result = conn.exchange(pur)
                self.kpi.pur_rtt_ms = (time.monotonic() - t) * 1000
                self._seq += 1

                if data:
                    rsp = parse_response(data)
                    rc  = rsp.get("result_code")
                    rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] PUA  result={rc_name}"
                        f"  rtt={self.kpi.pur_rtt_ms:.1f}ms")
                elif result == FlowResult.TIMEOUT:
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] PUR timeout (sim-mode)")

            # ── 4. DPR → DPA (graceful peer disconnect) ──────────────────────
            if self.send_dpr:
                self._do_dpr_dpa(conn)

        self._trans(DiameterState.COMPLETED,
                    "cer=%.1fms  air=%.1fms  ulr=%.1fms  total=%.0fms" % (
                        self.kpi.cer_rtt_ms, self.kpi.air_rtt_ms,
                        self.kpi.ulr_rtt_ms, self.kpi.total_ms))
        return ok

    def _simulate_s6a(self) -> bool:
        """Advance through S6a states with no real server (sim/load mode)."""
        self._trans(DiameterState.CER_CEA,         "CER (simulated)")
        self._trans(DiameterState.OPEN,             "OPEN (simulated)")
        self._trans(DiameterState.AUTH_INFO,        "AIR (simulated)")
        self._trans(DiameterState.LOCATION_UPDATE,  "ULR (simulated)")
        if not self.skip_purge:
            self._trans(DiameterState.PURGING,      "PUR (simulated)")
        self._trans(DiameterState.COMPLETED,        "simulated flow")
        return True

    # ── Gx flow ────────────────────────────────────────────────────────────────

    def _run_gx(self) -> bool:
        from engines.protocols.diameter import (
            credit_control_request,
            parse_response,
            CCR_INITIAL, CCR_UPDATE, CCR_TERMINATION,
            DIAMETER_SUCCESS,
            RESULT_NAMES,
        )

        try:
            conn = _TCPExchange(self.target_ip, self.port, self.timeout)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect((self.target_ip, 1))
                self._host_ip = s.getsockname()[0]
                s.close()
            except Exception:
                self._host_ip = "127.0.0.1"
        except (ConnectionRefusedError, OSError) as exc:
            log("WARNING", self.COMPONENT,
                "[%s] TCP connect failed: %s" % (self.ue_id, exc))
            if self.strict:
                self._trans(DiameterState.ERROR, "connect failed")
                return False
            return self._simulate_gx()

        ok = True
        ccr_num = 0
        with conn._sock:
            # ── 0. CER → CEA ─────────────────────────────────────────────────
            if not self._do_cer_cea(conn, app_id=APP_GX):
                return False

            if self.send_watchdog:
                self._do_dwr_dwa(conn)

            # ── CCR-Initial → CCA ─────────────────────────────────────────────
            self._trans(DiameterState.CCR_INITIAL, "sending CCR-Initial")
            ccr_i = credit_control_request(
                imsi=self.imsi, apn=self.apn,
                origin_host=self.origin_host, origin_realm=self.origin_realm,
                dest_realm=self.dest_realm, dest_host=self.dest_host,
                cc_request_type=CCR_INITIAL, cc_request_num=ccr_num,
                ue_ip=self.ue_ip, seq=self._seq,
            )
            capture("Diameter-Gx", self.target_ip, self.port, ccr_i, {
                "direction": "TX", "msg": "CCR-I (272)", "imsi": self.imsi,
            })
            t = time.monotonic()
            data, result = conn.exchange(ccr_i)
            self.kpi.ccr_i_rtt_ms = (time.monotonic() - t) * 1000
            self._seq += 1
            ccr_num += 1

            if data:
                rsp = parse_response(data)
                rc  = rsp.get("result_code")
                rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                capture("Diameter-Gx", self.target_ip, self.port, data, {
                    "direction": "RX", "msg": "CCA-I (272)", "result": rc_name,
                })
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] CCA-I  result={rc_name}"
                    f"  rtt={self.kpi.ccr_i_rtt_ms:.1f}ms")
                if rc != DIAMETER_SUCCESS and self.strict:
                    self._trans(DiameterState.ERROR, f"CCA-I {rc_name}")
                    return False
            elif result == FlowResult.TIMEOUT and self.strict:
                self._trans(DiameterState.ERROR, "CCR-I timeout")
                return False

            # ── CCR-Update(s) → CCA ───────────────────────────────────────────
            for u in range(self.ccr_updates):
                self._trans(DiameterState.CCR_UPDATE,
                            f"sending CCR-Update #{u+1}/{self.ccr_updates}")
                ccr_u = credit_control_request(
                    imsi=self.imsi, apn=self.apn,
                    origin_host=self.origin_host, origin_realm=self.origin_realm,
                    dest_realm=self.dest_realm, dest_host=self.dest_host,
                    cc_request_type=CCR_UPDATE, cc_request_num=ccr_num,
                    ue_ip=self.ue_ip, seq=self._seq,
                )
                t = time.monotonic()
                data, result = conn.exchange(ccr_u)
                self.kpi.ccr_u_rtt_ms = (time.monotonic() - t) * 1000
                self._seq += 1
                ccr_num += 1

                if data:
                    rsp = parse_response(data)
                    rc  = rsp.get("result_code")
                    rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] CCA-U#{u+1}  result={rc_name}"
                        f"  rtt={self.kpi.ccr_u_rtt_ms:.1f}ms")
                    if rc != DIAMETER_SUCCESS and self.strict:
                        self._trans(DiameterState.ERROR, f"CCA-U {rc_name}")
                        return False
                elif result == FlowResult.TIMEOUT and self.strict:
                    self._trans(DiameterState.ERROR, f"CCR-U#{u+1} timeout")
                    return False

            # ── CCR-Termination → CCA ─────────────────────────────────────────
            self._trans(DiameterState.CCR_TERMINATE, "sending CCR-Termination")
            ccr_t = credit_control_request(
                imsi=self.imsi, apn=self.apn,
                origin_host=self.origin_host, origin_realm=self.origin_realm,
                dest_realm=self.dest_realm, dest_host=self.dest_host,
                cc_request_type=CCR_TERMINATION, cc_request_num=ccr_num,
                ue_ip=self.ue_ip, seq=self._seq,
            )
            capture("Diameter-Gx", self.target_ip, self.port, ccr_t, {
                "direction": "TX", "msg": "CCR-T (272)", "imsi": self.imsi,
            })
            t = time.monotonic()
            data, result = conn.exchange(ccr_t)
            self.kpi.ccr_t_rtt_ms = (time.monotonic() - t) * 1000
            self._seq += 1

            if data:
                rsp = parse_response(data)
                rc  = rsp.get("result_code")
                rc_name = RESULT_NAMES.get(rc, f"code={rc}")
                capture("Diameter-Gx", self.target_ip, self.port, data, {
                    "direction": "RX", "msg": "CCA-T (272)", "result": rc_name,
                })
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] CCA-T  result={rc_name}"
                    f"  rtt={self.kpi.ccr_t_rtt_ms:.1f}ms")

            # ── DPR → DPA ────────────────────────────────────────────────────
            if self.send_dpr:
                self._do_dpr_dpa(conn)

        self._trans(DiameterState.COMPLETED,
                    "cer=%.1fms  ccr_i=%.1fms  ccr_u=%.1fms  ccr_t=%.1fms  total=%.0fms" % (
                        self.kpi.cer_rtt_ms, self.kpi.ccr_i_rtt_ms,
                        self.kpi.ccr_u_rtt_ms, self.kpi.ccr_t_rtt_ms,
                        self.kpi.total_ms))
        return ok

    def _simulate_gx(self) -> bool:
        """Advance through Gx states with no real server."""
        self._trans(DiameterState.CER_CEA,       "CER (simulated)")
        self._trans(DiameterState.OPEN,           "OPEN (simulated)")
        self._trans(DiameterState.CCR_INITIAL,    "CCR-I (simulated)")
        for i in range(self.ccr_updates):
            self._trans(DiameterState.CCR_UPDATE, "CCR-U#%d (simulated)" % (i + 1))
        self._trans(DiameterState.CCR_TERMINATE,  "CCR-T (simulated)")
        self._trans(DiameterState.COMPLETED,     "simulated flow")
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: DiameterState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new
