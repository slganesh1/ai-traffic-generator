"""
NGAP / N2 State Machine — 3GPP TS 38.413 (Release 16)

Simulates the gNB side of the N2 interface toward the AMF.

Protocol flow
─────────────
gNB                                             AMF
 │                                               │
 │── NG Setup Request ────────────────────────▶  │  node-level (SCTP assoc)
 │◀─ NG Setup Response ────────────────────────  │
 │                                               │
 │── Initial UE Message (NAS: Reg Req) ───────▶  │  UE procedure begins
 │◀─ DL NAS Transport  (NAS: Auth Req) ────────  │
 │── UL NAS Transport  (NAS: Auth Rsp) ───────▶  │
 │◀─ DL NAS Transport  (NAS: Sec Mode Cmd) ─────  │
 │── UL NAS Transport  (NAS: Sec Mode Complete)▶  │
 │◀─ Initial Context Setup Request ────────────  │  AS security + bearers
 │── Initial Context Setup Response ──────────▶  │
 │◀─ DL NAS Transport  (NAS: Reg Accept) ───────  │
 │── UL NAS Transport  (NAS: Reg Complete) ────▶  │
 │◀─ PDU Session Resource Setup Request ────────  │  data bearer
 │── PDU Session Resource Setup Response ──────▶  │
 │── UE Context Release Request ──────────────▶  │  UE goes idle
 │◀─ UE Context Release Command ───────────────  │
 │── UE Context Release Complete ─────────────▶  │
 │                                               │

Transport
─────────
SCTP port 38412.  On platforms without SCTP (e.g. Windows), falls back
to TCP transparently.

strict=False (default):  advance state on timeout — load generation mode.
strict=True:             abort on first transport error.

KPIs (NGAPSessionKPI)
──────────────────────
  ng_setup_ms         — NG Setup RTT
  initial_ue_ms       — Initial UE → Initial Context Setup RTT
  context_setup_ms    — Initial Context Setup → Response RTT
  pdu_session_ms      — PDU Session Resource Setup RTT
  release_ms          — UE Context Release RTT
  total_ms            — wall-clock IDLE → COMPLETED
"""

import random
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


# ── State enum ────────────────────────────────────────────────────────────────

class NGAPState(Enum):
    IDLE             = "IDLE"
    NG_SETUP         = "NG_SETUP"
    ASSOCIATED       = "ASSOCIATED"
    INITIAL_UE       = "INITIAL_UE"
    NAS_EXCHANGE     = "NAS_EXCHANGE"
    CTX_SETUP        = "CTX_SETUP"
    REGISTERED       = "REGISTERED"
    PDU_SETUP        = "PDU_SETUP"
    ACTIVE           = "ACTIVE"
    RELEASING        = "RELEASING"
    COMPLETED        = "COMPLETED"
    ERROR            = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class NGAPSessionKPI:
    ng_setup_ms:      float = 0.0
    initial_ue_ms:    float = 0.0   # Initial UE → first AMF response
    context_setup_ms: float = 0.0   # Initial Context Setup → Response
    pdu_session_ms:   float = 0.0   # PDU Session Setup RTT
    release_ms:       float = 0.0   # UE Context Release RTT
    total_ms:         float = 0.0

    def as_dict(self) -> dict:
        return {k: round(v, 2) for k, v in self.__dict__.items()}


# ── SCTP / TCP transport ──────────────────────────────────────────────────────

NGAP_PORT = 38412

_IPPROTO_SCTP = getattr(socket, "IPPROTO_SCTP", None)


def _connect(host: str, port: int, timeout: float) -> tuple[socket.socket, str]:
    """
    Connect to host:port using SCTP if available, otherwise TCP.
    Returns (sock, transport_name).
    """
    if _IPPROTO_SCTP is not None:
        try:
            s = socket.socket(socket.AF_INET, _IPPROTO_SCTP)
            s.settimeout(timeout)
            s.connect((host, port))
            return s, "SCTP"
        except OSError:
            pass   # fall through to TCP

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    s.connect((host, port))
    return s, "TCP"


def _recv_message(sock: socket.socket, bufsize: int = 65536) -> Optional[bytes]:
    """
    Receive one NGAP PDU from the socket.
    NGAP has no explicit framing over SCTP (SCTP preserves message boundaries).
    Over TCP we read as much as available (best-effort).
    """
    try:
        data = sock.recv(bufsize)
        return data if data else None
    except socket.timeout:
        return None
    except OSError:
        return None


def _exchange(sock: socket.socket, request: bytes,
              timeout: float) -> tuple[Optional[bytes], FlowResult]:
    """Send request, wait for response. Returns (data, FlowResult)."""
    try:
        sock.sendall(request)
        increment_packets()
        sock.settimeout(timeout)
        data = _recv_message(sock)
        if data:
            return data, FlowResult.OK
        return None, FlowResult.TIMEOUT
    except socket.timeout:
        return None, FlowResult.TIMEOUT
    except OSError as exc:
        log("ERROR", "NGAP-Transport", str(exc))
        return None, FlowResult.ERROR


# ── NAS PDU stubs (minimal Registration Request for wrapping in NGAP) ─────────

def _nas_registration_request(imsi: str, mcc: str, mnc: str) -> bytes:
    """Minimal 5G NAS Registration Request (plain, no security)."""
    from engines.protocols.nas5g import registration_request
    return registration_request(imsi=imsi, mcc=mcc, mnc=mnc)


def _nas_authentication_response() -> bytes:
    """Minimal 5G NAS Authentication Response (RES*=zeros, no real USIM)."""
    from engines.protocols.nas5g import authentication_response
    return authentication_response(res_star=b"\x00" * 16)


def _nas_security_mode_complete(imeisv: str) -> bytes:
    """Minimal 5G NAS Security Mode Complete."""
    from engines.protocols.nas5g import security_mode_complete
    return security_mode_complete(imeisv)


def _nas_registration_complete() -> bytes:
    return bytes([0x7E, 0x00, 0x43])


# ── State machine ─────────────────────────────────────────────────────────────

class NGAPStateMachine:
    """
    NGAP N2 session state machine simulating the gNB side.

    Parameters
    ----------
    target_ip    : AMF IP address
    port         : NGAP port (default 38412)
    imsi         : subscriber IMSI (15 digits)
    mcc / mnc    : PLMN identifiers
    gnb_id       : gNB identifier (integer, default random)
    tac          : Tracking Area Code (default 1)
    imeisv       : UE IMEISV (default fixed value)
    timeout      : socket timeout per exchange (seconds)
    strict        : abort on first error (default False)
    ue_id        : label for log lines
    """

    COMPONENT = "NGAP"

    def __init__(self,
                 target_ip: str,
                 port:       int   = NGAP_PORT,
                 imsi:       str   = "001010000000001",
                 mcc:        str   = "001",
                 mnc:        str   = "01",
                 gnb_id:     int   = None,
                 tac:        int   = 1,
                 imeisv:     str   = "3569900000000001",
                 timeout:    float = 5.0,
                 strict:     bool  = False,
                 ue_id:      str   = ""):
        self.target_ip = target_ip
        self.port      = port
        self.imsi      = imsi
        self.mcc       = mcc
        self.mnc       = mnc
        self.gnb_id    = gnb_id if gnb_id is not None else random.randint(1, 0x3FFFFF)
        self.tac       = tac
        self.imeisv    = imeisv
        self.timeout   = timeout
        self.strict    = strict
        self.ue_id     = ue_id or f"IMSI-{imsi}"

        self.state        = NGAPState.IDLE
        self.kpi          = NGAPSessionKPI()
        self.ran_ue_id    = random.randint(1, 0xFFFF_FFFF)
        self.amf_ue_id    = 0      # assigned by AMF
        self._sock: Optional[socket.socket] = None
        self._transport   = "TCP"

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the full NGAP session lifecycle from the gNB perspective.
        Returns True on success (or simulation without fatal errors).
        """
        from engines.protocols.ngap import (
            ng_setup_request, initial_ue_message, uplink_nas_transport,
            initial_context_setup_response, pdu_session_resource_setup_response,
            ue_context_release_request, ue_context_release_complete,
            parse_pdu,
            PROC_NG_SETUP, PROC_INITIAL_CONTEXT_SETUP,
            PROC_DL_NAS_TRANSPORT, PROC_PDU_SESSION_SETUP,
            PROC_UE_CONTEXT_RELEASE,
            PROC_NAMES,
        )

        t0 = time.monotonic()

        # Connect
        try:
            self._sock, self._transport = _connect(
                self.target_ip, self.port, self.timeout)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Connected via {self._transport}"
                f" to {self.target_ip}:{self.port}")
        except (ConnectionRefusedError, OSError) as exc:
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}] Connect failed: {exc} — simulating flow")
            if self.strict:
                self._trans(NGAPState.ERROR, "connect failed")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False
            return self._simulate_full_flow(t0)

        try:
            ok = self._run_connected(parse_pdu, ng_setup_request,
                                     initial_ue_message, uplink_nas_transport,
                                     initial_context_setup_response,
                                     pdu_session_resource_setup_response,
                                     ue_context_release_request,
                                     ue_context_release_complete,
                                     PROC_NG_SETUP, PROC_INITIAL_CONTEXT_SETUP,
                                     PROC_DL_NAS_TRANSPORT, PROC_PDU_SESSION_SETUP,
                                     PROC_UE_CONTEXT_RELEASE,
                                     t0)
        finally:
            self._close()
            self.kpi.total_ms = (time.monotonic() - t0) * 1000

        return ok

    # ── Connected flow ─────────────────────────────────────────────────────────

    def _run_connected(self, parse_pdu, ng_setup_request, initial_ue_message,
                       uplink_nas_transport, initial_context_setup_response,
                       pdu_session_resource_setup_response,
                       ue_context_release_request, ue_context_release_complete,
                       PROC_NG_SETUP, PROC_INITIAL_CONTEXT_SETUP,
                       PROC_DL_NAS_TRANSPORT, PROC_PDU_SESSION_SETUP,
                       PROC_UE_CONTEXT_RELEASE, t0) -> bool:
        sock = self._sock

        # ── 1. NG Setup ───────────────────────────────────────────────────────
        self._trans(NGAPState.NG_SETUP, "sending NG Setup Request")
        req = ng_setup_request(mcc=self.mcc, mnc=self.mnc,
                               gnb_id=self.gnb_id, tac=self.tac)
        capture("NGAP", self.target_ip, self.port, req, {
            "direction": "TX", "msg": "NG Setup Request (21)",
            "gnb_id": self.gnb_id, "mcc": self.mcc, "mnc": self.mnc,
        })
        t = time.monotonic()
        data, result = _exchange(sock, req, self.timeout)
        self.kpi.ng_setup_ms = (time.monotonic() - t) * 1000

        if data:
            rsp = parse_pdu(data)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] NG Setup Response"
                f"  proc={rsp.get('proc_name')}"
                f"  rtt={self.kpi.ng_setup_ms:.1f}ms")
            capture("NGAP", self.target_ip, self.port, data, {
                "direction": "RX", "msg": "NG Setup Response (21)",
            })
        elif result == FlowResult.TIMEOUT and self.strict:
            self._trans(NGAPState.ERROR, "NG Setup timeout")
            return False
        else:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] NG Setup timeout (sim-mode)")

        self._trans(NGAPState.ASSOCIATED,
                    f"transport={self._transport}"
                    f"  rtt={self.kpi.ng_setup_ms:.1f}ms")

        # ── 2. Initial UE Message (NAS Registration Request) ─────────────────
        self._trans(NGAPState.INITIAL_UE, "sending Initial UE Message")
        nas_rr = _nas_registration_request(self.imsi, self.mcc, self.mnc)
        req = initial_ue_message(
            ran_ue_id=self.ran_ue_id, nas_pdu=nas_rr,
            mcc=self.mcc, mnc=self.mnc, tac=self.tac, gnb_id=self.gnb_id,
        )
        capture("NGAP", self.target_ip, self.port, req, {
            "direction": "TX", "msg": "Initial UE Message (15)",
            "ran_ue_id": self.ran_ue_id, "imsi": self.imsi,
        })

        t = time.monotonic()
        data, result = _exchange(sock, req, self.timeout)
        self.kpi.initial_ue_ms = (time.monotonic() - t) * 1000

        if data:
            rsp = parse_pdu(data)
            if rsp.get("amf_ue_ngap_id"):
                self.amf_ue_id = rsp["amf_ue_ngap_id"]
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] AMF response: {rsp.get('proc_name')}"
                f"  amf_ue_id={self.amf_ue_id}"
                f"  rtt={self.kpi.initial_ue_ms:.1f}ms")
        elif result == FlowResult.TIMEOUT and self.strict:
            self._trans(NGAPState.ERROR, "Initial UE timeout")
            return False
        else:
            self.amf_ue_id = random.randint(1, 0xFFFF_FFFF)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Initial UE timeout (sim-mode)"
                f"  amf_ue_id={self.amf_ue_id}")

        self._trans(NGAPState.NAS_EXCHANGE, "NAS auth/sec-mode exchange")

        # ── 3. NAS exchange loop (Auth + Security Mode) ───────────────────────
        # In simulation mode (no real AMF) this loop exits immediately.
        # With a real AMF, we receive DL NAS Transport messages and respond.
        nas_rounds = 0
        max_nas_rounds = 4
        while nas_rounds < max_nas_rounds:
            data = _recv_message(sock)
            if not data:
                break   # no more messages (real AMF would keep sending)

            rsp = parse_pdu(data)
            proc = rsp.get("proc_code")
            nas_pdu = rsp.get("nas_pdu", b"")
            if rsp.get("amf_ue_ngap_id"):
                self.amf_ue_id = rsp["amf_ue_ngap_id"]

            if proc == PROC_INITIAL_CONTEXT_SETUP:
                # Jump straight to context setup handling
                self._handle_context_setup(
                    sock, rsp, initial_context_setup_response,
                    uplink_nas_transport, capture, parse_pdu,
                    PROC_DL_NAS_TRANSPORT)
                break

            if proc == PROC_DL_NAS_TRANSPORT and nas_pdu:
                # Inspect NAS message type
                nas_type = nas_pdu[2] if len(nas_pdu) >= 3 else 0
                ul_nas = self._build_ul_nas_response(nas_type)
                if ul_nas is not None:
                    req = uplink_nas_transport(
                        amf_ue_id=self.amf_ue_id,
                        ran_ue_id=self.ran_ue_id,
                        nas_pdu=ul_nas,
                        mcc=self.mcc, mnc=self.mnc,
                        tac=self.tac, gnb_id=self.gnb_id,
                    )
                    sock.sendall(req)
                    increment_packets()
                    capture("NGAP", self.target_ip, self.port, req, {
                        "direction": "TX",
                        "msg": f"UL NAS Transport (46) nas_type=0x{nas_type:02X}",
                    })
            nas_rounds += 1

        # ── 4. Initial Context Setup (if not already handled in loop) ─────────
        if self.state == NGAPState.NAS_EXCHANGE:
            # We didn't receive the context setup in the loop — receive it now
            data = _recv_message(sock)
            if data:
                rsp = parse_pdu(data)
                if rsp.get("amf_ue_ngap_id"):
                    self.amf_ue_id = rsp["amf_ue_ngap_id"]
                t = time.monotonic()
                req = initial_context_setup_response(
                    amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
                sock.sendall(req)
                increment_packets()
                self.kpi.context_setup_ms = (time.monotonic() - t) * 1000
                capture("NGAP", self.target_ip, self.port, req, {
                    "direction": "TX",
                    "msg": "Initial Context Setup Response (14)",
                })
            else:
                # Simulate — send response immediately
                t = time.monotonic()
                req = initial_context_setup_response(
                    amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
                sock.sendall(req)
                increment_packets()
                self.kpi.context_setup_ms = (time.monotonic() - t) * 1000
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Context Setup simulated")

            self._trans(NGAPState.CTX_SETUP,
                        f"rtt={self.kpi.context_setup_ms:.1f}ms")

        self._trans(NGAPState.REGISTERED,
                    f"amf_ue_id={self.amf_ue_id}")

        # ── 5. PDU Session Resource Setup (optional AMF-initiated) ────────────
        self._trans(NGAPState.PDU_SETUP, "waiting for PDU Session Setup")
        data = _recv_message(sock)
        t = time.monotonic()
        if data:
            rsp = parse_pdu(data)
            req = pdu_session_resource_setup_response(
                amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
            sock.sendall(req)
            increment_packets()
            self.kpi.pdu_session_ms = (time.monotonic() - t) * 1000
            capture("NGAP", self.target_ip, self.port, req, {
                "direction": "TX",
                "msg": "PDU Session Resource Setup Response (29)",
            })
        else:
            # Simulate — no real PDU session resource exchange
            self.kpi.pdu_session_ms = 0.0
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] PDU Session Setup simulated (no response)")

        self._trans(NGAPState.ACTIVE, "bearer active")

        # ── 6. UE Context Release ─────────────────────────────────────────────
        self._trans(NGAPState.RELEASING,
                    "sending UE Context Release Request")
        req = ue_context_release_request(
            amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
        t = time.monotonic()
        data, result = _exchange(sock, req, self.timeout)
        capture("NGAP", self.target_ip, self.port, req, {
            "direction": "TX", "msg": "UE Context Release Request (42)",
        })

        if data:
            # AMF sends UE Context Release Command, we send Complete
            rsp = parse_pdu(data)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Release Command: {rsp.get('proc_name')}")
            complete = ue_context_release_complete(
                amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
            sock.sendall(complete)
            increment_packets()
        self.kpi.release_ms = (time.monotonic() - t) * 1000

        self._trans(NGAPState.COMPLETED,
                    f"ng_setup={self.kpi.ng_setup_ms:.1f}ms"
                    f"  ctx={self.kpi.context_setup_ms:.1f}ms"
                    f"  release={self.kpi.release_ms:.1f}ms")
        return True

    # ── Context setup helper ───────────────────────────────────────────────────

    def _handle_context_setup(self, sock, rsp, initial_context_setup_response,
                              uplink_nas_transport, capture, parse_pdu,
                              PROC_DL_NAS_TRANSPORT):
        """Send Initial Context Setup Response when we receive the request."""
        if rsp.get("amf_ue_ngap_id"):
            self.amf_ue_id = rsp["amf_ue_ngap_id"]
        t = time.monotonic()
        req = initial_context_setup_response(
            amf_ue_id=self.amf_ue_id, ran_ue_id=self.ran_ue_id)
        sock.sendall(req)
        increment_packets()
        self.kpi.context_setup_ms = (time.monotonic() - t) * 1000
        self._trans(NGAPState.CTX_SETUP,
                    f"amf_ue_id={self.amf_ue_id}"
                    f"  rtt={self.kpi.context_setup_ms:.1f}ms")
        capture("NGAP", self.target_ip, self.port, req, {
            "direction": "TX",
            "msg": "Initial Context Setup Response (14)",
            "amf_ue_id": self.amf_ue_id,
        })

    # ── NAS response builder ───────────────────────────────────────────────────

    def _build_ul_nas_response(self, nas_type: int) -> Optional[bytes]:
        """
        Given a NAS downlink message type, return the appropriate UL NAS response.
        Returns None if no response is needed.
        """
        NAS_AUTH_REQUEST   = 0x56
        NAS_IDENTITY_REQUEST = 0x5B
        NAS_SEC_MODE_CMD   = 0x5D
        NAS_REG_ACCEPT     = 0x42
        NAS_DL_NAS_TRANSPORT = 0x68

        if nas_type == NAS_AUTH_REQUEST:
            return _nas_authentication_response()
        elif nas_type == NAS_IDENTITY_REQUEST:
            from engines.protocols.nas5g import identity_response
            return identity_response(id_type="IMSI",
                                     imsi=self.imsi,
                                     mcc=self.mcc, mnc=self.mnc,
                                     imeisv=self.imeisv)
        elif nas_type == NAS_SEC_MODE_CMD:
            return _nas_security_mode_complete(self.imeisv)
        elif nas_type == NAS_REG_ACCEPT:
            return _nas_registration_complete()
        return None

    # ── Simulation fallback ────────────────────────────────────────────────────

    def _simulate_full_flow(self, t0: float) -> bool:
        """Advance through all states with no real server."""
        self._trans(NGAPState.NG_SETUP,     "NG Setup (simulated)")
        self._trans(NGAPState.ASSOCIATED,   "association (simulated)")
        self._trans(NGAPState.INITIAL_UE,   "Initial UE (simulated)")
        self._trans(NGAPState.NAS_EXCHANGE, "NAS exchange (simulated)")
        self._trans(NGAPState.CTX_SETUP,    "Context Setup (simulated)")
        self._trans(NGAPState.REGISTERED,   "registered (simulated)")
        self._trans(NGAPState.PDU_SETUP,    "PDU Session (simulated)")
        self._trans(NGAPState.ACTIVE,       "active (simulated)")
        self._trans(NGAPState.RELEASING,    "releasing (simulated)")
        self._trans(NGAPState.COMPLETED,    "simulated flow")
        self.kpi.total_ms = (time.monotonic() - t0) * 1000
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: NGAPState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _close(self) -> None:
        if self._sock is None:
            return
        try:
            self._sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        self._sock = None
