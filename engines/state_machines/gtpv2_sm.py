"""
GTPv2-C Session State Machine

Implements the full Create Session → Modify Bearer → Delete Session flow
per 3GPP TS 29.274.

State diagram:
  IDLE
    │  send Create Session Request (TEID=0, seq=N)
    ▼
  CREATING
    │  recv Create Session Response → extract SGW TEID + IP
    │  (or timeout → use simulated TEID in non-strict mode)
    ▼
  ACTIVE
    │  send Modify Bearer Request (SGW TEID, eNB TEID)
    ▼
  MODIFYING
    │  recv Modify Bearer Response
    ▼
  ESTABLISHED    (user-plane GTP-U traffic can flow here)
    │  send Delete Session Request (SGW TEID)
    ▼
  DELETING
    │  recv Delete Session Response
    ▼
  COMPLETED

Key compliance points:
  - Create Session Request uses TEID=0 (no context yet)
  - All subsequent messages use the SGW's TEID from the Create Session Response
  - F-TEID IE in Modify Bearer uses the eNB's new TEID (handover or bearer mod)
  - Delete Session Request must use the SGW TEID, not 0
"""

import random
import socket
import struct
import time
from enum import Enum
from typing import Callable, Optional

from orchestrator.logger import log
from orchestrator.capture import capture
from .base import UDPTransceiver, FlowResult, log_transition


def _validate(label: str, ue_id: str, pkt: bytes) -> None:
    """Run GTPv2Validator on *pkt* and log any issues."""
    try:
        from engines.protocols.gtpv2 import GTPv2Validator
        issues = GTPv2Validator.check(pkt)
        for issue in issues:
            sev = "WARNING" if issue.severity == "WARNING" else "ERROR"
            log(sev, "GTP-Valid", f"[{ue_id}] {label}: {issue}")
    except Exception as exc:  # never crash the flow
        log("WARNING", "GTP-Valid", f"[{ue_id}] validator error: {exc}")

# IE type codes (reuse from gtpv2.py)
IE_CAUSE          = 2
IE_FTEID          = 87
IE_EBI            = 73
IE_BEARER_CONTEXT = 93

# GTPv2 message types
MSG_CREATE_SESSION_RSP  = 33
MSG_MODIFY_BEARER_RSP   = 35
MSG_DELETE_SESSION_RSP  = 37

# Cause codes (TS 29.274 §8.4)
CAUSE_ACCEPTED              = 16
CAUSE_REQUEST_DENIED        = 17
CAUSE_CONTEXT_NOT_FOUND     = 64
CAUSE_INVALID_MESSAGE_FORMAT = 74

CAUSE_NAMES = {
    16: "Request Accepted",
    17: "Request Denied",
    18: "New PDN Type due to Network Preference",
    64: "Context Not Found",
    65: "Invalid Message Format",
    74: "Invalid Message Format",
}


class GTPState(Enum):
    IDLE        = "IDLE"
    CREATING    = "CREATING"
    ACTIVE      = "ACTIVE"
    MODIFYING   = "MODIFYING"
    ESTABLISHED = "ESTABLISHED"
    DELETING    = "DELETING"
    COMPLETED   = "COMPLETED"
    ERROR       = "ERROR"


# ── Response parser ───────────────────────────────────────────────────────────

def _parse(data: bytes) -> dict:
    """
    Parse a GTPv2 response message into a dict with decoded IE values.
    Returns {} on malformed input.
    """
    if len(data) < 8:
        return {}

    flags    = data[0]
    msg_type = data[1]
    has_teid = bool(flags & 0x08)

    if has_teid:
        if len(data) < 12:
            return {}
        teid = struct.unpack_from(">I", data, 4)[0]
        seq  = (data[8] << 16) | (data[9] << 8) | data[10]
        pos  = 12
    else:
        teid = 0
        seq  = (data[4] << 16) | (data[5] << 8) | data[6]
        pos  = 8

    result = {
        "msg_type":     msg_type,
        "teid":         teid,
        "seq":          seq,
        "cause":        None,
        "sgw_teid_c":   None,   # (teid, ip, iface) from F-TEID IE
        "bearer":       {},     # parsed bearer context
        "raw_ies":      {},
    }

    while pos + 4 <= len(data):
        ie_type = data[pos]
        ie_len  = struct.unpack_from(">H", data, pos + 1)[0]
        ie_inst = data[pos + 3] & 0x0F
        ie_val  = data[pos + 4: pos + 4 + ie_len]
        pos += 4 + ie_len
        result["raw_ies"][(ie_type, ie_inst)] = ie_val

        if ie_type == IE_CAUSE and ie_val:
            result["cause"] = ie_val[0]

        elif ie_type == IE_FTEID and len(ie_val) >= 5:
            v4    = bool(ie_val[0] & 0x80)
            iface = ie_val[0] & 0x3F
            teid_ = struct.unpack_from(">I", ie_val, 1)[0]
            ip_   = socket.inet_ntoa(ie_val[5:9]) if (v4 and len(ie_val) >= 9) else ""
            # SGW C-plane interfaces: 8 (S11/S4-SGW), 1 (S1-U SGW), 7 (S11-MME)
            if iface in (7, 8, 1, 5, 6, 30) and ie_inst in (0, 1):
                result["sgw_teid_c"] = (teid_, ip_, iface)

        elif ie_type == IE_BEARER_CONTEXT:
            result["bearer"] = _parse_bearer(ie_val)

    return result


def _parse_bearer(data: bytes) -> dict:
    """Parse inner IEs of a Bearer Context grouped IE."""
    result = {"ebi": None, "sgw_teid_u": None}
    pos = 0
    while pos + 4 <= len(data):
        ie_type = data[pos]
        ie_len  = struct.unpack_from(">H", data, pos + 1)[0]
        ie_val  = data[pos + 4: pos + 4 + ie_len]
        pos += 4 + ie_len
        if ie_type == IE_EBI and ie_val:
            result["ebi"] = ie_val[0] & 0x0F
        elif ie_type == IE_FTEID and len(ie_val) >= 9:
            v4   = bool(ie_val[0] & 0x80)
            t    = struct.unpack_from(">I", ie_val, 1)[0]
            ip   = socket.inet_ntoa(ie_val[5:9]) if v4 else ""
            result["sgw_teid_u"] = (t, ip)
    return result


# ── State machine ─────────────────────────────────────────────────────────────

class GTPv2StateMachine:
    """
    GTPv2-C session state machine for one UE.

    Usage:
        sm = GTPv2StateMachine("10.0.0.1", imsi="001010000000001")
        sm.run_full_flow()
    """

    def __init__(self,
                 target_ip:  str,
                 imsi:       str   = "001010000000001",
                 msisdn:     str   = "447000000001",
                 mcc:        str   = "001",
                 mnc:        str   = "01",
                 apn:        str   = "internet.mnc001.mcc001.gprs",
                 local_ip:   str   = "127.0.0.1",
                 timeout:    float = 3.0,
                 strict:     bool  = False):
        self.target_ip  = target_ip
        self.imsi       = imsi
        self.msisdn     = msisdn
        self.mcc        = mcc
        self.mnc        = mnc
        self.apn        = apn
        self.local_ip   = local_ip
        self.timeout    = timeout
        self.strict     = strict

        self.state       = GTPState.IDLE
        self.local_teid  = random.randint(1, 0xFFFF_FFFF)  # MME C-plane TEID
        self.sgw_teid_c  = 0      # SGW C-plane TEID (populated from CSR response)
        self.sgw_ip      = target_ip
        self.sgw_teid_u  = 0      # SGW U-plane TEID (from bearer context F-TEID)
        self.sgw_ip_u    = ""     # SGW U-plane IP  (from bearer context F-TEID)
        self.ue_ip       = ""     # UE IP assigned by PGW (from PAA IE, if present)
        self.ebi         = 5
        self._seq        = random.randint(1, 0xFFFF)
        self.ue_id       = f"IMSI-{imsi}"

    def _next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFF_FFFF
        return self._seq

    def _trans(self, new: GTPState, detail: str = ""):
        log_transition("GTP-SM", self.ue_id, self.state.value, new.value, detail)
        self.state = new

    def run_full_flow(self,
                      on_established: Optional[Callable[["GTPv2StateMachine"], None]] = None
                      ) -> bool:
        """
        Execute: Create Session → Modify Bearer → [on_established()] → Delete Session.

        on_established, if provided, is called after the bearer reaches ESTABLISHED
        (after Modify Bearer Response is received or simulated).  Use it to inject
        a GTP-U user-plane stream between setup and teardown:

            def _user_plane(sm):
                from engines.state_machines.gtpu_sm import GTPUEngine
                GTPUEngine(upf_ip   = sm.sgw_ip_u or sm.sgw_ip,
                           upf_teid = sm.sgw_teid_u or sm.sgw_teid_c,
                           ue_ip    = sm.ue_ip or "10.0.0.1").run_stream()

            sm.run_full_flow(on_established=_user_plane)

        Returns True if all requests were dispatched (responses are best-effort).
        """
        from engines.protocols.gtpv2 import (
            create_session_request, modify_bearer_request, delete_session_request
        )
        from orchestrator.kpi import kpi

        with UDPTransceiver(self.target_ip, 2123, self.timeout, self.strict) as trx:
            local_ip = trx.local_ip

            # ── 1. Create Session Request ─────────────────────────────────────
            self._trans(GTPState.CREATING, "sending Create Session Request")
            kpi.call_started(self.ue_id, "GTP")
            csr = create_session_request(
                imsi      = self.imsi,
                msisdn    = self.msisdn,
                mcc       = self.mcc,
                mnc       = self.mnc,
                apn       = self.apn,
                sender_ip = local_ip,
                enb_ip    = local_ip,
                teid_cp   = self.local_teid,
                seq       = self._next_seq(),
            )
            _validate("CSR", self.ue_id, csr)
            capture("GTP-C", self.target_ip, 2123, csr, {
                "direction": "TX",
                "msg_type":  "Create Session Request (32)",
                "state":     f"{GTPState.IDLE.value} → {GTPState.CREATING.value}",
                "imsi":      self.imsi,
                "apn":       self.apn,
                "local_teid": f"0x{self.local_teid:08X}",
                "compliance": "3GPP TS 29.274",
            })

            rsp_data, result = trx.exchange(csr)

            if rsp_data:
                _validate("CSR-rsp", self.ue_id, rsp_data)
                rsp = _parse(rsp_data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"unknown({cause})")
                if cause == CAUSE_ACCEPTED:
                    if rsp.get("sgw_teid_c"):
                        self.sgw_teid_c, self.sgw_ip, _ = rsp["sgw_teid_c"]
                    # Extract U-plane TEID from bearer context F-TEID IE
                    bearer = rsp.get("bearer", {})
                    if bearer.get("sgw_teid_u"):
                        self.sgw_teid_u, self.sgw_ip_u = bearer["sgw_teid_u"]
                    self._trans(GTPState.ACTIVE,
                                f"SGW-TEID-C=0x{self.sgw_teid_c:08X} "
                                f"SGW-TEID-U=0x{self.sgw_teid_u:08X}  cause={cause_name}")
                    capture("GTP-C", self.target_ip, 2123, rsp_data, {
                        "direction":  "RX",
                        "msg_type":   "Create Session Response (33)",
                        "cause":      cause_name,
                        "sgw_teid_c": f"0x{self.sgw_teid_c:08X}",
                        "sgw_teid_u": f"0x{self.sgw_teid_u:08X}",
                        "sgw_ip":     self.sgw_ip,
                        "sgw_ip_u":   self.sgw_ip_u or self.sgw_ip,
                    })
                else:
                    self._trans(GTPState.ERROR, f"CSR rejected: cause={cause_name}")
                    if self.strict:
                        kpi.call_ended(self.ue_id, "failed")
                        return False

            elif result == FlowResult.TIMEOUT:
                if self.strict:
                    log("WARNING", "GTP-SM",
                        f"[{self.ue_id}]  No CSR response (timeout {self.timeout}s) — aborting")
                    self._trans(GTPState.ERROR, "timeout")
                    return False
                else:
                    # Simulate SGW response — assign random TEID for flow continuation
                    self.sgw_teid_c = random.randint(1, 0xFFFF_FFFF)
                    self._trans(GTPState.ACTIVE,
                                f"no response (sim-mode)  SGW-TEID=0x{self.sgw_teid_c:08X}")

            # ── 2. Modify Bearer Request ──────────────────────────────────────
            self._trans(GTPState.MODIFYING, "sending Modify Bearer Request")
            mbr = modify_bearer_request(
                teid   = self.sgw_teid_c,
                enb_ip = local_ip,
                ebi    = self.ebi,
                seq    = self._next_seq(),
            )
            _validate("MBR", self.ue_id, mbr)
            capture("GTP-C", self.target_ip, 2123, mbr, {
                "direction":  "TX",
                "msg_type":   "Modify Bearer Request (34)",
                "state":      f"{GTPState.ACTIVE.value} → {GTPState.MODIFYING.value}",
                "sgw_teid":   f"0x{self.sgw_teid_c:08X}",
            })

            rsp_data, result = trx.exchange(mbr)

            if rsp_data:
                rsp   = _parse(rsp_data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"unknown({cause})")
                if cause == CAUSE_ACCEPTED:
                    self._trans(GTPState.ESTABLISHED, f"bearer active  cause={cause_name}")
                else:
                    log("WARNING", "GTP-SM",
                        f"[{self.ue_id}]  MBR rejected: {cause_name}")
                    self._trans(GTPState.ESTABLISHED, f"sim-mode despite rejection")
            else:
                self._trans(GTPState.ESTABLISHED, "no MBR response (sim-mode)")
            kpi.call_established(self.ue_id)

            # ── Optional: user-plane data phase ──────────────────────────────
            if on_established is not None:
                try:
                    on_established(self)
                except Exception as exc:
                    log("WARNING", "GTP-SM",
                        f"[{self.ue_id}] on_established callback error: {exc}")

            # ── 3. Delete Session Request ─────────────────────────────────────
            self._trans(GTPState.DELETING, "sending Delete Session Request")
            dsr = delete_session_request(
                teid = self.sgw_teid_c,
                ebi  = self.ebi,
                seq  = self._next_seq(),
            )
            _validate("DSR", self.ue_id, dsr)
            capture("GTP-C", self.target_ip, 2123, dsr, {
                "direction": "TX",
                "msg_type":  "Delete Session Request (36)",
                "state":     f"{GTPState.ESTABLISHED.value} → {GTPState.DELETING.value}",
                "sgw_teid":  f"0x{self.sgw_teid_c:08X}",
            })

            rsp_data, result = trx.exchange(dsr)

            if rsp_data:
                rsp   = _parse(rsp_data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"unknown({cause})")
                self._trans(GTPState.COMPLETED, f"cause={cause_name}")
            else:
                self._trans(GTPState.COMPLETED, "no response (sim-mode)")
            kpi.call_ended(self.ue_id, "completed")

        return True
