"""
PFCP Session State Machine — 3GPP TS 29.244 (N4 interface)

Models the full SMF→UPF control-plane lifecycle for one PDU session:

  IDLE
    │  Association Setup Request  → Response   (node-level, SEID=0)
    ▼
  ASSOCIATING
    │  association accepted
    ▼
  ASSOCIATED
    │  Session Establishment Request → Response
    ▼
  ESTABLISHING                      (PDRs + FARs created in UPF)
    │  session accepted; UP assigns SEID
    ▼
  ESTABLISHED                       (user-plane ready; DL FAR=BUFFER)
    │  Session Modification Request → Response  (install DL GTP-U encap)
    ▼
  MODIFYING
    │  modification accepted
    ▼
  ACTIVE                            (bidirectional forwarding, GTP-U flowing)
    │  Session Deletion Request → Response
    ▼
  DELETING
    │  deletion accepted
    ▼
  COMPLETED

strict=False (default / load-gen mode):
  On timeout or transport error, advance state anyway using simulated values.
strict=True (compliance / interop mode):
  Abort on first failed exchange.

KPIs (PFCPSessionKPI)
──────────────────────
  assoc_rtt_ms   — Association Setup RTT
  estab_rtt_ms   — Session Establishment RTT
  mod_rtt_ms     — Session Modification RTT
  del_rtt_ms     — Session Deletion RTT
  total_ms       — wall-clock IDLE → COMPLETED
"""

import random
import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum

from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets
from .base import UDPTransceiver, FlowResult, log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class PFCPState(Enum):
    IDLE        = "IDLE"
    ASSOCIATING = "ASSOCIATING"
    ASSOCIATED  = "ASSOCIATED"
    ESTABLISHING = "ESTABLISHING"
    ESTABLISHED = "ESTABLISHED"
    MODIFYING   = "MODIFYING"
    ACTIVE      = "ACTIVE"
    DELETING    = "DELETING"
    COMPLETED   = "COMPLETED"
    ERROR       = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class PFCPSessionKPI:
    assoc_rtt_ms:  float = 0.0   # Association Setup RTT
    estab_rtt_ms:  float = 0.0   # Session Establishment RTT
    mod_rtt_ms:    float = 0.0   # Session Modification RTT
    del_rtt_ms:    float = 0.0   # Session Deletion RTT
    total_ms:      float = 0.0   # wall-clock IDLE → COMPLETED

    def as_dict(self) -> dict:
        return {k: round(v, 2) for k, v in self.__dict__.items()}


# ── PFCP UDP port ─────────────────────────────────────────────────────────────

PFCP_PORT = 8805


# ── State machine ─────────────────────────────────────────────────────────────

class PFCPStateMachine:
    """
    PFCP N4 session state machine for one PDU session (one UE).

    Parameters
    ----------
    target_ip    : UPF IP address
    local_ip     : SMF IP address (auto-detected if empty)
    ue_ip        : UE's allocated IP address (Framed-IP-Address in PDRs)
    gnb_ip       : gNB IP (for downlink GTP-U outer header; "" = defer to modify)
    gnb_teid     : gNB TEID for downlink (0 = buffer until modify step)
    access_net   : network instance label for access side (default "internet")
    core_net     : network instance label for core side (default "internet")
    timeout      : per-exchange UDP timeout (seconds, default 3.0)
    strict       : abort on first timeout (default False)
    ue_id        : label for log lines
    """

    COMPONENT = "PFCP"

    def __init__(self,
                 target_ip:   str,
                 local_ip:    str   = "",
                 ue_ip:       str   = "10.0.0.1",
                 gnb_ip:      str   = "",
                 gnb_teid:    int   = 0,
                 access_net:  str   = "internet",
                 core_net:    str   = "internet",
                 timeout:     float = 3.0,
                 strict:      bool  = False,
                 ue_id:       str   = "ue0"):
        self.target_ip  = target_ip
        self.local_ip   = local_ip
        self.ue_ip      = ue_ip
        self.gnb_ip     = gnb_ip
        self.gnb_teid   = gnb_teid
        self.access_net = access_net
        self.core_net   = core_net
        self.timeout    = timeout
        self.strict     = strict
        self.ue_id      = ue_id

        self.state   = PFCPState.IDLE
        self.kpi     = PFCPSessionKPI()

        # assigned during run
        self.cp_seid: int  = random.randint(1, 0xFFFF_FFFF_FFFF_FFFF)
        self.up_seid: int  = 0     # UPF assigns this in Session Estab Response
        self.up_ip:   str  = ""
        self._seq:    int  = random.randint(1, 0xFFFF)

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the complete PFCP N4 session lifecycle:
          Association Setup → Session Establishment → Session Modification
          → Session Deletion

        Returns True if all exchanges succeeded (or were simulated).
        """
        from engines.protocols.pfcp import (
            association_setup_request,
            session_establishment_request,
            session_modification_request,
            session_deletion_request,
            parse_response,
            CAUSE_REQUEST_ACCEPTED,
            CAUSE_NAMES,
            MSG_NAMES,
        )

        t0 = time.monotonic()

        with UDPTransceiver(self.target_ip, PFCP_PORT,
                            self.timeout, self.strict) as trx:

            if not self.local_ip:
                self.local_ip = trx.local_ip

            # ── 1. Association Setup ──────────────────────────────────────────
            self._trans(PFCPState.ASSOCIATING, "sending Association Setup Request")
            seq = self._next_seq()
            req = association_setup_request(self.local_ip, seq=seq)
            capture("PFCP", self.target_ip, PFCP_PORT, req, {
                "direction": "TX",
                "msg":       "Association Setup Request (5)",
                "local_ip":  self.local_ip,
            })

            t = time.monotonic()
            data, result = trx.exchange(req)
            self.kpi.assoc_rtt_ms = (time.monotonic() - t) * 1000

            if data:
                rsp  = parse_response(data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"cause={cause}")
                capture("PFCP", self.target_ip, PFCP_PORT, data, {
                    "direction": "RX",
                    "msg":       "Association Setup Response (6)",
                    "cause":     cause_name,
                })
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Assoc Response  {cause_name}"
                    f"  rtt={self.kpi.assoc_rtt_ms:.1f}ms")
                if cause != CAUSE_REQUEST_ACCEPTED and self.strict:
                    self._trans(PFCPState.ERROR, f"assoc rejected: {cause_name}")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False
            elif result == FlowResult.TIMEOUT:
                if self.strict:
                    self._trans(PFCPState.ERROR, "assoc timeout")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Assoc Setup timeout (sim-mode)")

            self._trans(PFCPState.ASSOCIATED,
                        f"rtt={self.kpi.assoc_rtt_ms:.1f}ms")

            # ── 2. Session Establishment ──────────────────────────────────────
            self._trans(PFCPState.ESTABLISHING,
                        f"sending Session Establishment Request"
                        f"  ue_ip={self.ue_ip}"
                        f"  cp_seid=0x{self.cp_seid:016X}")
            seq = self._next_seq()
            req = session_establishment_request(
                local_ip   = self.local_ip,
                cp_seid    = self.cp_seid,
                ue_ip      = self.ue_ip,
                gnb_ip     = self.gnb_ip or "0.0.0.0",
                gnb_teid   = self.gnb_teid,
                access_net = self.access_net,
                core_net   = self.core_net,
                seq        = seq,
            )
            capture("PFCP", self.target_ip, PFCP_PORT, req, {
                "direction": "TX",
                "msg":       "Session Establishment Request (50)",
                "ue_ip":     self.ue_ip,
                "cp_seid":   f"0x{self.cp_seid:016X}",
            })

            t = time.monotonic()
            data, result = trx.exchange(req)
            self.kpi.estab_rtt_ms = (time.monotonic() - t) * 1000

            if data:
                rsp   = parse_response(data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"cause={cause}")
                if rsp.get("up_seid"):
                    self.up_seid = rsp["up_seid"]
                    self.up_ip   = rsp.get("up_ip", self.target_ip)
                capture("PFCP", self.target_ip, PFCP_PORT, data, {
                    "direction": "RX",
                    "msg":       "Session Establishment Response (51)",
                    "cause":     cause_name,
                    "up_seid":   f"0x{self.up_seid:016X}",
                    "up_ip":     self.up_ip,
                })
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Estab Response  {cause_name}"
                    f"  up_seid=0x{self.up_seid:016X}"
                    f"  rtt={self.kpi.estab_rtt_ms:.1f}ms")
                if cause != CAUSE_REQUEST_ACCEPTED and self.strict:
                    self._trans(PFCPState.ERROR, f"estab rejected: {cause_name}")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False
            elif result == FlowResult.TIMEOUT:
                if self.strict:
                    self._trans(PFCPState.ERROR, "session estab timeout")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False
                # Simulate a UPF-assigned SEID
                self.up_seid = random.randint(1, 0xFFFF_FFFF_FFFF_FFFF)
                self.up_ip   = self.target_ip
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Estab timeout (sim-mode)"
                    f"  up_seid=0x{self.up_seid:016X}")

            self._trans(PFCPState.ESTABLISHED,
                        f"up_seid=0x{self.up_seid:016X}"
                        f"  rtt={self.kpi.estab_rtt_ms:.1f}ms")

            # ── 3. Session Modification (install DL GTP-U encap) ─────────────
            # Only send if we have a gNB TEID to install.
            # In load-gen mode with no real gNB, use a simulated TEID.
            dl_gnb_ip   = self.gnb_ip   or self.local_ip
            dl_gnb_teid = self.gnb_teid or random.randint(1, 0xFFFF_FFFF)

            self._trans(PFCPState.MODIFYING,
                        f"sending Session Modification Request"
                        f"  gnb={dl_gnb_ip} TEID=0x{dl_gnb_teid:08X}")
            seq = self._next_seq()
            req = session_modification_request(
                up_seid    = self.up_seid,
                gnb_ip     = dl_gnb_ip,
                gnb_teid   = dl_gnb_teid,
                access_net = self.access_net,
                seq        = seq,
            )
            capture("PFCP", self.target_ip, PFCP_PORT, req, {
                "direction": "TX",
                "msg":       "Session Modification Request (52)",
                "gnb_ip":    dl_gnb_ip,
                "gnb_teid":  f"0x{dl_gnb_teid:08X}",
                "up_seid":   f"0x{self.up_seid:016X}",
            })

            t = time.monotonic()
            data, result = trx.exchange(req)
            self.kpi.mod_rtt_ms = (time.monotonic() - t) * 1000

            if data:
                rsp   = parse_response(data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"cause={cause}")
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Mod Response  {cause_name}"
                    f"  rtt={self.kpi.mod_rtt_ms:.1f}ms")
                if cause != CAUSE_REQUEST_ACCEPTED and self.strict:
                    self._trans(PFCPState.ERROR, f"mod rejected: {cause_name}")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False
            elif result == FlowResult.TIMEOUT and self.strict:
                self._trans(PFCPState.ERROR, "session mod timeout")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False

            self._trans(PFCPState.ACTIVE,
                        f"DL encap installed  rtt={self.kpi.mod_rtt_ms:.1f}ms")

            # ── 4. Session Deletion ───────────────────────────────────────────
            self._trans(PFCPState.DELETING, "sending Session Deletion Request")
            seq = self._next_seq()
            req = session_deletion_request(up_seid=self.up_seid, seq=seq)
            capture("PFCP", self.target_ip, PFCP_PORT, req, {
                "direction": "TX",
                "msg":       "Session Deletion Request (54)",
                "up_seid":   f"0x{self.up_seid:016X}",
            })

            t = time.monotonic()
            data, result = trx.exchange(req)
            self.kpi.del_rtt_ms = (time.monotonic() - t) * 1000

            if data:
                rsp   = parse_response(data)
                cause = rsp.get("cause")
                cause_name = CAUSE_NAMES.get(cause, f"cause={cause}")
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Del Response  {cause_name}"
                    f"  rtt={self.kpi.del_rtt_ms:.1f}ms")
            elif result == FlowResult.TIMEOUT:
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Session Del timeout (sim-mode)")

        self.kpi.total_ms = (time.monotonic() - t0) * 1000
        self._trans(PFCPState.COMPLETED,
                    f"assoc={self.kpi.assoc_rtt_ms:.1f}ms"
                    f"  estab={self.kpi.estab_rtt_ms:.1f}ms"
                    f"  mod={self.kpi.mod_rtt_ms:.1f}ms"
                    f"  del={self.kpi.del_rtt_ms:.1f}ms"
                    f"  total={self.kpi.total_ms:.0f}ms")
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: PFCPState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFFFF
        return self._seq
