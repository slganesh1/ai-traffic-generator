"""
SMPP Session State Machine — SMPP v3.4

Models the ESME (External Short Messaging Entity) side of an SMPP session,
simulating an SMS gateway client connecting to an SMSC.

Protocol flow
─────────────
ESME                                SMSC
 │                                    │
 │── bind_transceiver ──────────────▶ │
 │◀─ bind_transceiver_resp ────────── │  (system_id echoed back)
 │                                    │
 │── submit_sm #1 ──────────────────▶ │  }
 │◀─ submit_sm_resp #1 ─────────────  │  } × submit_count
 │   …                                │  }
 │── submit_sm #N ──────────────────▶ │
 │◀─ submit_sm_resp #N ──────────────  │
 │                                    │
 │── enquire_link ──────────────────▶ │  (optional keep-alive)
 │◀─ enquire_link_resp ─────────────  │
 │                                    │
 │── unbind ────────────────────────▶ │
 │◀─ unbind_resp ───────────────────  │
 │                                    │

State diagram
─────────────
  IDLE → BINDING → BOUND → SUBMITTING → ENQUIRING → UNBINDING → COMPLETED

KPIs (SMPPSessionKPI)
──────────────────────
  bind_rtt_ms        — bind_transceiver → bind_transceiver_resp RTT
  submit_rtt_ms      — average submit_sm → submit_sm_resp RTT across all messages
  submit_accept_rate — fraction of submit_sm_resps with ESME_ROK (0.0–1.0)
  enquire_rtt_ms     — enquire_link RTT (0 if skipped)
  unbind_rtt_ms      — unbind → unbind_resp RTT
  total_ms           — wall-clock IDLE → COMPLETED
  messages_sent      — number of submit_sm PDUs sent
  messages_acked     — number of submit_sm_resp PDUs with ESME_ROK
"""

import socket
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets
from .base import FlowResult, log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class SMPPState(Enum):
    IDLE       = "IDLE"
    BINDING    = "BINDING"
    BOUND      = "BOUND"
    SUBMITTING = "SUBMITTING"
    ENQUIRING  = "ENQUIRING"
    UNBINDING  = "UNBINDING"
    COMPLETED  = "COMPLETED"
    ERROR      = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class SMPPSessionKPI:
    bind_rtt_ms:        float = 0.0
    submit_rtt_ms:      float = 0.0   # average over all submit_sm exchanges
    submit_accept_rate: float = 0.0   # fraction ESME_ROK / sent
    enquire_rtt_ms:     float = 0.0
    unbind_rtt_ms:      float = 0.0
    total_ms:           float = 0.0
    messages_sent:      int   = 0
    messages_acked:     int   = 0

    def as_dict(self) -> dict:
        return {
            "bind_rtt_ms":        round(self.bind_rtt_ms, 2),
            "submit_rtt_ms":      round(self.submit_rtt_ms, 2),
            "submit_accept_rate": round(self.submit_accept_rate, 4),
            "enquire_rtt_ms":     round(self.enquire_rtt_ms, 2),
            "unbind_rtt_ms":      round(self.unbind_rtt_ms, 2),
            "total_ms":           round(self.total_ms, 2),
            "messages_sent":      self.messages_sent,
            "messages_acked":     self.messages_acked,
        }


# ── TCP helpers ───────────────────────────────────────────────────────────────

SMPP_PORT = 2775


def _tcp_connect(host: str, port: int, timeout: float) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    s.connect((host, port))
    return s


def _send_recv(sock: socket.socket, data: bytes,
               timeout: float) -> tuple[bytes, FlowResult]:
    """Send one PDU and read the response."""
    try:
        sock.sendall(data)
        increment_packets()
        sock.settimeout(timeout)
        resp = sock.recv(65536)
        if resp:
            return resp, FlowResult.OK
        return b"", FlowResult.TIMEOUT
    except socket.timeout:
        return b"", FlowResult.TIMEOUT
    except OSError as exc:
        log("ERROR", "SMPP-TCP", str(exc))
        return b"", FlowResult.ERROR


# ── State machine ─────────────────────────────────────────────────────────────

class SMPPStateMachine:
    """
    SMPP ESME session state machine.

    Parameters
    ----------
    target_ip        : SMSC IP address
    port             : SMPP TCP port (default 2775)
    system_id        : ESME system identifier
    password         : ESME password
    system_type      : system type string (default "")
    source_addr      : source MSISDN / short code
    source_addr_ton  : TON for source address (default 1 = international)
    source_addr_npi  : NPI for source address (default 1 = ISDN/E.164)
    dest_addr_ton    : TON for destination
    dest_addr_npi    : NPI for destination
    message_template : SMS text template; {seq} replaced with sequence number
    submit_count     : number of submit_sm PDUs to send per session (default 1)
    dest_prefix      : destination number prefix; actual number = prefix+ue_index
    data_coding      : SMPP data_coding byte (default 0x00 = GSM)
    registered_delivery: 0=no receipt, 1=request receipt (default 1)
    send_enquire     : send enquire_link after all submits (default True)
    timeout          : per-exchange socket timeout (default 5.0)
    strict           : abort on bind failure (default False)
    ue_id            : label for log lines
    """

    COMPONENT = "SMPP"

    def __init__(self,
                 target_ip:           str,
                 port:                int   = SMPP_PORT,
                 system_id:           str   = "smpptest",
                 password:            str   = "password",
                 system_type:         str   = "",
                 source_addr:         str   = "12345",
                 source_addr_ton:     int   = 1,
                 source_addr_npi:     int   = 1,
                 dest_addr_ton:       int   = 1,
                 dest_addr_npi:       int   = 1,
                 message_template:    str   = "Test SMS {seq} from AI-TrafficGen",
                 submit_count:        int   = 1,
                 dest_prefix:         str   = "447",
                 data_coding:         int   = 0x00,
                 registered_delivery: int   = 0x01,
                 send_enquire:        bool  = True,
                 timeout:             float = 5.0,
                 strict:              bool  = False,
                 ue_id:               str   = "ue0",
                 ue_index:            int   = 0):
        self.target_ip           = target_ip
        self.port                = port
        self.system_id           = system_id
        self.password            = password
        self.system_type         = system_type
        self.source_addr         = source_addr
        self.source_addr_ton     = source_addr_ton
        self.source_addr_npi     = source_addr_npi
        self.dest_addr_ton       = dest_addr_ton
        self.dest_addr_npi       = dest_addr_npi
        self.message_template    = message_template
        self.submit_count        = max(1, int(submit_count))
        self.dest_prefix         = dest_prefix
        self.data_coding         = data_coding
        self.registered_delivery = registered_delivery
        self.send_enquire        = send_enquire
        self.timeout             = timeout
        self.strict              = strict
        self.ue_id               = ue_id
        self.ue_index            = ue_index

        self.state       = SMPPState.IDLE
        self.kpi         = SMPPSessionKPI()
        self._seq        = 1
        self._sock: Optional[socket.socket] = None
        self.smsc_system_id = ""

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute: TCP connect → bind → submit×N → enquire → unbind.
        Returns True on successful bind (or sim-mode without fatal error).
        """
        from engines.protocols.smpp import (
            bind_transceiver, submit_sm, enquire_link, unbind,
            parse_stream,
            CMD_BIND_TRANSCEIVER_RESP, CMD_SUBMIT_SM_RESP,
            CMD_ENQUIRE_LINK_RESP, CMD_UNBIND_RESP,
            CMD_NAMES, STATUS_NAMES,
            ESME_ROK,
        )

        t0 = time.monotonic()

        try:
            self._sock = _tcp_connect(self.target_ip, self.port, self.timeout)
        except (ConnectionRefusedError, OSError) as exc:
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}] Connect failed: {exc} — simulating flow")
            if self.strict:
                self._trans(SMPPState.ERROR, "connect failed")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False
            return self._simulate(t0)

        try:
            ok = self._run_session(
                bind_transceiver, submit_sm, enquire_link, unbind,
                parse_stream,
                CMD_BIND_TRANSCEIVER_RESP, CMD_SUBMIT_SM_RESP,
                CMD_ENQUIRE_LINK_RESP, CMD_UNBIND_RESP,
                STATUS_NAMES, ESME_ROK, t0,
            )
        finally:
            self._close()
            self.kpi.total_ms = (time.monotonic() - t0) * 1000

        return ok

    # ── Connected session ──────────────────────────────────────────────────────

    def _run_session(self, bind_transceiver, submit_sm, enquire_link, unbind,
                     parse_stream, CMD_BIND_TRANSCEIVER_RESP, CMD_SUBMIT_SM_RESP,
                     CMD_ENQUIRE_LINK_RESP, CMD_UNBIND_RESP,
                     STATUS_NAMES, ESME_ROK, t0) -> bool:

        # ── 1. Bind ───────────────────────────────────────────────────────────
        self._trans(SMPPState.BINDING,
                    f"system_id={self.system_id}")
        req = bind_transceiver(
            system_id   = self.system_id,
            password    = self.password,
            system_type = self.system_type,
            sequence_number = self._next_seq(),
        )
        capture("SMPP", self.target_ip, self.port, req, {
            "direction": "TX", "msg": "bind_transceiver",
            "system_id": self.system_id,
        })

        t = time.monotonic()
        resp, result = _send_recv(self._sock, req, self.timeout)
        self.kpi.bind_rtt_ms = (time.monotonic() - t) * 1000

        bound = False
        if resp:
            pdus = parse_stream(resp)
            for pdu in pdus:
                if pdu["command_id"] == CMD_BIND_TRANSCEIVER_RESP:
                    status = pdu["command_status"]
                    sname  = STATUS_NAMES.get(status, f"0x{status:08X}")
                    self.smsc_system_id = pdu.get("system_id", "")
                    capture("SMPP", self.target_ip, self.port, resp, {
                        "direction":   "RX",
                        "msg":         "bind_transceiver_resp",
                        "status":      sname,
                        "smsc_sysid":  self.smsc_system_id,
                    })
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] bind_resp  status={sname}"
                        f"  smsc={self.smsc_system_id}"
                        f"  rtt={self.kpi.bind_rtt_ms:.1f}ms")
                    if status == ESME_ROK:
                        bound = True
                    elif self.strict:
                        self._trans(SMPPState.ERROR, f"bind failed: {sname}")
                        return False
                    break
        elif result == FlowResult.TIMEOUT:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] bind timeout (sim-mode)")
            if self.strict:
                self._trans(SMPPState.ERROR, "bind timeout")
                return False

        self._trans(SMPPState.BOUND,
                    f"bound={bound}  rtt={self.kpi.bind_rtt_ms:.1f}ms")

        # ── 2. Submit SMS × N ─────────────────────────────────────────────────
        self._trans(SMPPState.SUBMITTING,
                    f"count={self.submit_count}")
        dest_number = f"{self.dest_prefix}{self.ue_index:010d}"
        submit_rtts  = []
        acked        = 0

        for i in range(self.submit_count):
            msg_text = self.message_template.format(
                seq=self._seq, ue=self.ue_index, n=i + 1)
            req = submit_sm(
                source_addr      = self.source_addr,
                destination_addr = dest_number,
                short_message    = msg_text,
                source_addr_ton  = self.source_addr_ton,
                source_addr_npi  = self.source_addr_npi,
                dest_addr_ton    = self.dest_addr_ton,
                dest_addr_npi    = self.dest_addr_npi,
                data_coding      = self.data_coding,
                registered_delivery = self.registered_delivery,
                sequence_number  = self._next_seq(),
            )
            capture("SMPP", self.target_ip, self.port, req, {
                "direction": "TX", "msg": "submit_sm",
                "src": self.source_addr, "dst": dest_number,
                "text": msg_text[:40],
            })

            t = time.monotonic()
            resp, result = _send_recv(self._sock, req, self.timeout)
            rtt = (time.monotonic() - t) * 1000
            submit_rtts.append(rtt)
            self.kpi.messages_sent += 1

            if resp:
                pdus = parse_stream(resp)
                for pdu in pdus:
                    if pdu["command_id"] == CMD_SUBMIT_SM_RESP:
                        status  = pdu["command_status"]
                        sname   = STATUS_NAMES.get(status, f"0x{status:08X}")
                        msg_id  = pdu.get("message_id", "")
                        log("DEBUG", self.COMPONENT,
                            f"[{self.ue_id}] submit_resp #{i+1}"
                            f"  status={sname}"
                            f"  msg_id={msg_id}"
                            f"  rtt={rtt:.1f}ms")
                        capture("SMPP", self.target_ip, self.port, resp, {
                            "direction": "RX", "msg": "submit_sm_resp",
                            "status": sname, "msg_id": msg_id,
                        })
                        if status == ESME_ROK:
                            acked += 1
                        break
            else:
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] submit_resp #{i+1} timeout (sim-mode)")

        self.kpi.messages_acked = acked
        self.kpi.submit_rtt_ms  = (sum(submit_rtts) / len(submit_rtts)
                                   if submit_rtts else 0.0)
        self.kpi.submit_accept_rate = (acked / self.submit_count
                                       if self.submit_count else 0.0)

        # ── 3. Enquire Link (keep-alive check) ────────────────────────────────
        if self.send_enquire:
            self._trans(SMPPState.ENQUIRING, "sending enquire_link")
            req = enquire_link(sequence_number=self._next_seq())
            capture("SMPP", self.target_ip, self.port, req, {
                "direction": "TX", "msg": "enquire_link",
            })
            t = time.monotonic()
            resp, result = _send_recv(self._sock, req, self.timeout)
            self.kpi.enquire_rtt_ms = (time.monotonic() - t) * 1000
            if resp:
                pdus = parse_stream(resp)
                for pdu in pdus:
                    if pdu["command_id"] == CMD_ENQUIRE_LINK_RESP:
                        log("DEBUG", self.COMPONENT,
                            f"[{self.ue_id}] enquire_link_resp"
                            f"  rtt={self.kpi.enquire_rtt_ms:.1f}ms")
                        break
            else:
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] enquire_link timeout (sim-mode)")

        # ── 4. Unbind ─────────────────────────────────────────────────────────
        self._trans(SMPPState.UNBINDING, "sending unbind")
        req = unbind(sequence_number=self._next_seq())
        capture("SMPP", self.target_ip, self.port, req, {
            "direction": "TX", "msg": "unbind",
        })
        t = time.monotonic()
        resp, result = _send_recv(self._sock, req, self.timeout)
        self.kpi.unbind_rtt_ms = (time.monotonic() - t) * 1000
        if resp:
            pdus = parse_stream(resp)
            for pdu in pdus:
                if pdu["command_id"] == CMD_UNBIND_RESP:
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] unbind_resp"
                        f"  rtt={self.kpi.unbind_rtt_ms:.1f}ms")
                    break

        self._trans(SMPPState.COMPLETED,
                    f"sent={self.kpi.messages_sent}"
                    f"  acked={acked}"
                    f"  avg_rtt={self.kpi.submit_rtt_ms:.1f}ms"
                    f"  total={self.kpi.total_ms:.0f}ms")
        return True

    # ── Simulation fallback ────────────────────────────────────────────────────

    def _simulate(self, t0: float) -> bool:
        self._trans(SMPPState.BINDING,    "bind (simulated)")
        self._trans(SMPPState.BOUND,      "bound (simulated)")
        self._trans(SMPPState.SUBMITTING, f"submit×{self.submit_count} (simulated)")
        self.kpi.messages_sent      = self.submit_count
        self.kpi.messages_acked     = self.submit_count
        self.kpi.submit_accept_rate = 1.0
        if self.send_enquire:
            self._trans(SMPPState.ENQUIRING, "enquire (simulated)")
        self._trans(SMPPState.UNBINDING,  "unbind (simulated)")
        self._trans(SMPPState.COMPLETED,  "simulated flow")
        self.kpi.total_ms = (time.monotonic() - t0) * 1000
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: SMPPState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq = (self._seq % 0x7FFFFFFF) + 1
        return seq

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
