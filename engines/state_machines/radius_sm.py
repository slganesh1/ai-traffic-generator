"""
RADIUS AAA State Machine — RFC 2865 (Authentication) + RFC 2866 (Accounting)

Models the full NAS-side AAA lifecycle for one subscriber session:

  IDLE
    │  send Access-Request (PAP)        → port 1812
    ▼
  AUTHENTICATING
    │  recv Access-Accept               → extract Framed-IP-Address
    │  recv Access-Reject               → ERROR (strict) or COMPLETED (sim)
    │  recv Access-Challenge            → not implemented; treated as reject
    │  timeout                          → COMPLETED (sim) or ERROR (strict)
    ▼
  AUTHENTICATED
    │  send Accounting-Request (Start)  → port 1813
    ▼
  ACCT_START
    │  recv Accounting-Response
    ▼
  ACCT_ACTIVE                           ← session live (optional interim updates)
    │  [send Accounting-Request (Interim-Update)  × interim_count]
    │  send Accounting-Request (Stop)   → port 1813
    ▼
  ACCT_STOP
    │  recv Accounting-Response
    ▼
  COMPLETED

Transport
─────────
UDP.  Auth on port 1812, Accounting on port 1813.
Uses separate ephemeral sockets per exchange (standard NAS behaviour).
Each socket is bound to an ephemeral local port for correct response matching.

KPIs (RADIUSSessionKPI)
────────────────────────
  auth_rtt_ms      — Access-Request → Access-Accept/Reject RTT
  acct_start_ms    — Accounting-Start RTT
  acct_interim_ms  — last Accounting-Interim RTT (0 if none sent)
  acct_stop_ms     — Accounting-Stop RTT
  total_ms         — wall-clock IDLE → COMPLETED
  accepted         — True if server returned Access-Accept
"""

import os
import random
import socket
import struct
import time
from dataclasses import dataclass
from enum import Enum

from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets
from .base import FlowResult, log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class RADIUSState(Enum):
    IDLE           = "IDLE"
    AUTHENTICATING = "AUTHENTICATING"
    AUTHENTICATED  = "AUTHENTICATED"
    ACCT_START     = "ACCT_START"
    ACCT_ACTIVE    = "ACCT_ACTIVE"
    ACCT_INTERIM   = "ACCT_INTERIM"
    ACCT_STOP      = "ACCT_STOP"
    COMPLETED      = "COMPLETED"
    ERROR          = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class RADIUSSessionKPI:
    auth_rtt_ms:     float = 0.0   # Access-Request → Accept/Reject RTT
    acct_start_ms:   float = 0.0   # Accounting-Start RTT
    acct_interim_ms: float = 0.0   # last Interim-Update RTT (0 if none)
    acct_stop_ms:    float = 0.0   # Accounting-Stop RTT
    total_ms:        float = 0.0   # wall-clock IDLE → COMPLETED
    accepted:        bool  = False  # True = Access-Accept received

    def as_dict(self) -> dict:
        return {
            "auth_rtt_ms":     round(self.auth_rtt_ms, 2),
            "acct_start_ms":   round(self.acct_start_ms, 2),
            "acct_interim_ms": round(self.acct_interim_ms, 2),
            "acct_stop_ms":    round(self.acct_stop_ms, 2),
            "total_ms":        round(self.total_ms, 2),
            "accepted":        self.accepted,
        }


# ── UDP send/receive helpers ───────────────────────────────────────────────────

def _udp_exchange(target_ip: str, target_port: int,
                  pkt: bytes, timeout: float) -> tuple[bytes | None, FlowResult]:
    """Send one RADIUS packet and wait for the response on the same socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(timeout)
    sock.bind(("0.0.0.0", 0))
    try:
        sock.sendto(pkt, (target_ip, target_port))
        increment_packets()
        data, _ = sock.recvfrom(4096)
        return data, FlowResult.OK
    except socket.timeout:
        return None, FlowResult.TIMEOUT
    except OSError as exc:
        log("ERROR", "RADIUS-UDP", str(exc))
        return None, FlowResult.ERROR
    finally:
        sock.close()


# ── State machine ─────────────────────────────────────────────────────────────

class RADIUSStateMachine:
    """
    RADIUS AAA session state machine for one subscriber.

    Parameters
    ----------
    target_ip       : RADIUS server IP
    auth_port       : Authentication port (default 1812)
    acct_port       : Accounting port     (default 1813)
    username        : subscriber username (MSISDN, IMSI, MAC, …)
    password        : subscriber password (PAP)
    secret          : RADIUS shared secret
    nas_ip          : NAS IP to include in requests (default auto)
    nas_identifier  : NAS-Identifier string (default "AI-TrafficGen")
    calling_id      : Calling-Station-Id (e.g. UE MAC)
    called_id       : Called-Station-Id  (e.g. APN / SSID)
    nas_port_type   : NAS-Port-Type (default 19 = IEEE 802.11)
    framed_ip       : simulated UE IP for accounting (default "")
    interim_count   : number of Interim-Update records to send (default 0)
    interim_bytes   : bytes to report per interim as (UL, DL) octets
    session_time_s  : session duration to report in Accounting-Stop (default 60)
    timeout         : per-exchange UDP timeout (default 3.0)
    strict          : abort on Access-Reject or timeout (default False)
    ue_id           : label for log lines
    """

    COMPONENT = "RADIUS"

    def __init__(self,
                 target_ip:      str,
                 auth_port:      int   = 1812,
                 acct_port:      int   = 1813,
                 username:       str   = "user@example.com",
                 password:       str   = "password",
                 secret:         str   = "testing123",
                 nas_ip:         str   = "",
                 nas_identifier: str   = "AI-TrafficGen",
                 calling_id:     str   = "",
                 called_id:      str   = "",
                 nas_port_type:  int   = 19,   # IEEE 802.11
                 framed_ip:      str   = "",
                 interim_count:  int   = 0,
                 interim_bytes:  tuple[int, int] = (1_000_000, 5_000_000),
                 session_time_s: int   = 60,
                 timeout:        float = 3.0,
                 strict:         bool  = False,
                 ue_id:          str   = "ue0"):
        self.target_ip      = target_ip
        self.auth_port      = auth_port
        self.acct_port      = acct_port
        self.username       = username
        self.password       = password
        self.secret         = secret
        self.nas_ip         = nas_ip or self._local_ip(target_ip)
        self.nas_identifier = nas_identifier
        self.calling_id     = calling_id
        self.called_id      = called_id
        self.nas_port_type  = nas_port_type
        self.framed_ip      = framed_ip
        self.interim_count  = max(0, int(interim_count))
        self.interim_bytes  = interim_bytes
        self.session_time_s = session_time_s
        self.timeout        = timeout
        self.strict         = strict
        self.ue_id          = ue_id

        self.state      = RADIUSState.IDLE
        self.kpi        = RADIUSSessionKPI()
        self.session_id = self._gen_session_id()
        self._ident     = random.randint(0, 255)

    @staticmethod
    def _local_ip(target_ip: str) -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target_ip, 1))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "127.0.0.1"

    @staticmethod
    def _gen_session_id() -> str:
        return os.urandom(8).hex().upper()

    def _next_ident(self) -> int:
        self._ident = (self._ident + 1) & 0xFF
        return self._ident

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute: Access-Request → Accounting-Start → [Interim × N] → Accounting-Stop.
        Returns True if Access-Accept was received (or simulated in non-strict mode).
        """
        from engines.protocols.radius import (
            access_request, accounting_request_start,
            accounting_request_interim, accounting_request_stop,
            parse_response,
            CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT, CODE_ACCESS_CHALLENGE,
            CODE_NAMES,
        )

        t0 = time.monotonic()

        # ── 1. Authentication ─────────────────────────────────────────────────
        self._trans(RADIUSState.AUTHENTICATING,
                    f"sending Access-Request  user={self.username}")
        ident = self._next_ident()
        pkt, req_auth = access_request(
            username       = self.username,
            password       = self.password,
            secret         = self.secret,
            nas_ip         = self.nas_ip,
            nas_port       = 0,
            nas_identifier = self.nas_identifier,
            calling_id     = self.calling_id,
            called_id      = self.called_id,
            nas_port_type  = self.nas_port_type,
            identifier     = ident,
        )
        capture("RADIUS", self.target_ip, self.auth_port, pkt, {
            "direction":  "TX",
            "msg":        "Access-Request (1)",
            "username":   self.username,
            "nas_ip":     self.nas_ip,
            "auth_type":  "PAP",
        })

        t = time.monotonic()
        data, result = _udp_exchange(
            self.target_ip, self.auth_port, pkt, self.timeout)
        self.kpi.auth_rtt_ms = (time.monotonic() - t) * 1000

        if data:
            rsp = parse_response(data, req_auth, self.secret)
            code = rsp.get("code")
            code_name = CODE_NAMES.get(code, f"code={code}")
            capture("RADIUS", self.target_ip, self.auth_port, data, {
                "direction":   "RX",
                "msg":         f"{code_name} ({code})",
                "auth_valid":  str(rsp.get("auth_valid")),
                "framed_ip":   rsp.get("framed_ip") or "",
                "reply":       rsp.get("reply_message") or "",
            })
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] {code_name}"
                f"  auth_valid={rsp.get('auth_valid')}"
                f"  framed_ip={rsp.get('framed_ip')}"
                f"  rtt={self.kpi.auth_rtt_ms:.1f}ms")

            if code == CODE_ACCESS_ACCEPT:
                self.kpi.accepted = True
                if rsp.get("framed_ip"):
                    self.framed_ip = rsp["framed_ip"]
            elif code in (CODE_ACCESS_REJECT, CODE_ACCESS_CHALLENGE):
                if self.strict:
                    self._trans(RADIUSState.ERROR, f"auth {code_name}")
                    self.kpi.total_ms = (time.monotonic() - t0) * 1000
                    return False

        elif result == FlowResult.TIMEOUT:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Access-Request timeout (sim-mode)")
            if self.strict:
                self._trans(RADIUSState.ERROR, "auth timeout")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False
        else:   # ERROR
            if self.strict:
                self._trans(RADIUSState.ERROR, "auth transport error")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False

        self._trans(RADIUSState.AUTHENTICATED,
                    f"accepted={self.kpi.accepted}"
                    f"  rtt={self.kpi.auth_rtt_ms:.1f}ms")

        # ── 2. Accounting-Start ───────────────────────────────────────────────
        self._trans(RADIUSState.ACCT_START,
                    f"sending Accounting-Start  session={self.session_id}")
        ident = self._next_ident()
        pkt, req_auth = accounting_request_start(
            username       = self.username,
            session_id     = self.session_id,
            secret         = self.secret,
            nas_ip         = self.nas_ip,
            nas_identifier = self.nas_identifier,
            framed_ip      = self.framed_ip,
            nas_port_type  = self.nas_port_type,
            identifier     = ident,
        )
        capture("RADIUS", self.target_ip, self.acct_port, pkt, {
            "direction":  "TX",
            "msg":        "Accounting-Request Start (4)",
            "session_id": self.session_id,
        })

        t = time.monotonic()
        data, result = _udp_exchange(
            self.target_ip, self.acct_port, pkt, self.timeout)
        self.kpi.acct_start_ms = (time.monotonic() - t) * 1000

        if data:
            rsp = parse_response(data, req_auth, self.secret)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Acct-Start Response  "
                f"code={rsp.get('code_name')}  rtt={self.kpi.acct_start_ms:.1f}ms")
        else:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Acct-Start timeout (sim-mode)")

        self._trans(RADIUSState.ACCT_ACTIVE,
                    f"session active  rtt={self.kpi.acct_start_ms:.1f}ms")

        # ── 3. Interim-Update(s) (optional) ──────────────────────────────────
        ul_oct = self.interim_bytes[0]
        dl_oct = self.interim_bytes[1]
        interim_time = 0
        for i in range(self.interim_count):
            interim_time += self.session_time_s // max(1, self.interim_count)
            self._trans(RADIUSState.ACCT_INTERIM,
                        f"Interim #{i+1}/{self.interim_count}")
            ident = self._next_ident()
            pkt, req_auth = accounting_request_interim(
                username       = self.username,
                session_id     = self.session_id,
                secret         = self.secret,
                nas_ip         = self.nas_ip,
                input_octets   = ul_oct * (i + 1),
                output_octets  = dl_oct * (i + 1),
                session_time_s = interim_time,
                nas_identifier = self.nas_identifier,
                identifier     = ident,
            )
            t = time.monotonic()
            data, _ = _udp_exchange(
                self.target_ip, self.acct_port, pkt, self.timeout)
            self.kpi.acct_interim_ms = (time.monotonic() - t) * 1000
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Interim #{i+1}"
                f"  ul={ul_oct*(i+1)}B  dl={dl_oct*(i+1)}B"
                f"  rtt={self.kpi.acct_interim_ms:.1f}ms")

        # ── 4. Accounting-Stop ────────────────────────────────────────────────
        self._trans(RADIUSState.ACCT_STOP,
                    f"sending Accounting-Stop  session_time={self.session_time_s}s")
        ident = self._next_ident()
        pkt, req_auth = accounting_request_stop(
            username        = self.username,
            session_id      = self.session_id,
            secret          = self.secret,
            nas_ip          = self.nas_ip,
            nas_identifier  = self.nas_identifier,
            framed_ip       = self.framed_ip,
            session_time_s  = self.session_time_s,
            input_octets    = ul_oct * max(1, self.interim_count),
            output_octets   = dl_oct * max(1, self.interim_count),
            input_packets   = ul_oct // 1400,
            output_packets  = dl_oct // 1400,
            nas_port_type   = self.nas_port_type,
            identifier      = ident,
        )
        capture("RADIUS", self.target_ip, self.acct_port, pkt, {
            "direction":      "TX",
            "msg":            "Accounting-Request Stop (4)",
            "session_id":     self.session_id,
            "session_time_s": self.session_time_s,
        })

        t = time.monotonic()
        data, result = _udp_exchange(
            self.target_ip, self.acct_port, pkt, self.timeout)
        self.kpi.acct_stop_ms = (time.monotonic() - t) * 1000

        if data:
            rsp = parse_response(data, req_auth, self.secret)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Acct-Stop Response"
                f"  code={rsp.get('code_name')}"
                f"  rtt={self.kpi.acct_stop_ms:.1f}ms")
        else:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Acct-Stop timeout (sim-mode)")

        self.kpi.total_ms = (time.monotonic() - t0) * 1000
        self._trans(RADIUSState.COMPLETED,
                    f"accepted={self.kpi.accepted}"
                    f"  auth={self.kpi.auth_rtt_ms:.1f}ms"
                    f"  acct_start={self.kpi.acct_start_ms:.1f}ms"
                    f"  acct_stop={self.kpi.acct_stop_ms:.1f}ms"
                    f"  total={self.kpi.total_ms:.0f}ms")
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: RADIUSState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new
