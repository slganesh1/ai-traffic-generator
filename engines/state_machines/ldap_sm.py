"""
LDAP Session State Machine — RFC 4511

Models a full LDAP client session for subscriber-directory load testing:

  IDLE
    │  TCP connect
    ▼
  BINDING
    │  BindRequest (simple DN+password or anonymous) → BindResponse
    ▼
  BOUND                          result_code=0 (success)
    │  SearchRequest             → SearchResultEntry × N → SearchResultDone
    ▼
  SEARCHING
    │  search complete
    ▼
  SEARCH_DONE
    │  [ModifyRequest → ModifyResponse]   (optional, if modify_attrs set)
    ▼
  MODIFYING   (skipped if no modify_attrs)
    │  modification complete
    ▼
  UNBINDING
    │  UnbindRequest (no response — RFC 4511 §4.3)
    │  TCP close
    ▼
  COMPLETED

Use-cases
─────────
  • HSS/AAA subscriber lookup: search by IMSI or MSISDN in dc=operator,dc=com
  • WiFi/RADIUS attribute fetch: search by MAC or username
  • Subscriber provisioning: search + modify (update service profile)
  • Pure authentication stress: Bind → Unbind (skip_search=True)

KPIs (LDAPSessionKPI)
──────────────────────
  bind_rtt_ms       — TCP connect + BindRequest → BindResponse
  search_rtt_ms     — SearchRequest → SearchResultDone RTT
  entries_returned  — number of SearchResultEntry messages received
  modify_rtt_ms     — ModifyRequest → ModifyResponse RTT (0 if skipped)
  total_ms          — wall-clock IDLE → COMPLETED
  bound             — True if Bind returned result_code=0
"""

import socket
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets
from .base import FlowResult, log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class LDAPState(Enum):
    IDLE        = "IDLE"
    BINDING     = "BINDING"
    BOUND       = "BOUND"
    SEARCHING   = "SEARCHING"
    SEARCH_DONE = "SEARCH_DONE"
    MODIFYING   = "MODIFYING"
    UNBINDING   = "UNBINDING"
    COMPLETED   = "COMPLETED"
    ERROR       = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class LDAPSessionKPI:
    bind_rtt_ms:      float = 0.0
    search_rtt_ms:    float = 0.0
    entries_returned: int   = 0
    modify_rtt_ms:    float = 0.0
    total_ms:         float = 0.0
    bound:            bool  = False

    def as_dict(self) -> dict:
        return {
            "bind_rtt_ms":      round(self.bind_rtt_ms, 2),
            "search_rtt_ms":    round(self.search_rtt_ms, 2),
            "entries_returned": self.entries_returned,
            "modify_rtt_ms":    round(self.modify_rtt_ms, 2),
            "total_ms":         round(self.total_ms, 2),
            "bound":            self.bound,
        }


# ── TCP helpers ───────────────────────────────────────────────────────────────

def _tcp_connect(host: str, port: int, timeout: float) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    s.connect((host, port))
    return s


def _recv_all(sock: socket.socket, timeout: float,
              bufsize: int = 65536) -> bytes:
    """
    Read all available LDAP response bytes within timeout.
    Loops until the socket times out (no more data).
    """
    sock.settimeout(timeout)
    buf = bytearray()
    while True:
        try:
            chunk = sock.recv(bufsize)
            if not chunk:
                break
            buf.extend(chunk)
            # Keep reading if there might be more messages (SearchResultEntry spam)
            sock.settimeout(0.1)
        except socket.timeout:
            break
        except OSError:
            break
    return bytes(buf)


def _send_recv(sock: socket.socket, data: bytes,
               timeout: float) -> tuple[bytes, FlowResult]:
    """Send request, collect all response bytes."""
    try:
        sock.sendall(data)
        increment_packets()
        resp = _recv_all(sock, timeout)
        if resp:
            return resp, FlowResult.OK
        return b"", FlowResult.TIMEOUT
    except socket.timeout:
        return b"", FlowResult.TIMEOUT
    except OSError as exc:
        log("ERROR", "LDAP-TCP", str(exc))
        return b"", FlowResult.ERROR


# ── State machine ─────────────────────────────────────────────────────────────

class LDAPStateMachine:
    """
    LDAP client session state machine for one subscriber lookup / modification.

    Parameters
    ----------
    target_ip       : LDAP server IP
    port            : TCP port (default 389)
    bind_dn         : Bind DN (e.g. "uid=admin,dc=example,dc=com"); "" = anonymous
    bind_password   : Bind password; "" = anonymous
    base_dn         : Search base DN
    search_filter   : pre-built filter bytes from ldap.filter_* helpers,
                      or None to use equality match on search_attr=search_value
    search_attr     : attribute to match in equality filter (default "uid")
    search_value    : value to match (default = ue_id)
    search_scope    : 0=base, 1=one-level, 2=whole-tree (default 2)
    return_attrs    : list of attribute names to return; [] = all
    modify_dn       : DN to modify; "" = skip modify step
    modify_ops      : list of (op_code, attr, [values]); see MOD_* constants
    skip_search     : if True, skip Search entirely (Bind-only stress test)
    timeout         : per-exchange TCP timeout (default 5.0)
    strict          : abort on bind failure (default False)
    ue_id           : label for log lines
    """

    COMPONENT = "LDAP"

    def __init__(self,
                 target_ip:      str,
                 port:           int   = 389,
                 bind_dn:        str   = "",
                 bind_password:  str   = "",
                 base_dn:        str   = "dc=example,dc=com",
                 search_filter:  bytes = None,
                 search_attr:    str   = "uid",
                 search_value:   str   = "",
                 search_scope:   int   = 2,
                 return_attrs:   list  = None,
                 modify_dn:      str   = "",
                 modify_ops:     list  = None,
                 skip_search:    bool  = False,
                 timeout:        float = 5.0,
                 strict:         bool  = False,
                 ue_id:          str   = "ue0"):
        self.target_ip     = target_ip
        self.port          = port
        self.bind_dn       = bind_dn
        self.bind_password = bind_password
        self.base_dn       = base_dn
        self.search_filter = search_filter
        self.search_attr   = search_attr
        self.search_value  = search_value or ue_id
        self.search_scope  = search_scope
        self.return_attrs  = return_attrs or []
        self.modify_dn     = modify_dn
        self.modify_ops    = modify_ops or []
        self.skip_search   = skip_search
        self.timeout       = timeout
        self.strict        = strict
        self.ue_id         = ue_id

        self.state = LDAPState.IDLE
        self.kpi   = LDAPSessionKPI()
        self._msg_id = 1
        self._sock: Optional[socket.socket] = None

    # ── Public entry point ─────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute: TCP connect → Bind → [Search] → [Modify] → Unbind → close.
        Returns True on successful Bind (or simulation mode without fatal error).
        """
        from engines.protocols.ldap import (
            bind_request_simple, bind_request_anonymous, unbind_request,
            search_request, modify_request,
            filter_equality, filter_present,
            parse_stream,
            RC_SUCCESS, RC_NAMES,
            SCOPE_WHOLE_TREE,
        )

        t0 = time.monotonic()

        # ── TCP Connect ───────────────────────────────────────────────────────
        try:
            self._sock = _tcp_connect(self.target_ip, self.port, self.timeout)
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] TCP connected to {self.target_ip}:{self.port}")
        except (ConnectionRefusedError, OSError) as exc:
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}] Connect failed: {exc} — simulating flow")
            if self.strict:
                self._trans(LDAPState.ERROR, "connect failed")
                self.kpi.total_ms = (time.monotonic() - t0) * 1000
                return False
            return self._simulate(t0)

        try:
            ok = self._run_session(parse_stream, bind_request_simple,
                                   bind_request_anonymous, unbind_request,
                                   search_request, modify_request,
                                   filter_equality, RC_SUCCESS, RC_NAMES, t0)
        finally:
            self._close()
            self.kpi.total_ms = (time.monotonic() - t0) * 1000

        return ok

    # ── Connected session ──────────────────────────────────────────────────────

    def _run_session(self, parse_stream, bind_request_simple,
                     bind_request_anonymous, unbind_request,
                     search_request, modify_request,
                     filter_equality, RC_SUCCESS, RC_NAMES, t0) -> bool:

        # ── 1. Bind ───────────────────────────────────────────────────────────
        self._trans(LDAPState.BINDING,
                    f"dn={self.bind_dn!r}")
        if self.bind_dn:
            req = bind_request_simple(self._msg_id, self.bind_dn, self.bind_password)
        else:
            req = bind_request_anonymous(self._msg_id)

        capture("LDAP", self.target_ip, self.port, req, {
            "direction": "TX",
            "msg":       "BindRequest",
            "dn":        self.bind_dn or "(anonymous)",
        })

        t = time.monotonic()
        resp_bytes, result = _send_recv(self._sock, req, self.timeout)
        self.kpi.bind_rtt_ms = (time.monotonic() - t) * 1000
        self._msg_id += 1

        if resp_bytes:
            msgs = parse_stream(resp_bytes)
            for m in msgs:
                if m.get("tag") == 0x61:   # BindResponse
                    rc = m.get("result_code")
                    rc_name = RC_NAMES.get(rc, f"rc={rc}")
                    capture("LDAP", self.target_ip, self.port, resp_bytes, {
                        "direction":   "RX",
                        "msg":         "BindResponse",
                        "result_code": rc_name,
                    })
                    log("DEBUG", self.COMPONENT,
                        f"[{self.ue_id}] Bind {rc_name}"
                        f"  rtt={self.kpi.bind_rtt_ms:.1f}ms")
                    if rc == RC_SUCCESS:
                        self.kpi.bound = True
                    elif self.strict:
                        self._trans(LDAPState.ERROR, f"bind failed: {rc_name}")
                        return False
                    break
        elif result == FlowResult.TIMEOUT:
            log("DEBUG", self.COMPONENT,
                f"[{self.ue_id}] Bind timeout (sim-mode)")
            if self.strict:
                self._trans(LDAPState.ERROR, "bind timeout")
                return False

        self._trans(LDAPState.BOUND,
                    f"bound={self.kpi.bound}"
                    f"  rtt={self.kpi.bind_rtt_ms:.1f}ms")

        # ── 2. Search (optional) ──────────────────────────────────────────────
        if not self.skip_search:
            self._trans(LDAPState.SEARCHING,
                        f"base={self.base_dn}"
                        f"  filter={self.search_attr}={self.search_value}")

            filt = (self.search_filter
                    or filter_equality(self.search_attr, self.search_value))
            req  = search_request(
                msg_id       = self._msg_id,
                base_dn      = self.base_dn,
                filter_bytes = filt,
                scope        = self.search_scope,
                attributes   = self.return_attrs,
            )
            capture("LDAP", self.target_ip, self.port, req, {
                "direction": "TX",
                "msg":       "SearchRequest",
                "base_dn":   self.base_dn,
                "filter":    f"{self.search_attr}={self.search_value}",
            })

            t = time.monotonic()
            resp_bytes, result = _send_recv(self._sock, req, self.timeout)
            self.kpi.search_rtt_ms = (time.monotonic() - t) * 1000
            self._msg_id += 1

            if resp_bytes:
                msgs = parse_stream(resp_bytes)
                for m in msgs:
                    if m.get("tag") == 0x64:   # SearchResultEntry
                        self.kpi.entries_returned += 1
                    elif m.get("tag") == 0x65:  # SearchResultDone
                        rc = m.get("result_code")
                        rc_name = RC_NAMES.get(rc, f"rc={rc}")
                        log("DEBUG", self.COMPONENT,
                            f"[{self.ue_id}] SearchResultDone"
                            f"  entries={self.kpi.entries_returned}"
                            f"  result={rc_name}"
                            f"  rtt={self.kpi.search_rtt_ms:.1f}ms")
                capture("LDAP", self.target_ip, self.port, resp_bytes, {
                    "direction": "RX",
                    "msg":       "SearchResult",
                    "entries":   self.kpi.entries_returned,
                })
            else:
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Search timeout (sim-mode)")

            self._trans(LDAPState.SEARCH_DONE,
                        f"entries={self.kpi.entries_returned}"
                        f"  rtt={self.kpi.search_rtt_ms:.1f}ms")

        # ── 3. Modify (optional) ──────────────────────────────────────────────
        if self.modify_dn and self.modify_ops:
            self._trans(LDAPState.MODIFYING,
                        f"dn={self.modify_dn}"
                        f"  ops={len(self.modify_ops)}")
            req = modify_request(self._msg_id, self.modify_dn, self.modify_ops)
            capture("LDAP", self.target_ip, self.port, req, {
                "direction": "TX",
                "msg":       "ModifyRequest",
                "dn":        self.modify_dn,
            })

            t = time.monotonic()
            resp_bytes, result = _send_recv(self._sock, req, self.timeout)
            self.kpi.modify_rtt_ms = (time.monotonic() - t) * 1000
            self._msg_id += 1

            if resp_bytes:
                msgs = parse_stream(resp_bytes)
                for m in msgs:
                    if m.get("tag") == 0x67:   # ModifyResponse
                        rc = m.get("result_code")
                        rc_name = RC_NAMES.get(rc, f"rc={rc}")
                        log("DEBUG", self.COMPONENT,
                            f"[{self.ue_id}] Modify {rc_name}"
                            f"  rtt={self.kpi.modify_rtt_ms:.1f}ms")
                        if rc != RC_SUCCESS and self.strict:
                            self._trans(LDAPState.ERROR,
                                        f"modify failed: {rc_name}")
                            return False
                        break
            else:
                log("DEBUG", self.COMPONENT,
                    f"[{self.ue_id}] Modify timeout (sim-mode)")

        # ── 4. Unbind ─────────────────────────────────────────────────────────
        self._trans(LDAPState.UNBINDING, "sending UnbindRequest")
        try:
            self._sock.sendall(unbind_request(self._msg_id))
            increment_packets()
        except OSError:
            pass   # socket may already be closed by server

        self._trans(LDAPState.COMPLETED,
                    f"bound={self.kpi.bound}"
                    f"  entries={self.kpi.entries_returned}"
                    f"  bind={self.kpi.bind_rtt_ms:.1f}ms"
                    f"  search={self.kpi.search_rtt_ms:.1f}ms"
                    f"  total={self.kpi.total_ms:.0f}ms")
        return True

    # ── Simulation fallback ────────────────────────────────────────────────────

    def _simulate(self, t0: float) -> bool:
        self._trans(LDAPState.BINDING,     "Bind (simulated)")
        self._trans(LDAPState.BOUND,       "bound (simulated)")
        if not self.skip_search:
            self._trans(LDAPState.SEARCHING,   "Search (simulated)")
            self._trans(LDAPState.SEARCH_DONE, "search done (simulated)")
        if self.modify_dn and self.modify_ops:
            self._trans(LDAPState.MODIFYING, "Modify (simulated)")
        self._trans(LDAPState.UNBINDING,   "Unbind (simulated)")
        self._trans(LDAPState.COMPLETED,   "simulated flow")
        self.kpi.total_ms = (time.monotonic() - t0) * 1000
        return True

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _trans(self, new: LDAPState, detail: str = "") -> None:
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
