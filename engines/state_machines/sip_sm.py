"""
SIP Dialog State Machine — Full RFC 3261 / 3262 / 3311 / 2617 Implementation

Implements every mechanism a real IMS P-CSCF / S-CSCF / AS will exercise:

  RFC 3261  §10     REGISTER with 401 Digest re-challenge
  RFC 3261  §13     INVITE with 407 Proxy-Auth re-challenge
  RFC 3261  §17     UDP retransmission timers (T1=500ms exponential → T2=4s, Timer B=32s)
  RFC 3261  §12     Full dialog state tracking (Call-ID + From-tag + To-tag)
  RFC 3261  §12.1   Route-set construction from Record-Route headers
  RFC 3262           PRACK — reliable provisionals (100rel)
  RFC 3311           UPDATE — in-dialog session modification
  RFC 2617           HTTP Digest Auth (MD5, MD5-sess, qop=auth)
  3GPP TS 24.229     IMS P-headers, P-Access-Network-Info

State diagram:
  IDLE
    │  send REGISTER
    ▼
  REGISTERING ──(401/407)──▶ AUTH_REGISTER ──▶ REGISTERING  (retry with credentials)
    │  recv 200 OK
    ▼
  REGISTERED
    │  send INVITE
    ▼
  CALLING ──(407)──▶ AUTH_INVITE ──▶ CALLING  (retry with credentials)
    │  recv 100 Trying
    ▼
  PROCEEDING
    │  recv 1xx with Require:100rel → send PRACK → recv 200 OK/PRACK
    │  recv 180 Ringing
    ▼
  RINGING
    │  recv 200 OK → extract To-tag, Contact, Route-set
    │  send ACK (RFC 3261 §17.1.1.3)
    ▼
  ESTABLISHED
    │  optionally send UPDATE (session timer refresh / hold)
    │  hold for call_duration seconds
    │  send BYE
    ▼
  TERMINATING
    │  recv 200 OK to BYE
    ▼
  COMPLETED

Dialog state tracked per RFC 3261 §12:
  - dialog_id : (call_id, from_tag, to_tag)
  - route_set : list of Route URIs (from Record-Route, reversed for UAC)
  - remote_target : Contact URI from 200 OK
  - local_seq  : outgoing CSeq counter (increments per new request)
  - remote_rseq: last RSeq received (for PRACK RAck header)
"""

import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.capture import capture
from .base import UDPTransceiver, FlowResult, log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class SIPState(Enum):
    IDLE          = "IDLE"
    REGISTERING   = "REGISTERING"
    AUTH_REGISTER = "AUTH_REGISTER"   # 401 received, computing digest
    REGISTERED    = "REGISTERED"
    CALLING       = "CALLING"
    AUTH_INVITE   = "AUTH_INVITE"     # 407 received, computing digest
    PROCEEDING    = "PROCEEDING"
    RINGING       = "RINGING"
    ESTABLISHED   = "ESTABLISHED"
    TERMINATING   = "TERMINATING"
    COMPLETED     = "COMPLETED"
    ERROR         = "ERROR"


# ── RFC 3261 §12: Dialog state ─────────────────────────────────────────────────

@dataclass
class SIPDialog:
    """Tracks the full state of one SIP dialog."""
    call_id:           str   = ""
    from_tag:          str   = ""
    to_tag:            str   = ""           # empty until 1xx/2xx with To-tag
    route_set:         list  = field(default_factory=list)
    remote_target:     str   = ""           # URI from Contact in 200 OK
    local_seq:         int   = 1            # outgoing CSeq counter
    remote_rseq:       int   = 0            # last RSeq seen (for PRACK)
    prack_required:    bool  = False
    # RFC 4028 Session Timer
    session_expires:   int   = 1800         # negotiated timer (seconds)
    session_refresher: str   = "uac"        # "uac" or "uas"
    t_established:     float = 0.0          # monotonic time when ESTABLISHED
    refresh_count:     int   = 0            # number of refreshes sent
    # OPTIONS keepalive
    keepalive_call_id: str   = ""           # stable Call-ID for OPTIONS series
    keepalive_cseq:    int   = 0            # CSeq counter for OPTIONS series


# ── Response parser ────────────────────────────────────────────────────────────

def _hdr(lines: list[str], name: str) -> Optional[str]:
    """Return first matching header value (case-insensitive)."""
    lname = name.lower() + ":"
    for ln in lines:
        if ln.lower().startswith(lname):
            return ln[len(lname):].strip()
    return None


def _all_hdrs(lines: list[str], name: str) -> list[str]:
    """Return all values for a header that may appear multiple times."""
    lname = name.lower() + ":"
    return [ln[len(lname):].strip() for ln in lines if ln.lower().startswith(lname)]


def _tag_from_hdr(hdr_val: str) -> Optional[str]:
    m = re.search(r"[;,]\s*tag=([^\s;,>]+)", hdr_val, re.IGNORECASE)
    return m.group(1) if m else None


def _parse_response(data: bytes) -> dict:
    """
    Full SIP response parser.

    Returns dict with:
      status_code, reason, call_id, from_tag, to_tag,
      cseq, cseq_method, contact, rseq,
      require (list), record_route (list),
      www_auth, proxy_auth,    # challenge header values for Digest
      body, headers (all raw lines)
    """
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return {}

    parts = text.split("\r\n\r\n", 1)
    header_block = parts[0]
    body         = parts[1] if len(parts) > 1 else ""
    lines        = header_block.split("\r\n")

    if not lines:
        return {}

    m = re.match(r"SIP/2\.0\s+(\d{3})\s+(.*)", lines[0])
    if not m:
        return {}

    result = {
        "status_code":       int(m.group(1)),
        "reason":            m.group(2).strip(),
        "call_id":           None,
        "from_tag":          None,
        "to_tag":            None,
        "cseq":              None,
        "cseq_method":       None,
        "contact":           None,
        "rseq":              None,
        "require":           [],
        "record_route":      [],
        "www_auth":          None,
        "proxy_auth":        None,
        "session_expires":   None,   # RFC 4028
        "session_refresher": "uac",  # RFC 4028 default
        "min_se":            None,   # RFC 4028
        "body":              body,
        "_lines":            lines[1:],
    }

    for ln in lines[1:]:
        ll = ln.lower()

        if ll.startswith(("call-id:", "i:")):
            result["call_id"] = ln.split(":", 1)[1].strip()

        elif ll.startswith(("from:", "f:")):
            result["from_tag"] = _tag_from_hdr(ln)

        elif ll.startswith(("to:", "t:")):
            result["to_tag"] = _tag_from_hdr(ln)

        elif ll.startswith("cseq:"):
            parts2 = ln.split(":", 1)[1].strip().split(None, 1)
            if len(parts2) == 2:
                try:
                    result["cseq"] = int(parts2[0])
                except ValueError:
                    pass
                result["cseq_method"] = parts2[1].strip()

        elif ll.startswith(("contact:", "m:")):
            result["contact"] = ln.split(":", 1)[1].strip()

        elif ll.startswith("rseq:"):
            try:
                result["rseq"] = int(ln.split(":", 1)[1].strip())
            except ValueError:
                pass

        elif ll.startswith("require:"):
            vals = ln.split(":", 1)[1]
            result["require"] = [v.strip().lower() for v in vals.split(",")]

        elif ll.startswith("record-route:"):
            result["record_route"].append(ln.split(":", 1)[1].strip())

        elif ll.startswith("www-authenticate:"):
            result["www_auth"] = ln.split(":", 1)[1].strip()

        elif ll.startswith("proxy-authenticate:"):
            result["proxy_auth"] = ln.split(":", 1)[1].strip()

        elif ll.startswith("session-expires:"):
            # RFC 4028: "Session-Expires: 600;refresher=uac"
            val = ln.split(":", 1)[1].strip()
            parts2 = val.split(";", 1)
            try:
                result["session_expires"] = int(parts2[0].strip())
            except ValueError:
                pass
            if len(parts2) > 1:
                m = re.search(r"refresher\s*=\s*(\w+)", parts2[1], re.IGNORECASE)
                if m:
                    result["session_refresher"] = m.group(1).lower()

        elif ll.startswith("min-se:"):
            try:
                result["min_se"] = int(ln.split(":", 1)[1].strip())
            except ValueError:
                pass

    return result


# ── Contact URI extractor ──────────────────────────────────────────────────────

def _extract_contact_uri(contact_val: str) -> str:
    """Extract bare SIP URI from Contact header value."""
    m = re.search(r"<([^>]+)>", contact_val)
    if m:
        # Strip parameters after semicolon in URI
        return m.group(1).split(";")[0]
    # Bare URI
    return contact_val.split(";")[0].strip()


# ── State machine ──────────────────────────────────────────────────────────────

class SIPStateMachine:
    """
    Full RFC 3261/3262/3311 SIP dialog state machine for one UE.

    Parameters
    ----------
    proxy_ip       : IP of SIP proxy / P-CSCF
    from_user      : calling party username  (e.g. "ue0001")
    to_user        : called party username   (e.g. "pstn001")
    domain         : SIP domain              (default = proxy_ip)
    username       : auth username           (default = from_user)
    password       : auth password           (default = "")
    local_ip       : local bind IP
    local_port     : local SIP port
    rtp_port       : local RTP port for SDP
    timeout        : socket base timeout (T1 multiplier base)
    call_duration  : seconds to hold ESTABLISHED before BYE
    strict         : abort on first timeout (default False = sim-mode)
    skip_register  : skip REGISTER step (pre-registered)
    send_update    : send UPDATE after call established (session timer)
    """

    def __init__(self,
                 proxy_ip:          str,
                 from_user:         str   = "ue0001",
                 to_user:           str   = "pstn001",
                 domain:            str   = None,
                 username:          str   = None,
                 password:          str   = "",
                 local_ip:          str   = "127.0.0.1",
                 local_port:        int   = 5060,
                 rtp_port:          int   = 20000,
                 timeout:           float = 3.0,
                 call_duration:     float = 1.0,
                 strict:            bool  = False,
                 skip_register:     bool  = False,
                 send_update:       bool  = False,
                 session_expires:   int   = 1800,   # RFC 4028 proposed timer
                 min_se:            int   = 90,     # RFC 4028 minimum
                 enable_timer:      bool  = True,   # send re-INVITE/UPDATE refresh
                 use_reinvite:      bool  = False,  # True=re-INVITE, False=UPDATE
                 options_interval:  float = 30.0,   # OPTIONS keepalive interval (s)
                 enable_keepalive:  bool  = True,
                 call_id:           str   = "",
                 rtp_ssrc:          int   = 0,
                 user_agent:        str   = "",
                 p_headers:         dict  = None,
                 sdp_codecs:        list  = None):

        self.proxy_ip         = proxy_ip
        self.domain           = domain or proxy_ip
        self.from_user        = from_user
        self.to_user          = to_user
        self.username         = username or from_user
        self.password         = password
        self.local_ip         = local_ip
        self.local_port       = local_port
        self.rtp_port         = rtp_port
        self.timeout          = timeout
        self.call_duration    = call_duration
        self.strict           = strict
        self.skip_register    = skip_register
        self.send_update      = send_update
        self.session_expires  = session_expires
        self.min_se           = min_se
        self.enable_timer     = enable_timer
        self.use_reinvite     = use_reinvite
        self.options_interval = options_interval
        self.enable_keepalive = enable_keepalive
        self.seed_call_id     = call_id
        self.rtp_ssrc         = rtp_ssrc
        self.user_agent       = user_agent or ""
        self.p_headers        = p_headers  or {}
        self.sdp_codecs       = sdp_codecs or []

        self.state  = SIPState.IDLE
        self.ue_id  = f"SIP-{from_user}"
        self.dialog = SIPDialog()

        # REGISTER has its own dialog
        self._reg_call_id  = f"reg-{call_id}" if call_id else f"{uuid.uuid4().hex[:12]}@{local_ip}"
        self._reg_from_tag = uuid.uuid4().hex[:8]
        self._reg_cseq     = 1

        # Remote RTP endpoint — populated from 200 OK SDP (for integrated flow)
        self.remote_rtp_ip:   str = ""
        self.remote_rtp_port: int = 0
        self.negotiated_codec: str = "AMR-NB"

    # ── Helpers ───────────────────────────────────────────────────────────────

    @property
    def from_uri(self) -> str:
        return f"sip:{self.from_user}@{self.domain}"

    @property
    def to_uri(self) -> str:
        return f"sip:{self.to_user}@{self.domain}"

    @property
    def request_uri(self) -> str:
        # After dialog established, use remote_target (Contact from 200 OK)
        return self.dialog.remote_target or f"sip:{self.to_user}@{self.proxy_ip}"

    def _trans(self, new: SIPState, detail: str = ""):
        log_transition("SIP-SM", self.ue_id, self.state.value, new.value, detail)
        self.state = new

    def _next_cseq(self) -> int:
        self.dialog.local_seq += 1
        return self.dialog.local_seq

    def _capture(self, direction: str, method: str, pkt: bytes, extra: dict = None):
        fields = {"direction": direction, "method": method, "ue_id": self.ue_id}
        if extra:
            fields.update(extra)
        capture("SIP", self.proxy_ip, 5060, pkt, fields)

    # ── Core send + retransmit ────────────────────────────────────────────────

    def _send_recv(self, trx: UDPTransceiver, pkt: bytes,
                   accept_fn=None) -> tuple[bytes | None, FlowResult]:
        """
        Send pkt with RFC 3261 retransmission (T1=500ms exponential backoff).
        accept_fn(data) → True means "this is the response I want, stop retrying."
        When None, any response is accepted.
        """
        return trx.retransmit_exchange(
            pkt,
            t1      = 0.5,
            t2      = 4.0,
            timer_b = self.timeout * 2,   # scale with configured timeout
            stop_fn = accept_fn,
        )

    # ── REGISTER ──────────────────────────────────────────────────────────────

    def _do_register(self, trx: UDPTransceiver, auth_hdr: str = None) -> bool:
        """
        Send REGISTER, handle 401 Digest challenge, retry once with credentials.
        Returns True on success (200 OK received or sim-mode fallback).
        """
        from engines.protocols.sip_builder import register, build_digest_auth

        local_ip = trx.local_ip

        for attempt in range(2):   # attempt 0 = initial, attempt 1 = with auth
            reg_msg = register(
                registrar     = self.domain,
                aor           = f"{self.from_user}@{self.domain}",
                local_ip      = local_ip,
                local_port    = self.local_port,
                cseq          = self._reg_cseq,
                auth_header   = auth_hdr,
                user_agent    = self.user_agent,
                extra_headers = self.p_headers if self.p_headers else None,
            )
            self._capture("TX", "REGISTER", reg_msg, {
                "attempt":    attempt + 1,
                "cseq":       self._reg_cseq,
                "auth":       "yes" if auth_hdr else "no",
                "compliance": "RFC 3261 §10",
            })

            rsp_data, result = self._send_recv(trx, reg_msg)

            if not rsp_data:
                if self.strict:
                    self._trans(SIPState.ERROR, f"REGISTER timeout (attempt {attempt+1})")
                    return False
                self._trans(SIPState.REGISTERED, "no REGISTER response (sim-mode)")
                return True

            rsp = _parse_response(rsp_data)
            code   = rsp.get("status_code", 0)
            reason = rsp.get("reason", "?")
            self._capture("RX", "REGISTER", rsp_data, {
                "status": f"{code} {reason}",
            })

            if code == 200:
                self._trans(SIPState.REGISTERED, f"200 OK  expires=3600")
                return True

            elif code in (401, 407) and attempt == 0:
                # ── Digest challenge ─────────────────────────────────────────
                challenge = rsp.get("www_auth") or rsp.get("proxy_auth") or ""
                self._trans(SIPState.AUTH_REGISTER,
                            f"{code} {reason}  computing Digest response")
                auth_hdr = build_digest_auth(
                    method    = "REGISTER",
                    uri       = f"sip:{self.domain}",
                    challenge = challenge,
                    username  = self.username,
                    password  = self.password,
                )
                hdr_name = "Authorization" if code == 401 else "Proxy-Authorization"
                auth_hdr = f"{hdr_name}: {auth_hdr}"
                self._reg_cseq += 1
                self._trans(SIPState.REGISTERING, "retrying REGISTER with credentials")
                # loop continues with auth_hdr set

            else:
                self._trans(SIPState.ERROR, f"REGISTER rejected: {code} {reason}")
                if self.strict:
                    return False
                self._trans(SIPState.REGISTERED, "advancing despite rejection (sim-mode)")
                return True

        # Exhausted attempts
        if self.strict:
            return False
        self._trans(SIPState.REGISTERED, "auth loop exhausted (sim-mode)")
        return True

    # ── INVITE flow ───────────────────────────────────────────────────────────

    def _parse_sdp_answer(self, body: str) -> None:
        """
        Extract remote RTP endpoint and codec from a SDP answer body.
        Populates self.remote_rtp_ip, self.remote_rtp_port, self.negotiated_codec.

        Parses:
          c=IN IP4 <connection-address>    — media connection IP
          m=audio <port> RTP/AVP <fmt>     — media port + payload types
          a=rtpmap:<pt> <codec>/<rate>     — codec name
        """
        if not body:
            return
        conn_ip  = ""
        rtp_port = 0
        codec    = "AMR-NB"
        in_audio = False

        # Payload-type → codec name map (common PT values)
        pt_map = {"0": "G711_PCMU", "8": "G711_PCMA",
                  "96": "AMR-NB",  "97": "AMR-WB",
                  "18": "G729",    "4":  "G723"}
        offered_pts: list[str] = []

        for line in body.splitlines():
            line = line.strip()
            if line.startswith("c=IN IP4 "):
                conn_ip = line[9:].strip()
            elif line.startswith("m=audio "):
                parts = line.split()
                if len(parts) >= 2:
                    try:
                        rtp_port = int(parts[1])
                    except ValueError:
                        pass
                    offered_pts = parts[3:] if len(parts) > 3 else []
                in_audio = True
            elif line.startswith("m=") and not line.startswith("m=audio"):
                in_audio = False
            elif in_audio and line.startswith("a=rtpmap:"):
                # a=rtpmap:96 AMR/8000
                m = re.match(r"a=rtpmap:(\d+)\s+(\w[\w\-]*)/", line)
                if m:
                    pt, name = m.group(1), m.group(2).upper()
                    pt_map[pt] = name
                    # Map to our codec key
                    _name_map = {
                        "PCMU": "G711_PCMU", "PCMA": "G711_PCMA",
                        "AMR":  "AMR-NB",    "AMR-WB": "AMR-WB",
                        "G729": "G729",      "G723": "G723",
                    }
                    for k, v in _name_map.items():
                        if name.startswith(k):
                            pt_map[pt] = v

        # Resolve codec from first offered payload type
        if offered_pts:
            codec = pt_map.get(offered_pts[0], "AMR-NB")

        if conn_ip:
            self.remote_rtp_ip = conn_ip
        if rtp_port:
            self.remote_rtp_port = rtp_port
        self.negotiated_codec = codec

        if conn_ip or rtp_port:
            log("DEBUG", f"SIP/{self.ue_id}",
                f"SDP answer → RTP {conn_ip}:{rtp_port}  codec={codec}")

    def _do_invite(self, trx: UDPTransceiver,
                   auth_hdr: str = None) -> tuple[bool, dict | None]:
        """
        Send INVITE, handle 407 Proxy-Auth, collect 100/180/200 response chain.
        Returns (success, final_200_rsp_dict).
        """
        from engines.protocols.sip_builder import invite, build_digest_auth

        local_ip = trx.local_ip

        # Re-init dialog for fresh INVITE
        self.dialog.call_id   = self.seed_call_id or f"{uuid.uuid4().hex[:12]}@{local_ip}"
        self.dialog.from_tag  = uuid.uuid4().hex[:8]
        self.dialog.to_tag    = ""
        self.dialog.route_set = []
        self.dialog.remote_target = ""
        self.dialog.local_seq     = 1

        for attempt in range(2):
            inv_cseq = self.dialog.local_seq
            inv_msg  = invite(
                request_uri     = f"sip:{self.to_user}@{self.proxy_ip}",
                to_uri          = self.to_uri,
                from_uri        = self.from_uri,
                proxy           = self.proxy_ip,
                local_ip        = local_ip,
                local_port      = self.local_port,
                rtp_port        = self.rtp_port,
                cseq            = inv_cseq,
                session_expires = self.session_expires,
                min_se          = self.min_se,
                call_id         = self.dialog.call_id,
                from_tag        = self.dialog.from_tag,
                user_agent      = self.user_agent,
                extra_headers   = self.p_headers if self.p_headers else None,
                sdp_codecs      = self.sdp_codecs if self.sdp_codecs else None,
            )

            # Inject auth header inline if retrying
            if auth_hdr:
                inv_msg = _inject_header(inv_msg, auth_hdr)

            self._capture("TX", "INVITE", inv_msg, {
                "attempt":    attempt + 1,
                "call_id":    self.dialog.call_id,
                "from_tag":   self.dialog.from_tag,
                "cseq":       inv_cseq,
                "sdp":        "yes",
                "rtp_port":   self.rtp_port,
                "compliance": "RFC 3261 §13 + RFC 4566 SDP",
            })

            # ── Collect response chain ────────────────────────────────────────
            # Accept first non-100 response; stop on >= 200 or 407
            def _want(data: bytes) -> bool:
                r = _parse_response(data)
                return r.get("status_code", 0) != 100

            rsp_data, result = self._send_recv(trx, inv_msg, accept_fn=_want)

            if not rsp_data:
                if self.strict:
                    self._trans(SIPState.ERROR, "INVITE timeout")
                    return False, None
                # Simulate established
                self.dialog.to_tag = uuid.uuid4().hex[:8]
                self._trans(SIPState.RINGING, "no response (sim-mode)")
                return True, None

            rsp = _parse_response(rsp_data)
            code   = rsp.get("status_code", 0)
            reason = rsp.get("reason", "?")

            self._capture("RX", "INVITE", rsp_data, {
                "status":  f"{code} {reason}",
                "to_tag":  rsp.get("to_tag"),
            })

            # ── 407 Proxy-Auth challenge ──────────────────────────────────────
            if code == 407 and attempt == 0:
                challenge = rsp.get("proxy_auth") or rsp.get("www_auth") or ""
                self._trans(SIPState.AUTH_INVITE,
                            f"407 Proxy Auth Required — computing Digest")
                proxy_uri = f"sip:{self.proxy_ip}"
                auth_hdr  = build_digest_auth(
                    method    = "INVITE",
                    uri       = proxy_uri,
                    challenge = challenge,
                    username  = self.username,
                    password  = self.password,
                )
                auth_hdr = f"Proxy-Authorization: {auth_hdr}"
                # Must ACK the 407 before retrying
                self._send_ack_for_error(trx, rsp, inv_cseq, local_ip)
                self.dialog.local_seq += 1   # new CSeq for retry
                self._trans(SIPState.CALLING, "retrying INVITE with Proxy-Auth")
                continue

            elif code == 401 and attempt == 0:
                challenge = rsp.get("www_auth") or ""
                self._trans(SIPState.AUTH_INVITE, "401 Unauthorized — computing Digest")
                auth_uri = f"sip:{self.to_user}@{self.domain}"
                auth_hdr = build_digest_auth(
                    method    = "INVITE",
                    uri       = auth_uri,
                    challenge = challenge,
                    username  = self.username,
                    password  = self.password,
                )
                auth_hdr = f"Authorization: {auth_hdr}"
                self._send_ack_for_error(trx, rsp, inv_cseq, local_ip)
                self.dialog.local_seq += 1
                self._trans(SIPState.CALLING, "retrying INVITE with Authorization")
                continue

            # ── 1xx provisional ──────────────────────────────────────────────
            if 100 <= code < 200:
                if code == 100:
                    self._trans(SIPState.PROCEEDING, "100 Trying")
                elif 180 <= code <= 183:
                    if rsp.get("to_tag"):
                        self.dialog.to_tag = rsp["to_tag"]
                    self._trans(SIPState.RINGING, f"{code} {reason}")

                # Check Require: 100rel → must send PRACK
                if "100rel" in rsp.get("require", []) and rsp.get("rseq"):
                    self.dialog.prack_required = True
                    self.dialog.remote_rseq    = rsp["rseq"]
                    ok = self._do_prack(trx, rsp, inv_cseq, local_ip)
                    if not ok and self.strict:
                        return False, None

                # Now collect 200 OK (keep recv-ing without retransmit)
                rsp_data = self._wait_for_final(trx)
                if not rsp_data:
                    self.dialog.to_tag = self.dialog.to_tag or uuid.uuid4().hex[:8]
                    return True, None   # sim-mode: proceed

                rsp = _parse_response(rsp_data)
                code   = rsp.get("status_code", 0)
                reason = rsp.get("reason", "?")
                self._capture("RX", "INVITE", rsp_data, {
                    "status":  f"{code} {reason}",
                    "to_tag":  rsp.get("to_tag"),
                })

            # ── 200 OK ────────────────────────────────────────────────────────
            if code == 200:
                if rsp.get("to_tag"):
                    self.dialog.to_tag = rsp["to_tag"]
                if rsp.get("contact"):
                    self.dialog.remote_target = _extract_contact_uri(rsp["contact"])
                rr = rsp.get("record_route", [])
                self.dialog.route_set = list(reversed(rr))
                # Absorb negotiated session timer (RFC 4028 §7.2)
                if rsp.get("session_expires"):
                    self.dialog.session_expires   = rsp["session_expires"]
                    self.dialog.session_refresher = rsp.get("session_refresher", "uac")
                    log("INFO", "SIP-SM",
                        f"[{self.ue_id}]  Session-Expires={self.dialog.session_expires}s"
                        f"  refresher={self.dialog.session_refresher}")
                else:
                    # Server didn't echo — keep our proposed value, we refresh
                    self.dialog.session_expires   = self.session_expires
                    self.dialog.session_refresher = "uac"
                self._parse_sdp_answer(rsp.get("body", ""))
                return True, rsp

            elif code >= 400:
                self._trans(SIPState.ERROR, f"INVITE failed: {code} {reason}")
                if self.strict:
                    return False, None
                self.dialog.to_tag = uuid.uuid4().hex[:8]
                return True, None   # sim-mode

        if self.strict:
            return False, None
        self.dialog.to_tag = self.dialog.to_tag or uuid.uuid4().hex[:8]
        return True, None   # auth loop exhausted → sim-mode

    def _wait_for_final(self, trx: UDPTransceiver,
                        timeout: float = None) -> bytes | None:
        """Recv without retransmitting — used after a provisional to get 200."""
        old = trx._sock.gettimeout()
        trx._sock.settimeout(timeout or self.timeout)
        try:
            data, _ = trx._sock.recvfrom(4096)
            return data if data else None
        except Exception:
            return None
        finally:
            trx._sock.settimeout(old)

    def _send_ack_for_error(self, trx: UDPTransceiver, rsp: dict,
                             inv_cseq: int, local_ip: str):
        """Send ACK for 3xx-6xx per RFC 3261 §17.1.1.3 (terminates transaction)."""
        from engines.protocols.sip_builder import ack
        ack_msg = ack(
            request_uri = f"sip:{self.to_user}@{self.proxy_ip}",
            to_uri      = self.to_uri,
            to_tag      = rsp.get("to_tag") or "",
            from_uri    = self.from_uri,
            from_tag    = self.dialog.from_tag,
            call_id     = self.dialog.call_id,
            cseq        = inv_cseq,
            local_ip    = local_ip,
        )
        trx.send(ack_msg)
        self._capture("TX", "ACK", ack_msg, {
            "purpose":  "ACK for error response (transaction termination)",
            "to_tag":   rsp.get("to_tag"),
        })

    # ── PRACK (RFC 3262) ──────────────────────────────────────────────────────

    def _do_prack(self, trx: UDPTransceiver, prov_rsp: dict,
                   inv_cseq: int, local_ip: str) -> bool:
        """
        Send PRACK for a reliable provisional (1xx with Require: 100rel).
        Must be sent within 64*T1 = 32s.
        Returns True if 200 OK to PRACK received (or sim-mode accepted).
        """
        from engines.protocols.sip_builder import prack as build_prack

        prack_cseq = self._next_cseq()
        rseq       = prov_rsp["rseq"]
        to_tag     = prov_rsp.get("to_tag") or self.dialog.to_tag or "sim-tag"

        prack_msg = build_prack(
            request_uri  = self.request_uri or f"sip:{self.to_user}@{self.proxy_ip}",
            to_uri       = self.to_uri,
            to_tag       = to_tag,
            from_uri     = self.from_uri,
            from_tag     = self.dialog.from_tag,
            call_id      = self.dialog.call_id,
            rseq         = rseq,
            cseq_invite  = inv_cseq,
            cseq         = prack_cseq,
            local_ip     = local_ip,
            local_port   = self.local_port,
        )
        self._capture("TX", "PRACK", prack_msg, {
            "rseq":      rseq,
            "rack":      f"{rseq} {inv_cseq} INVITE",
            "cseq":      prack_cseq,
            "compliance": "RFC 3262",
        })

        rsp_data, _ = self._send_recv(trx, prack_msg)
        if rsp_data:
            rsp  = _parse_response(rsp_data)
            code = rsp.get("status_code", 0)
            self._capture("RX", "PRACK", rsp_data, {
                "status": f"{code} {rsp.get('reason', '?')}",
            })
            if code == 200:
                log("INFO", "SIP-SM",
                    f"[{self.ue_id}]  PRACK 200 OK — reliable provisional confirmed")
                return True
        log("INFO", "SIP-SM",
            f"[{self.ue_id}]  No 200 OK for PRACK — continuing (sim-mode)")
        return False

    # ── UPDATE (RFC 3311) ─────────────────────────────────────────────────────

    def _do_update(self, trx: UDPTransceiver, local_ip: str):
        """
        Send UPDATE to refresh session timer or modify media within established dialog.
        Silently ignored if no response (graceful degradation).
        """
        from engines.protocols.sip_builder import update as build_update

        upd_cseq = self._next_cseq()
        upd_msg  = build_update(
            request_uri = self.request_uri,
            to_uri      = self.to_uri,
            to_tag      = self.dialog.to_tag,
            from_uri    = self.from_uri,
            from_tag    = self.dialog.from_tag,
            call_id     = self.dialog.call_id,
            cseq        = upd_cseq,
            local_ip    = local_ip,
            local_port  = self.local_port,
            rtp_port    = self.rtp_port,
        )
        self._capture("TX", "UPDATE", upd_msg, {
            "cseq":      upd_cseq,
            "sdp":       "yes",
            "purpose":   "session timer refresh",
            "compliance": "RFC 3311",
        })

        rsp_data, _ = self._send_recv(trx, upd_msg)
        if rsp_data:
            rsp  = _parse_response(rsp_data)
            code = rsp.get("status_code", 0)
            self._capture("RX", "UPDATE", rsp_data, {
                "status": f"{code} {rsp.get('reason', '?')}",
            })
            log("INFO", "SIP-SM",
                f"[{self.ue_id}]  UPDATE response: {code} {rsp.get('reason','?')}")

    # ── OPTIONS keepalive (RFC 3261 §11) ─────────────────────────────────────

    def _do_options_keepalive(self, trx: UDPTransceiver, local_ip: str):
        """
        Send out-of-dialog OPTIONS to the proxy as a NAT/path keepalive.

        Per common UA implementation practice (and implied by RFC 3261 §11):
          • stable Call-ID across the keepalive series (stored in dialog)
          • incrementing CSeq per request
          • From = registered AOR
          • 200 OK response means path is alive
          • any non-2xx / timeout means path may be broken (logged, not fatal)
        """
        from engines.protocols.sip_builder import options as build_options

        # Stable keepalive Call-ID (created once per dialog, reused)
        if not self.dialog.keepalive_call_id:
            self.dialog.keepalive_call_id = f"ka-{uuid.uuid4().hex[:10]}@{local_ip}"
        self.dialog.keepalive_cseq += 1

        opt_msg = build_options(
            proxy      = self.proxy_ip,
            local_ip   = local_ip,
            local_port = self.local_port,
            from_uri   = self.from_uri,
            to_uri     = f"sip:{self.proxy_ip}",
            call_id    = self.dialog.keepalive_call_id,
            cseq       = self.dialog.keepalive_cseq,
        )
        self._capture("TX", "OPTIONS", opt_msg, {
            "purpose":   "NAT keepalive",
            "call_id":   self.dialog.keepalive_call_id,
            "cseq":      self.dialog.keepalive_cseq,
            "compliance": "RFC 3261 §11",
        })

        # Short timeout for keepalive (don't block the call flow)
        old_to = trx._sock.gettimeout()
        trx._sock.settimeout(2.0)
        try:
            trx.send(opt_msg)
            data = trx.recv()
        finally:
            trx._sock.settimeout(old_to)

        if data:
            rsp  = _parse_response(data)
            code = rsp.get("status_code", 0)
            self._capture("RX", "OPTIONS", data, {"status": f"{code} {rsp.get('reason','?')}"})
            if code == 200:
                log("DEBUG", "SIP-SM",
                    f"[{self.ue_id}]  OPTIONS keepalive OK (cseq={self.dialog.keepalive_cseq})")
            else:
                log("WARNING", "SIP-SM",
                    f"[{self.ue_id}]  OPTIONS keepalive {code} — path may be degraded")
        else:
            log("WARNING", "SIP-SM",
                f"[{self.ue_id}]  OPTIONS keepalive timeout (cseq={self.dialog.keepalive_cseq})"
                f" — proxy unreachable or NAT binding expired")

    # ── Session timer refresh (RFC 4028) ──────────────────────────────────────

    def _do_session_refresh(self, trx: UDPTransceiver, local_ip: str):
        """
        Refresh the SIP session before Session-Expires fires (RFC 4028 §7).

        Sends UPDATE (preferred, lighter) or re-INVITE (if use_reinvite=True).
        The Session-Expires value is reset to the originally proposed value;
        the server may lower it again in the 200 OK.

        Per RFC 4028 §9: the UAC MUST send the refresh before:
          Session-Expires - max(Session-Expires/3, 32) seconds
        We fire at Session-Expires/2 to give comfortable headroom.
        """
        self.dialog.refresh_count += 1
        refresh_cseq = self._next_cseq()

        if self.use_reinvite:
            from engines.protocols.sip_builder import re_invite, ack as build_ack

            reinv_msg = re_invite(
                request_uri     = self.request_uri,
                to_uri          = self.to_uri,
                to_tag          = self.dialog.to_tag,
                from_uri        = self.from_uri,
                from_tag        = self.dialog.from_tag,
                call_id         = self.dialog.call_id,
                cseq            = refresh_cseq,
                local_ip        = local_ip,
                local_port      = self.local_port,
                rtp_port        = self.rtp_port,
                session_expires = self.dialog.session_expires,
                sdp_version     = 1 + self.dialog.refresh_count,
            )
            self._capture("TX", "INVITE", reinv_msg, {
                "purpose":        "session timer re-INVITE refresh",
                "refresh_count":  self.dialog.refresh_count,
                "session_expires": self.dialog.session_expires,
                "cseq":           refresh_cseq,
                "compliance":     "RFC 4028 §7",
            })

            rsp_data, _ = self._send_recv(trx, reinv_msg)
            if rsp_data:
                rsp  = _parse_response(rsp_data)
                code = rsp.get("status_code", 0)
                self._capture("RX", "INVITE", rsp_data, {
                    "status":  f"{code} {rsp.get('reason', '?')}",
                    "purpose": "session timer re-INVITE response",
                })
                if code == 200:
                    # ACK the re-INVITE 200 OK
                    ack_msg = build_ack(
                        request_uri = self.request_uri,
                        to_uri      = self.to_uri,
                        to_tag      = rsp.get("to_tag") or self.dialog.to_tag,
                        from_uri    = self.from_uri,
                        from_tag    = self.dialog.from_tag,
                        call_id     = self.dialog.call_id,
                        cseq        = refresh_cseq,
                        local_ip    = local_ip,
                        local_port  = self.local_port,
                    )
                    trx.send(ack_msg)
                    self._capture("TX", "ACK", ack_msg, {"purpose": "ACK for re-INVITE refresh"})
                    # Absorb new Session-Expires from response
                    if rsp.get("session_expires"):
                        self.dialog.session_expires   = rsp["session_expires"]
                        self.dialog.session_refresher = rsp.get("session_refresher", "uac")
                    log("INFO", "SIP-SM",
                        f"[{self.ue_id}]  re-INVITE refresh #{self.dialog.refresh_count} OK"
                        f"  Session-Expires={self.dialog.session_expires}s")
            else:
                log("WARNING", "SIP-SM",
                    f"[{self.ue_id}]  re-INVITE refresh timeout"
                    f" (refresh #{self.dialog.refresh_count})")

        else:
            # UPDATE — lighter, preferred (RFC 3311 + RFC 4028)
            from engines.protocols.sip_builder import update as build_update

            upd_msg = build_update(
                request_uri     = self.request_uri,
                to_uri          = self.to_uri,
                to_tag          = self.dialog.to_tag,
                from_uri        = self.from_uri,
                from_tag        = self.dialog.from_tag,
                call_id         = self.dialog.call_id,
                cseq            = refresh_cseq,
                local_ip        = local_ip,
                local_port      = self.local_port,
                rtp_port        = self.rtp_port,
                session_expires = self.dialog.session_expires,
                sdp_version     = 1 + self.dialog.refresh_count,
            )
            self._capture("TX", "UPDATE", upd_msg, {
                "purpose":        "session timer UPDATE refresh",
                "refresh_count":  self.dialog.refresh_count,
                "session_expires": self.dialog.session_expires,
                "cseq":           refresh_cseq,
                "compliance":     "RFC 4028 §7 + RFC 3311",
            })

            rsp_data, _ = self._send_recv(trx, upd_msg)
            if rsp_data:
                rsp  = _parse_response(rsp_data)
                code = rsp.get("status_code", 0)
                self._capture("RX", "UPDATE", rsp_data, {
                    "status":  f"{code} {rsp.get('reason', '?')}",
                    "purpose": "session timer UPDATE response",
                })
                if rsp.get("session_expires"):
                    self.dialog.session_expires   = rsp["session_expires"]
                    self.dialog.session_refresher = rsp.get("session_refresher", "uac")
                log("INFO", "SIP-SM",
                    f"[{self.ue_id}]  UPDATE refresh #{self.dialog.refresh_count} {code}"
                    f"  Session-Expires={self.dialog.session_expires}s")
            else:
                log("WARNING", "SIP-SM",
                    f"[{self.ue_id}]  UPDATE refresh timeout (refresh #{self.dialog.refresh_count})"
                    f" — falling back to sim-mode (session continues)")

    # ── During-call event loop ────────────────────────────────────────────────

    def _during_call_loop(self, trx: UDPTransceiver, local_ip: str):
        """
        Hold the call for call_duration seconds, firing:

          • OPTIONS keepalive every options_interval seconds
            (if enable_keepalive=True)

          • Session timer refresh (UPDATE or re-INVITE) at Session-Expires/2
            (if enable_timer=True and session_refresher='uac')

        Uses a single-thread polling loop with ≤1s sleep slices so it stays
        responsive to both timers without spawning extra threads.

        RFC 4028 §9 says the refresh MUST arrive before:
            Session-Expires - max(Session-Expires/3, 32) seconds
        We fire at Session-Expires/2 which satisfies this for any SE ≥ 64s.
        """
        t_start          = time.monotonic()
        t_last_keepalive = t_start
        t_last_refresh   = t_start

        # Refresh interval = SE/2, minimum 30s
        se = max(self.dialog.session_expires, 60)
        refresh_interval = max(se / 2.0, 30.0)

        log("INFO", "SIP-SM",
            f"[{self.ue_id}]  Call established — hold {self.call_duration}s"
            f"  session_timer={'ON SE=' + str(se) + 's refresh_at=' + str(int(refresh_interval)) + 's' if self.enable_timer and self.dialog.session_refresher == 'uac' else 'OFF (uas refreshes)'}"
            f"  keepalive={'ON every ' + str(int(self.options_interval)) + 's' if self.enable_keepalive else 'OFF'}")

        self.dialog.t_established = t_start

        while True:
            now     = time.monotonic()
            elapsed = now - t_start

            if elapsed >= self.call_duration:
                break

            # Time remaining until each event
            t_to_ka      = (t_last_keepalive + self.options_interval) - now
            t_to_refresh = (t_last_refresh   + refresh_interval)      - now
            t_to_end     = self.call_duration - elapsed

            # Sleep no longer than 1s (stay responsive) and no longer than next event
            fires = [t_to_end]
            if self.enable_keepalive:
                fires.append(t_to_ka)
            if self.enable_timer and self.dialog.session_refresher == "uac":
                fires.append(t_to_refresh)

            sleep_s = max(0.0, min(fires + [1.0]))
            if sleep_s > 0:
                time.sleep(sleep_s)

            now = time.monotonic()

            # ── OPTIONS keepalive ──────────────────────────────────────────
            if self.enable_keepalive and now >= t_last_keepalive + self.options_interval:
                self._do_options_keepalive(trx, local_ip)
                t_last_keepalive = now

            # ── Session timer refresh ──────────────────────────────────────
            if (self.enable_timer and
                    self.dialog.session_refresher == "uac" and
                    now >= t_last_refresh + refresh_interval):
                self._do_session_refresh(trx, local_ip)
                t_last_refresh = now
                # Recalculate refresh_interval in case SE was re-negotiated
                se = max(self.dialog.session_expires, 60)
                refresh_interval = max(se / 2.0, 30.0)

    # ── Full flow ─────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute the complete IMS call flow:
          REGISTER (with 401 retry) → INVITE (with 407 retry, PRACK, UPDATE) →
          ACK → hold → BYE → COMPLETED

        Returns True if flow completed (or simulated without fatal error).
        """
        from engines.protocols.sip_builder import ack, bye
        from orchestrator.kpi import kpi

        with UDPTransceiver(self.proxy_ip, 5060, self.timeout, self.strict) as trx:
            local_ip = trx.local_ip

            # ── 1. REGISTER ───────────────────────────────────────────────────
            if not self.skip_register:
                self._trans(SIPState.REGISTERING, "sending REGISTER")
                if not self._do_register(trx):
                    return False
            else:
                self._trans(SIPState.REGISTERED, "skip_register=True")

            # ── 2. INVITE ─────────────────────────────────────────────────────
            self.dialog.local_seq = 1
            self._trans(SIPState.CALLING, "sending INVITE")
            kpi.call_started(self.ue_id, "SIP")
            ok, final_rsp = self._do_invite(trx)
            if not ok:
                kpi.call_ended(self.ue_id, "failed")
                return False

            # ── 3. ACK (mandatory per RFC 3261 §13.2.2.4) ────────────────────
            ack_msg = ack(
                request_uri = self.request_uri,
                to_uri      = self.to_uri,
                to_tag      = self.dialog.to_tag or "sim-tag",
                from_uri    = self.from_uri,
                from_tag    = self.dialog.from_tag,
                call_id     = self.dialog.call_id,
                cseq        = 1,               # ACK CSeq matches INVITE CSeq
                local_ip    = local_ip,
                local_port  = self.local_port,
            )
            trx.send(ack_msg)
            self._capture("TX", "ACK", ack_msg, {
                "to_tag":     self.dialog.to_tag,
                "route_set":  str(self.dialog.route_set),
                "remote_tgt": self.dialog.remote_target,
                "compliance": "RFC 3261 §17.1.1.3",
            })
            self._trans(SIPState.ESTABLISHED,
                        f"ACK sent  dialog=({self.dialog.call_id[:8]}.."
                        f"  to_tag={self.dialog.to_tag})")
            kpi.call_established(self.ue_id)

            # ── 4. RTP media stream — bound to SDP-negotiated endpoint ────────
            # remote_rtp_ip / remote_rtp_port are populated by _parse_sdp_answer()
            # when a real 200 OK SDP answer was received.  In sim-mode (no server)
            # they stay empty and RTP is skipped gracefully.
            _rtp_thread = None
            if self.remote_rtp_ip and self.remote_rtp_port:
                from engines.rtp_engine import start_rtp
                # 50 pps at 20ms ptime → packets for full call_duration
                rtp_packets = max(1, int(self.call_duration * 50))

                def _rtp_worker():
                    try:
                        start_rtp(
                            target_ip = self.remote_rtp_ip,
                            port      = self.remote_rtp_port,
                            packets   = rtp_packets,
                            codec     = self.negotiated_codec,
                            ue_id     = self.ue_id,
                            ssrc      = self.rtp_ssrc or None,
                            call_id   = self.dialog.call_id,
                        )
                    except Exception as exc:
                        log("WARNING", "SIP-SM",
                            f"[{self.ue_id}] RTP worker error: {exc}")

                _rtp_thread = threading.Thread(target=_rtp_worker, daemon=True,
                                               name=f"RTP-{self.ue_id}")
                _rtp_thread.start()
                log("INFO", "SIP-SM",
                    f"[{self.ue_id}]  RTP → {self.remote_rtp_ip}:{self.remote_rtp_port}"
                    f"  codec={self.negotiated_codec}  packets={rtp_packets}")
            else:
                log("DEBUG", "SIP-SM",
                    f"[{self.ue_id}]  No SDP endpoint — RTP skipped (sim-mode)")

            # ── 5. Optional one-shot UPDATE (legacy send_update flag) ────────
            if self.send_update and not self.enable_timer:
                self._do_update(trx, local_ip)

            # ── 6. Hold + session timer + OPTIONS keepalive ───────────────────
            if self.call_duration > 0:
                self._during_call_loop(trx, local_ip)

            # Wait for RTP stream to drain before sending BYE so we don't tear
            # down the SIP dialog while media is still mid-stream.
            if _rtp_thread and _rtp_thread.is_alive():
                _rtp_thread.join(timeout=max(2.0, self.call_duration + 5.0))

            # ── 7. BYE ────────────────────────────────────────────────────────
            self._trans(SIPState.TERMINATING, "sending BYE")
            bye_cseq = self._next_cseq()
            bye_msg  = bye(
                request_uri = self.request_uri,
                to_uri      = self.to_uri,
                to_tag      = self.dialog.to_tag or "sim-tag",
                from_uri    = self.from_uri,
                from_tag    = self.dialog.from_tag,
                call_id     = self.dialog.call_id,
                local_ip    = local_ip,
                local_port  = self.local_port,
                cseq        = bye_cseq,
            )
            self._capture("TX", "BYE", bye_msg, {
                "call_id":   self.dialog.call_id,
                "to_tag":    self.dialog.to_tag,
                "cseq":      bye_cseq,
                "compliance": "RFC 3261 §15",
            })

            rsp_data, _ = self._send_recv(trx, bye_msg)
            if rsp_data:
                rsp  = _parse_response(rsp_data)
                code = rsp.get("status_code", 0)
                self._capture("RX", "BYE", rsp_data, {
                    "status": f"{code} {rsp.get('reason','?')}",
                })
                self._trans(SIPState.COMPLETED,
                            f"BYE response: {code} {rsp.get('reason','?')}")
            else:
                self._trans(SIPState.COMPLETED, "no BYE response (sim-mode)")
            kpi.call_ended(self.ue_id, "completed")

        return True


# ── Internal helper ────────────────────────────────────────────────────────────

def _inject_header(msg: bytes, header_line: str) -> bytes:
    """
    Insert a header line before Content-Length in a SIP message.
    Used to retrofit auth headers onto a pre-built message without rebuilding.
    """
    try:
        text = msg.decode("utf-8", errors="replace")
        # Find the blank line separating headers from body
        sep = "\r\n\r\n"
        idx = text.find(sep)
        if idx == -1:
            sep = "\r\n\r\n"
            return msg   # can't inject safely

        headers = text[:idx]
        body    = text[idx:]
        # Insert before last header (Content-Length)
        cl_idx  = headers.lower().rfind("\r\ncontent-length:")
        if cl_idx != -1:
            headers = headers[:cl_idx] + f"\r\n{header_line}" + headers[cl_idx:]
        else:
            headers += f"\r\n{header_line}"
        return (headers + body).encode("utf-8")
    except Exception:
        return msg
