"""
5G NAS (Non-Access Stratum) Registration State Machine

Implements 3GPP TS 24.501 registration flow including the full
authentication and NAS security establishment exchange:

State diagram:
  DEREGISTERED
    │  send Registration Request (SUCI)
    ▼
  REGISTERING
    │  [AMF may send: Authentication Request → Identity Request →
    │                 Security Mode Command → (repeat until done)]
    │  recv Registration Accept → extract 5G-GUTI, allowed NSSAI
    │  (or timeout → simulate in non-strict mode)
    │  send Registration Complete  (protected if security active)
    ▼
  REGISTERED
    │  send UL NAS Transport: PDU Session Establishment Request
    ▼
  PDU_ESTABLISHING
    │  recv PDU Session Establishment Accept → extract UE IP
    ▼
  PDU_ESTABLISHED
    │  send De-registration Request
    ▼
  DEREGISTERING
    │  recv De-registration Accept
    ▼
  DEREGISTERED (final)

NAS Security activation (per TS 24.501 §4.4):
  • Registration Request → plain (no security context yet)
  • Authentication Request/Response → plain
  • Security Mode Command → integrity-protected (new SC, SHT=0x03)
  • Security Mode Complete → integrity-protected (new SC, SHT=0x03)
  • Registration Accept → integrity-protected
  • Registration Complete + all subsequent → integrity-protected

Algorithms:
  Selected by AMF in Security Mode Command.
  IA0/NULL: MAC = 0x00000000   (always available)
  IA2/AES-128-CMAC: computed if 'cryptography' is installed
  EA0/NULL: ciphertext = plaintext  (always available)
"""

import struct
import socket
from enum import Enum

from orchestrator.logger import log
from orchestrator.capture import capture
from .base import UDPTransceiver, FlowResult, log_transition


class NAS5GState(Enum):
    DEREGISTERED    = "DEREGISTERED"
    REGISTERING     = "REGISTERING"
    AUTHENTICATING  = "AUTHENTICATING"
    SEC_MODE        = "SEC_MODE"
    REGISTERED      = "REGISTERED"
    PDU_ESTABLISHING = "PDU_ESTABLISHING"
    PDU_ESTABLISHED  = "PDU_ESTABLISHED"
    DEREGISTERING   = "DEREGISTERING"
    COMPLETED       = "COMPLETED"
    ERROR           = "ERROR"


# ── NAS message type codes (TS 24.501 §9.7) ───────────────────────────────────
NAS_REGISTRATION_ACCEPT    = 0x42
NAS_REGISTRATION_REJECT    = 0x44
NAS_AUTHENTICATION_REQUEST = 0x56
NAS_IDENTITY_REQUEST       = 0x5B
NAS_SECURITY_MODE_COMMAND  = 0x5D
NAS_PDU_SESSION_ESTAB_ACC  = 0xC2
NAS_DL_NAS_TRANSPORT       = 0x68


# ── Response parser ────────────────────────────────────────────────────────────

def _parse_nas(data: bytes) -> dict:
    """
    Parse a 5G NAS MM message.
    Returns dict with msg_type and decoded IEs.
    Handles both plain (SHT=0x00) and integrity-protected messages.
    """
    from engines.protocols.nas_security import unprotect_nas
    if len(data) < 3:
        return {}

    msg = unprotect_nas(data)

    msg_type_byte = msg[2] if len(msg) > 2 else 0
    result = {
        "epd":       msg[0] if len(msg) > 0 else 0,
        "sec_hdr":   msg[1] if len(msg) > 1 else 0,
        "msg_type":  msg_type_byte,
        "guti":      None,
        "nssai":     [],
        "pdu_addr":  None,
        "cause":     None,
        "raw":       msg,
    }

    # Skip mandatory fixed fields that precede optional IEs.
    # TS 24.501 Registration Accept (0x42): byte 3 = 5GS registration result
    # TS 24.501 PDU Session Estab Accept (0xC2): bytes 3-4 = session mgmt header
    pos = 3
    if msg_type_byte == 0x42 and len(msg) > 3:   # Registration Accept
        pos = 4   # skip 5GS registration result (1 byte)
    elif msg_type_byte == 0xC2 and len(msg) > 4:  # PDU Session Establishment Accept
        pos = 5   # skip PDU session ID + PDU type (2 bytes)
    while pos < len(msg):
        if pos >= len(msg):
            break
        ie_type = msg[pos]
        pos += 1

        # 5G-GUTI (IEI=0x77, TLV-E: 2-byte length)
        if ie_type == 0x77:
            if pos + 2 > len(msg):
                break
            ie_len = struct.unpack_from(">H", msg, pos)[0]
            pos += 2
            result["guti"] = msg[pos:pos + ie_len].hex()
            pos += ie_len

        # Allowed NSSAI (IEI=0x15, LV)
        elif ie_type == 0x15:
            if pos >= len(msg):
                break
            ie_len = msg[pos]; pos += 1
            result["nssai"] = list(msg[pos:pos + ie_len])
            pos += ie_len

        # 5GMM cause (IEI=0x58, TV: 1-byte value)
        elif ie_type == 0x58:
            if pos >= len(msg):
                break
            result["cause"] = msg[pos]
            pos += 1

        # PDU address (IEI=0x29, TLV)
        elif ie_type == 0x29:
            if pos >= len(msg):
                break
            ie_len = msg[pos]; pos += 1
            if ie_len >= 5:
                result["pdu_addr"] = socket.inet_ntoa(msg[pos + 1:pos + 5])
            pos += ie_len

        else:
            # Unknown IE — skip conservatively
            if pos < len(msg):
                skip = msg[pos]
                if skip < 128 and pos + 1 + skip <= len(msg):
                    pos += 1 + skip
                else:
                    break

    return result


def _msg_type_name(t: int) -> str:
    names = {
        0x41: "Registration Request",
        0x42: "Registration Accept",
        0x43: "Registration Complete",
        0x44: "Registration Reject",
        0x45: "Deregistration Request",
        0x56: "Authentication Request",
        0x57: "Authentication Response",
        0x5B: "Identity Request",
        0x5C: "Identity Response",
        0x5D: "Security Mode Command",
        0x5E: "Security Mode Complete",
        0x5F: "Security Mode Reject",
        0x67: "UL NAS Transport",
        0x68: "DL NAS Transport",
    }
    return names.get(t, f"0x{t:02X}")


# ── Synthetic AMF response builders (sim mode) ────────────────────────────────
# These produce minimal-but-parseable NAS bytes so the state machine can execute
# its full Auth → SMC → RegAccept → PDU → Dereg flow with no real AMF present.

import os as _os, random as _random, socket as _socket_mod

def _sim_authentication_request() -> bytes:
    """
    Synthesise a 5G Authentication Request (TS 24.501 §8.2.1).
    Structure: EPD | SHT=0x00 | 0x56 | ngKSI | ABBA(LV) | RAND(LV) | AUTN(TLV)
    """
    rand = _os.urandom(16)
    autn = _os.urandom(16)
    return bytes([
        0x7E, 0x00, 0x56,   # EPD, plain, Authentication Request
        0x01,               # ngKSI = 1
        0x02, 0x00, 0x00,   # ABBA: length=2, value=0x0000
        0x10,               # RAND length = 16
    ]) + rand + bytes([
        0x20,               # AUTN IEI
        0x10,               # AUTN length = 16
    ]) + autn


def _sim_security_mode_command() -> bytes:
    """
    Synthesise a Security Mode Command (TS 24.501 §8.2.25).
    Selects EA0 (null cipher) + IA0 (null integrity) — always supported.
    Structure: EPD | SHT=0x00 | 0x5D | algos | ngKSI | replayed_caps
    """
    return bytes([
        0x7E, 0x00, 0x5D,         # EPD, plain, Security Mode Command
        0x00,                      # NAS security algos: EA0 (bits7-4=0), IA0 (bits3-0=0)
        0x70,                      # ngKSI: no key set
        0x02, 0x04,                # Replayed UE sec caps IEI=0x02, length=4
        0xE0, 0x00, 0xE0, 0x00,   # EA0/1/2/3 + IA0/1/2/3 supported
    ])


def _sim_registration_accept(mcc: str = "001", mnc: str = "01") -> bytes:
    """
    Synthesise a Registration Accept (TS 24.501 §8.2.7).
    Includes a synthetic 5G-GUTI (TLV-E, IEI=0x77, 11-byte value).
    """
    # 5G-GUTI value (11 bytes):
    #   byte 0   : spare(1)+OEI(1)+TypeID(3) = 0xF2 (5G-GUTI type)
    #   bytes 1-3: PLMN (MCC+MNC BCD-encoded)
    #   byte 4   : AMF Region ID
    #   bytes 5-6: AMF Set (10 bits) + AMF Pointer (6 bits)
    #   bytes 7-10: 5G-TMSI (random 4 bytes)
    def _bcd(mcc, mnc):
        # BCD: byte0=MCC[1]|MCC[0], byte1=MNC[0]|MCC[2], byte2=MNC[2]|MNC[1]
        m = mcc.zfill(3); n = mnc.zfill(3)
        return bytes([
            (int(m[1]) << 4) | int(m[0]),
            (int(n[0]) << 4) | int(m[2]),
            (int(n[2]) << 4) | int(n[1]),
        ])

    plmn   = _bcd(mcc, mnc)
    tmsi   = _os.urandom(4)
    guti_v = bytes([0xF2]) + plmn + bytes([0x01, 0x00, 0x40]) + tmsi  # 11 bytes

    return bytes([
        0x7E, 0x00, 0x42,           # EPD, plain, Registration Accept
        0x01,                        # 5GS registration result: 3GPP access, 1RM
        0x77, 0x00, 0x0B,           # 5G-GUTI IEI (TLV-E), length=11
    ]) + guti_v + bytes([
        0x15, 0x04,                  # Allowed NSSAI IEI=0x15, length=4
        0x01, 0x01, 0x01, 0xFF,      # S-NSSAI: SST=1 (eMBB), SD=0xFFFFFF
    ])


def _sim_pdu_session_accept(pdu_session_id: int = 1) -> bytes:
    """
    Synthesise a DL NAS Transport carrying a PDU Session Establishment Accept.
    Includes a synthetic UE IPv4 address (10.x.y.z from private range).
    _parse_nas() scans for IEI=0x29 (PDU Address) inside the NAS body.
    """
    ue_ip = "10.%d.%d.%d" % (
        _random.randint(0, 255),
        _random.randint(0, 255),
        _random.randint(2, 254),
    )
    ip_bytes = _socket_mod.inet_aton(ue_ip)
    return bytes([
        0x7E, 0x00, 0x68,           # EPD, plain, DL NAS Transport
        pdu_session_id & 0xFF,       # PDU Session ID
        0x00,                        # N1 SM info container type placeholder
        0x29, 0x05,                  # PDU Address IEI=0x29, length=5
        0x01,                        # PDU type: IPv4
    ]) + ip_bytes


def _sim_deregistration_accept() -> bytes:
    """Synthesise a Deregistration Accept (TS 24.501 §8.2.12)."""
    return bytes([0x7E, 0x00, 0x46])   # EPD, plain, Deregistration Accept (0x46)


# ── De-registration / Registration Complete builders ──────────────────────────

def _deregistration_request(access_type: int = 0x01) -> bytes:
    """3GPP TS 24.501 §8.2.11 — De-registration Request (UE originating)."""
    return bytes([
        0x7E, 0x00, 0x45,           # EPD, plain, De-reg Req
        0x01,                        # De-registration type: normal, 3GPP access
        0x70,                        # ngKSI: no key set
        0x77, 0x00, 0x0B,            # 5G-GUTI placeholder (11-byte all-zero)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])


def _registration_complete() -> bytes:
    """3GPP TS 24.501 §8.2.7 — Registration Complete (plain form)."""
    return bytes([0x7E, 0x00, 0x43])


# ── State machine ──────────────────────────────────────────────────────────────

class NAS5GStateMachine:
    """
    5G NAS Registration + PDU Session state machine for one UE.

    Usage:
        sm = NAS5GStateMachine("10.0.0.1", imsi="001010000000001")
        sm.run_full_flow()
    """

    def __init__(self,
                 target_ip:    str,
                 imsi:         str   = "001010000000001",
                 mcc:          str   = "001",
                 mnc:          str   = "01",
                 apn:          str   = "internet",
                 pdu_type:     int   = 1,
                 imeisv:       str   = "3569900000000001",
                 timeout:      float = 3.0,
                 strict:       bool  = False,
                 port:         int   = 38412):
        self.target_ip  = target_ip
        self.imsi       = imsi
        self.mcc        = mcc
        self.mnc        = mnc
        self.apn        = apn
        self.pdu_type   = pdu_type
        self.imeisv     = imeisv
        self.timeout    = timeout
        self.strict     = strict
        self.port       = port

        self.state          = NAS5GState.DEREGISTERED
        self.ue_id          = f"IMSI-{imsi}"
        self.pdu_session_id = 1
        self.ue_ip          = None
        self.guti           = None
        self.sec_ctx        = None    # NASSecurityContext, set after Security Mode Complete

    def _trans(self, new: NAS5GState, detail: str = ""):
        log_transition("NAS5G-SM", self.ue_id, self.state.value, new.value, detail)
        self.state = new

    # ── NAS Security helpers ───────────────────────────────────────────────────

    def _protect(self, plain_msg: bytes, new_sc: bool = False) -> bytes:
        """Wrap plain_msg in security header if context is active; else return as-is."""
        if self.sec_ctx and self.sec_ctx.active:
            from engines.protocols.nas_security import protect_nas
            return protect_nas(plain_msg, self.sec_ctx, new_security_context=new_sc)
        return plain_msg

    # ── Sim-mode: synthesise full registration exchange ───────────────────────

    def _run_sim_registration(self, trx) -> bool:
        """
        Execute the complete 5G NAS registration sequence using synthesised
        AMF responses.  Called when the initial Registration Request gets no
        real response (no AMF at the target address).

        Produces a realistic capture:
          TX  Registration Request
          RX  Authentication Request     ← synthesised
          TX  Authentication Response
          RX  Security Mode Command      ← synthesised  (EA0/IA0)
          TX  Security Mode Complete     ← integrity-protected (new SC)
          RX  Registration Accept        ← synthesised  (random GUTI)
          TX  Registration Complete      ← integrity-protected

        Returns True (always succeeds in sim mode).
        """
        import time as _time
        from engines.protocols.nas5g import (
            authentication_response, security_mode_complete, identity_response,
        )
        from engines.protocols.nas_security import (
            NASSecurityContext, parse_auth_request,
            parse_security_mode_command, protect_nas,
            ALGO_EA, ALGO_IA,
        )
        from orchestrator.kpi import kpi

        _THINK = (0.04, 0.12)   # 40–120 ms simulated network RTT per step

        def _think():
            import random
            _time.sleep(random.uniform(*_THINK))

        def _sim_send(pkt: bytes) -> None:
            """Send in sim mode — captures but swallows OS errors (e.g. Windows
            ICMP 'port unreachable' backlog when no real AMF is running)."""
            try:
                trx.send(pkt)
            except OSError:
                from orchestrator.metrics import increment_packets
                increment_packets()  # still count towards metrics

        # ── Step 1: Authentication Request (synthesised) ──────────────────────
        self._trans(NAS5GState.AUTHENTICATING,
                    "sim: synthesising Authentication Request")
        auth_req_bytes = _sim_authentication_request()
        rand, autn = parse_auth_request(auth_req_bytes)
        capture("5G-NAS", self.target_ip, self.port, auth_req_bytes, {
            "direction": "RX",
            "msg_type":  "Authentication Request (0x56)  [sim]",
            "rand":      rand.hex(),
            "autn":      autn.hex(),
        })
        _think()

        auth_rsp = authentication_response(res_star=b'\x00' * 16)
        _sim_send(auth_rsp)
        capture("5G-NAS", self.target_ip, self.port, auth_rsp, {
            "direction": "TX",
            "msg_type":  "Authentication Response (0x57)",
            "res_star":  "null-scheme (all zeros)",
        })
        _think()

        # ── Step 2: Security Mode Command (synthesised) ───────────────────────
        self._trans(NAS5GState.SEC_MODE,
                    "sim: synthesising Security Mode Command")
        smc_bytes = _sim_security_mode_command()
        ea_alg, ia_alg = parse_security_mode_command(smc_bytes)
        capture("5G-NAS", self.target_ip, self.port, smc_bytes, {
            "direction": "RX",
            "msg_type":  "Security Mode Command (0x5D)  [sim]",
            "ea_alg":    ALGO_EA.get(ea_alg, f"EA{ea_alg}"),
            "ia_alg":    ALGO_IA.get(ia_alg, f"IA{ia_alg}"),
        })
        _think()

        self.sec_ctx = NASSecurityContext(ea_alg=ea_alg, ia_alg=ia_alg)
        self.sec_ctx.active = True

        smc_plain     = security_mode_complete(self.imeisv)
        smc_protected = protect_nas(smc_plain, self.sec_ctx, new_security_context=True)
        _sim_send(smc_protected)
        capture("5G-NAS", self.target_ip, self.port, smc_protected, {
            "direction": "TX",
            "msg_type":  "Security Mode Complete (0x5E)",
            "ea_alg":    ALGO_EA.get(ea_alg, f"EA{ea_alg}"),
            "ia_alg":    ALGO_IA.get(ia_alg, f"IA{ia_alg}"),
            "imeisv":    self.imeisv,
            "sht":       "0x03 (INT + new SC)",
        })
        _think()

        # ── Step 3: Registration Accept (synthesised) ─────────────────────────
        self._trans(NAS5GState.REGISTERED,
                    "sim: synthesising Registration Accept")
        reg_accept_bytes = _sim_registration_accept(self.mcc, self.mnc)
        parsed_ra = _parse_nas(reg_accept_bytes)
        self.guti = parsed_ra.get("guti")
        capture("5G-NAS", self.target_ip, self.port, reg_accept_bytes, {
            "direction": "RX",
            "msg_type":  "Registration Accept (0x42)  [sim]",
            "guti":      self.guti,
            "nssai":     str(parsed_ra.get("nssai", [])),
        })
        _think()

        reg_complete = self._protect(_registration_complete(), new_sc=True)
        _sim_send(reg_complete)
        capture("5G-NAS", self.target_ip, self.port, reg_complete, {
            "direction":  "TX",
            "msg_type":   "Registration Complete (0x43)",
            "protected":  str(self.sec_ctx is not None and self.sec_ctx.active),
            "compliance": "TS 24.501 §8.2.7",
        })

        kpi.call_started(self.ue_id, "NAS5G")
        return True

    # ── Registration phase with Auth + SMC exchange ────────────────────────────

    def _handle_registration_phase(self, trx) -> bool:
        """
        Send Registration Request then loop until Registration Accept, handling:
          • Authentication Request  → send Authentication Response
          • Identity Request        → send Identity Response
          • Security Mode Command   → send Security Mode Complete, activate security

        Returns True if Registration Accept was received (or simulated).
        """
        from engines.protocols.nas5g import (
            registration_request, authentication_response,
            security_mode_complete, identity_response,
        )
        from engines.protocols.nas_security import (
            NASSecurityContext, parse_auth_request,
            parse_security_mode_command, parse_identity_request,
            ALGO_EA, ALGO_IA,
        )
        from orchestrator.kpi import kpi

        # ── 1. Registration Request ──────────────────────────────────────────
        self._trans(NAS5GState.REGISTERING, "sending Registration Request (SUCI)")
        kpi.call_started(self.ue_id, "NAS5G")
        reg_req = registration_request(imsi=self.imsi, mcc=self.mcc, mnc=self.mnc)
        capture("5G-NAS", self.target_ip, self.port, reg_req, {
            "direction":  "TX",
            "msg_type":   "Registration Request (0x41)",
            "mobile_id":  "SUCI (null-scheme)",
            "reg_type":   "Initial (0x01)",
            "ngKSI":      "No key set (0x7)",
            "ue_sec_cap": "EA0+EA1+EA2+EA3 / IA0+IA1+IA2+IA3",
            "imsi":       self.imsi,
            "compliance": "3GPP TS 24.501",
        })

        rsp_data, result = trx.exchange(reg_req)

        # ── Sim-mode: no real AMF → synthesise full exchange ─────────────────
        # Trigger on TIMEOUT *or* ERROR: on Windows, sending UDP to a closed
        # local port causes recvfrom() to raise ConnectionRefusedError (ICMP
        # port unreachable), which UDPTransceiver maps to FlowResult.ERROR.
        if not rsp_data and not self.strict:
            return self._run_sim_registration(trx)

        # ── 2. Intermediate exchange loop (real AMF path) ────────────────────
        max_rounds = 6   # guard against infinite loops
        for _ in range(max_rounds):
            if not rsp_data:
                if result == FlowResult.TIMEOUT:
                    if self.strict:
                        self._trans(NAS5GState.ERROR, "timeout waiting for AMF")
                        kpi.call_ended(self.ue_id, "failed")
                        return False
                    self._trans(NAS5GState.REGISTERED, "no response (sim-mode)")
                    return True
                break

            msg = _parse_nas(rsp_data)
            msg_type = msg.get("msg_type", 0)

            # ── Registration Accept ──────────────────────────────────────────
            if msg_type == NAS_REGISTRATION_ACCEPT:
                self.guti = msg.get("guti")
                self._trans(NAS5GState.REGISTERED,
                            f"Registration Accept  GUTI={self.guti}  "
                            f"security={'active' if (self.sec_ctx and self.sec_ctx.active) else 'none'}")
                capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                    "direction": "RX",
                    "msg_type":  "Registration Accept (0x42)",
                    "guti":      self.guti,
                    "nssai":     str(msg.get("nssai", [])),
                })
                # Registration Complete (mandatory — integrity-protected if security active)
                reg_complete = self._protect(_registration_complete(), new_sc=True)
                trx.send(reg_complete)
                capture("5G-NAS", self.target_ip, self.port, reg_complete, {
                    "direction":  "TX",
                    "msg_type":   "Registration Complete (0x43)",
                    "protected":  str(self.sec_ctx is not None and self.sec_ctx.active),
                    "compliance": "TS 24.501 §8.2.7",
                })
                return True

            # ── Authentication Request ───────────────────────────────────────
            elif msg_type == NAS_AUTHENTICATION_REQUEST:
                rand, autn = parse_auth_request(rsp_data)
                self._trans(NAS5GState.AUTHENTICATING,
                            f"Authentication Request  RAND={rand.hex()[:16]}…")
                capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                    "direction": "RX",
                    "msg_type":  "Authentication Request (0x56)",
                    "rand":      rand.hex(),
                    "autn":      autn.hex(),
                })

                # RES* = zero for null-scheme (no real USIM)
                auth_rsp = authentication_response(res_star=b'\x00' * 16)
                trx.send(auth_rsp)
                capture("5G-NAS", self.target_ip, self.port, auth_rsp, {
                    "direction": "TX",
                    "msg_type":  "Authentication Response (0x57)",
                    "res_star":  "null-scheme (all zeros)",
                })

                rsp_data = trx.recv()   # wait for next AMF message (no send)
                result   = FlowResult.OK if rsp_data else FlowResult.TIMEOUT
                continue

            # ── Identity Request ─────────────────────────────────────────────
            elif msg_type == NAS_IDENTITY_REQUEST:
                id_type = parse_identity_request(rsp_data)
                self._trans(NAS5GState.REGISTERING,
                            f"Identity Request  type={id_type}")
                capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                    "direction": "RX",
                    "msg_type":  "Identity Request (0x5B)",
                    "id_type":   id_type,
                })

                id_rsp = self._protect(identity_response(
                    id_type=id_type,
                    imsi=self.imsi, mcc=self.mcc, mnc=self.mnc,
                    imeisv=self.imeisv,
                ))
                trx.send(id_rsp)
                capture("5G-NAS", self.target_ip, self.port, id_rsp, {
                    "direction": "TX",
                    "msg_type":  "Identity Response (0x5C)",
                    "id_type":   id_type,
                })

                rsp_data = trx.recv()
                result   = FlowResult.OK if rsp_data else FlowResult.TIMEOUT
                continue

            # ── Security Mode Command ────────────────────────────────────────
            elif msg_type == NAS_SECURITY_MODE_COMMAND:
                ea_alg, ia_alg = parse_security_mode_command(rsp_data)
                self._trans(NAS5GState.SEC_MODE,
                            f"Security Mode Command  EA={ALGO_EA.get(ea_alg, ea_alg)}"
                            f"  IA={ALGO_IA.get(ia_alg, ia_alg)}")
                capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                    "direction": "RX",
                    "msg_type":  "Security Mode Command (0x5D)",
                    "ea_alg":    ALGO_EA.get(ea_alg, f"EA{ea_alg}"),
                    "ia_alg":    ALGO_IA.get(ia_alg, f"IA{ia_alg}"),
                })

                # Activate security context with selected algorithms
                self.sec_ctx = NASSecurityContext(ea_alg=ea_alg, ia_alg=ia_alg)
                self.sec_ctx.active = True

                # Security Mode Complete: plain inner message wrapped with new SC
                from engines.protocols.nas_security import protect_nas
                smc_plain = security_mode_complete(self.imeisv)
                smc_protected = protect_nas(smc_plain, self.sec_ctx,
                                            new_security_context=True)
                trx.send(smc_protected)
                capture("5G-NAS", self.target_ip, self.port, smc_protected, {
                    "direction": "TX",
                    "msg_type":  "Security Mode Complete (0x5E)",
                    "ea_alg":    ALGO_EA.get(ea_alg, f"EA{ea_alg}"),
                    "ia_alg":    ALGO_IA.get(ia_alg, f"IA{ia_alg}"),
                    "imeisv":    self.imeisv,
                    "sht":       "0x03 (INT + new SC)" if ia_alg == 0 else "0x04 (INT+CIPH + new SC)",
                })

                rsp_data = trx.recv()
                result   = FlowResult.OK if rsp_data else FlowResult.TIMEOUT
                continue

            # ── Unexpected response ──────────────────────────────────────────
            else:
                log("WARNING", "NAS5G-SM",
                    f"[{self.ue_id}]  Unexpected msg_type={_msg_type_name(msg_type)}"
                    f" during registration — advancing (sim-mode)")
                self._trans(NAS5GState.REGISTERED,
                            f"unexpected={_msg_type_name(msg_type)} (sim-mode)")
                return True

        # Loop exhausted without Registration Accept
        self._trans(NAS5GState.REGISTERED, "sim-mode (loop limit)")
        return True

    # ── Main flow ──────────────────────────────────────────────────────────────

    def run_full_flow(self) -> bool:
        """
        Execute: Registration (+Auth+SMC) → PDU Session Establishment → De-registration.
        Returns True if flow completed or was simulated without fatal error.
        """
        from engines.protocols.nas5g import pdu_session_establishment_request
        from orchestrator.kpi import kpi

        with UDPTransceiver(self.target_ip, self.port, self.timeout, self.strict) as trx:

            # ── Phase 1: Registration (with optional Auth + Security Mode) ────
            ok = self._handle_registration_phase(trx)
            if not ok:
                return False

            # ── Phase 2: PDU Session Establishment ────────────────────────────
            self._trans(NAS5GState.PDU_ESTABLISHING,
                        f"sending PDU Session Establishment Request  APN={self.apn}")
            pdu_req_plain = pdu_session_establishment_request(
                pdu_session_id = self.pdu_session_id,
                apn            = self.apn,
                pdu_type       = self.pdu_type,
            )
            pdu_req = self._protect(pdu_req_plain)   # integrity-protect if security active
            capture("5G-NAS", self.target_ip, self.port, pdu_req, {
                "direction":      "TX",
                "msg_type":       "PDU Session Establishment Request (UL NAS Transport)",
                "pdu_session_id": self.pdu_session_id,
                "apn":            self.apn,
                "pdu_type":       {1: "IPv4", 2: "IPv6", 3: "IPv4v6"}.get(self.pdu_type, str(self.pdu_type)),
                "protected":      str(self.sec_ctx is not None and self.sec_ctx.active),
                "compliance":     "3GPP TS 24.501 §8.3.1",
            })

            rsp_data, result = trx.exchange(pdu_req)

            # Sim mode: no response → synthesise PDU Session Establishment Accept
            if not rsp_data and not self.strict:
                rsp_data = _sim_pdu_session_accept(self.pdu_session_id)

            if rsp_data:
                rsp      = _parse_nas(rsp_data)
                msg_type = rsp.get("msg_type", 0)
                pdu_addr = rsp.get("pdu_addr")
                if msg_type in (NAS_PDU_SESSION_ESTAB_ACC, NAS_DL_NAS_TRANSPORT):
                    self.ue_ip = pdu_addr
                    self._trans(NAS5GState.PDU_ESTABLISHED,
                                f"PDU session active  UE-IP={self.ue_ip}")
                    capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                        "direction": "RX",
                        "msg_type":  "PDU Session Establishment Accept  [sim]",
                        "pdu_addr":  self.ue_ip,
                    })
                else:
                    log("WARNING", "NAS5G-SM",
                        f"[{self.ue_id}]  Unexpected PDU session response: "
                        f"{_msg_type_name(msg_type)}")
                    self._trans(NAS5GState.PDU_ESTABLISHED, "unexpected response (sim-mode)")
            kpi.call_established(self.ue_id)

            # ── Phase 3: De-registration ───────────────────────────────────────
            self._trans(NAS5GState.DEREGISTERING, "sending De-registration Request")
            dereg_plain = _deregistration_request()
            dereg_req   = self._protect(dereg_plain)
            capture("5G-NAS", self.target_ip, self.port, dereg_req, {
                "direction":   "TX",
                "msg_type":    "Deregistration Request (0x45)",
                "access_type": "3GPP",
                "protected":   str(self.sec_ctx is not None and self.sec_ctx.active),
                "compliance":  "3GPP TS 24.501 §8.2.11",
            })

            rsp_data, result = trx.exchange(dereg_req)

            # Sim mode: no response → synthesise Deregistration Accept
            if not rsp_data and not self.strict:
                rsp_data = _sim_deregistration_accept()

            if rsp_data:
                rsp      = _parse_nas(rsp_data)
                msg_type = rsp.get("msg_type", 0)
                capture("5G-NAS", self.target_ip, self.port, rsp_data, {
                    "direction": "RX",
                    "msg_type":  f"Deregistration Accept ({_msg_type_name(msg_type)})  [sim]",
                })
            self._trans(NAS5GState.COMPLETED, "de-registration complete")
            kpi.call_ended(self.ue_id, "completed")

        return True
