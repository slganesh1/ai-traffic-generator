"""
Integrated UE Engine — NAS ↔ GTP ↔ SIP ↔ RTP full call flow

Mirrors the real VoLTE/IMS call path in a 4G/5G network:

  ┌─────────────────────────────────────────────────────────┐
  │  Phase 1: NAS Registration                              │
  │    UE → AMF/MME: Registration Request (SUCI)           │
  │    AMF/MME → UE: Registration Accept (GUTI, NSSAI)     │
  │                         ↓  imsi, local_ip              │
  │  Phase 2: GTP-C Bearer Setup                           │
  │    MME → SGW/PGW: Create Session Request               │
  │    SGW/PGW → MME: Create Session Response (TEID, PDN IP)│
  │                         ↓  sgw_teid_c, pdn_ip          │
  │  Phase 3: SIP/IMS Call Setup                           │
  │    UE → P-CSCF: REGISTER (Contact = pdn_ip)           │
  │    UE → P-CSCF: INVITE (SDP c= pdn_ip, m=audio port)  │
  │    P-CSCF → UE: 200 OK (SDP with remote RTP endpoint) │
  │    UE → P-CSCF: ACK                                    │
  │                         ↓  remote_rtp_ip:port, codec   │
  │  Phase 4: RTP Media Flow                               │
  │    UE ←→ Media GW: RTP/RTCP (AMR-NB/WB, G.711)       │
  │                                                         │
  │  Phase 5: Teardown                                      │
  │    SIP BYE → GTP Delete Session → NAS De-registration  │
  └─────────────────────────────────────────────────────────┘

Key data passed between layers:
  NAS  → GTP : imsi, local_ip (outbound interface)
  GTP  → SIP : pdn_ip (UE's IP in packet core), sgw_teid_c
  SIP  → RTP : remote_rtp_ip, remote_rtp_port, negotiated_codec
  All layers → KPI: single ue_id tracks full setup latency

KPI events:
  call_started()     — NAS Registration starts
  call_established() — SIP 200 OK received (not GTP response)
  rtp_quality()      — after RTP stream ends
  call_ended()       — after BYE + GTP teardown
"""

import socket as _socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.kpi import kpi


# ── UE Context — carries state across all 4 protocol layers ───────────────────

@dataclass
class UEContext:
    """Single UE's end-to-end state, populated layer by layer."""

    # Identity
    session_id: str = ""
    ue_id:    str = ""
    imsi:     str = ""
    msisdn:   str = ""
    mcc:      str = "001"
    mnc:      str = "01"
    apn:      str = "internet.mnc001.mcc001.gprs"

    # Network topology
    target_ip:   str = "127.0.0.1"    # SGW / P-CSCF / AMF IP
    local_ip:    str = ""             # detected outbound IP

    # NAS layer output
    guti:        str = ""
    nas_ok:      bool = False

    # GTP layer output
    pdn_ip:      str  = ""            # UE's IP assigned by PDN GW
    local_teid_c:int  = 0
    local_teid_u:int  = 0
    sgw_teid_c:  int  = 0
    sgw_teid_u:  int  = 0
    sgw_ip:      str  = ""
    sgw_ip_u:    str  = ""
    gtp_ok:      bool = False

    # SIP layer output
    sip_call_id:      str  = ""
    sip_from_tag:     str  = ""
    sip_to_tag:       str  = ""
    rtp_port:         int  = 0        # local RTP port offered in SDP
    rtp_ssrc:         int  = 0
    remote_rtp_ip:    str  = ""       # from 200 OK SDP c= line
    remote_rtp_port:  int  = 0        # from 200 OK SDP m= line
    negotiated_codec: str  = "AMR-NB"
    sip_ok:           bool = False

    # RTP layer output
    rtp_packets_sent: int   = 0
    rtp_loss_pct:     float = 0.0
    rtp_jitter_ms:    float = 0.0
    rtp_ok:           bool  = False

    # RRC layer output (populated when enable_rrc=True)
    rrc_setup_ms:   float = 0.0   # IDLE → RRC_CONNECTED
    drb_setup_ms:   float = 0.0   # RRC_CONNECTED → DRB_ACTIVE
    rrc_release_ms: float = 0.0   # → COMPLETED
    rrc_ok:         bool  = False

    # Layer timing (seconds, monotonic)
    t_start:           float = 0.0
    t_rrc_connected:   float = 0.0   # after RRC Setup (if enable_rrc)
    t_nas_done:        float = 0.0
    t_gtp_done:        float = 0.0
    t_drb_active:      float = 0.0   # after DRB setup (if enable_rrc)
    t_sip_estab:       float = 0.0
    t_rtp_done:        float = 0.0
    t_done:            float = 0.0

    @property
    def total_setup_ms(self) -> float:
        """End-to-end setup: NAS start → SIP 200 OK (ms)."""
        if self.t_sip_estab and self.t_start:
            return round((self.t_sip_estab - self.t_start) * 1000, 1)
        return 0.0

    @property
    def rtp_target_ip(self) -> str:
        """Best-effort remote RTP IP: from SDP, else target."""
        return self.remote_rtp_ip or self.target_ip

    @property
    def rtp_target_port(self) -> int:
        """Best-effort remote RTP port: from SDP, else 4000."""
        return self.remote_rtp_port or 4000


# ── Integrated flow for one UE ────────────────────────────────────────────────

class IntegratedUEFlow:
    """
    Runs all 4 protocol layers in sequence for one UE,
    passing data extracted from each layer into the next.

    Usage:
        ctx = UEContext(ue_id="ue0001", imsi="001010000000001",
                        target_ip="10.0.0.1")
        flow = IntegratedUEFlow(ctx, config)
        ok = flow.run()
    """

    def __init__(self, ctx: UEContext, config: dict):
        self.ctx    = ctx
        self.config = config
        self.strict = config.get("strict", False)
        self.timeout = float(config.get("timeout", 3.0))
        self.session_mgr = config.get("_session_manager")

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self) -> bool:
        ctx = self.ctx
        ctx.t_start   = time.monotonic()
        ctx.local_ip  = _detect_ip(ctx.target_ip)
        ctx.pdn_ip    = ctx.local_ip   # default: use outbound IP as PDN IP
        self._ctx_update(
            state="NAS_START",
            local_ip=ctx.local_ip,
            pdn_ip=ctx.pdn_ip,
        )
        self._ctx_mark("nas_start")

        enable_rrc = self.config.get("enable_rrc", False)
        _rrc = None   # RRCStateMachine instance, reused across phases

        kpi.call_started(ctx.ue_id, "SIP")
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] ▶ {'RRC+' if enable_rrc else ''}NAS→GTP→SIP→RTP"
            f"  target={ctx.target_ip}  local={ctx.local_ip}  IMSI={ctx.imsi}")

        # Phase 0: RRC Setup (optional — gate on enable_rrc)
        if enable_rrc:
            _rrc = self._run_rrc_setup(ctx)

        # Phase 1: NAS
        ctx.nas_ok = self._run_nas()
        ctx.t_nas_done = time.monotonic()
        self._ctx_update(state="NAS_DONE", assigned_ip=ctx.pdn_ip,
                         pdn_ip=ctx.pdn_ip)
        self._ctx_layer("nas", ok=ctx.nas_ok, guti=ctx.guti,
                        pdu_ip=ctx.pdn_ip)
        self._ctx_mark("nas_done")
        _ms = (ctx.t_nas_done - ctx.t_start) * 1000
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] NAS {'OK' if ctx.nas_ok else 'SIM'}  ({_ms:.0f}ms)")

        # Phase 2: GTP
        ctx.gtp_ok = self._run_gtp()
        ctx.t_gtp_done = time.monotonic()
        self._ctx_update(state="GTP_DONE",
                         remote_teid_c=ctx.sgw_teid_c,
                         remote_teid_u=ctx.sgw_teid_u,
                         upf_teid=ctx.sgw_teid_u or ctx.sgw_teid_c,
                         upf_ip=ctx.sgw_ip_u or ctx.sgw_ip)
        self._ctx_layer("gtp", ok=ctx.gtp_ok,
                        sgw_teid_c=ctx.sgw_teid_c,
                        sgw_teid_u=ctx.sgw_teid_u,
                        sgw_ip=ctx.sgw_ip,
                        sgw_ip_u=ctx.sgw_ip_u)
        self._ctx_mark("gtp_done")
        _ms = (ctx.t_gtp_done - ctx.t_nas_done) * 1000
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] GTP {'OK' if ctx.gtp_ok else 'SIM'}  "
            f"sgw_teid=0x{ctx.sgw_teid_c:08X}  pdn={ctx.pdn_ip}  ({_ms:.0f}ms)")

        # Phase 2.5: DRB setup (optional — after PDU Session, user-plane TEID known)
        if enable_rrc and _rrc is not None:
            self._run_drb_setup(ctx, _rrc)

        # Phase 3: SIP
        ctx.sip_ok = self._run_sip()
        ctx.t_sip_estab = time.monotonic()
        self._ctx_update(state="SIP_DONE",
                         sip_call_id=ctx.sip_call_id,
                         sip_from_tag=ctx.sip_from_tag,
                         sip_to_tag=ctx.sip_to_tag,
                         rtp_local_port=ctx.rtp_port,
                         rtp_ssrc=ctx.rtp_ssrc,
                         rtp_remote_ip=ctx.remote_rtp_ip,
                         rtp_remote_port=ctx.remote_rtp_port,
                         codec=ctx.negotiated_codec)
        self._ctx_layer("sip", ok=ctx.sip_ok,
                        call_id=ctx.sip_call_id,
                        from_tag=ctx.sip_from_tag,
                        to_tag=ctx.sip_to_tag,
                        rtp_ssrc=ctx.rtp_ssrc,
                        remote_rtp_ip=ctx.remote_rtp_ip,
                        remote_rtp_port=ctx.remote_rtp_port,
                        codec=ctx.negotiated_codec)
        self._ctx_mark("sip_done")
        _ms = (ctx.t_sip_estab - ctx.t_gtp_done) * 1000
        if ctx.sip_ok:
            kpi.call_established(ctx.ue_id)
            log("INFO", "IntegratedUE",
                f"[{ctx.ue_id}] SIP ESTABLISHED  "
                f"remote_rtp={ctx.remote_rtp_ip}:{ctx.remote_rtp_port}"
                f"  codec={ctx.negotiated_codec}  ({_ms:.0f}ms)")
        else:
            kpi.call_ended(ctx.ue_id, "failed")
            log("WARNING", "IntegratedUE",
                f"[{ctx.ue_id}] SIP failed — skipping RTP")
            if enable_rrc and _rrc is not None:
                _rrc.release()
                ctx.rrc_release_ms = _rrc.kpi.rrc_release_ms
            ctx.t_done = time.monotonic()
            return False

        # Phase 4: RTP media
        ctx.rtp_ok = self._run_rtp()
        ctx.t_rtp_done = time.monotonic()
        self._ctx_update(state="RTP_DONE")
        self._ctx_layer("rtp", ok=ctx.rtp_ok,
                        packets_sent=ctx.rtp_packets_sent,
                        loss_pct=ctx.rtp_loss_pct,
                        jitter_ms=ctx.rtp_jitter_ms,
                        codec=ctx.negotiated_codec)
        self._ctx_mark("rtp_done")
        _ms = (ctx.t_rtp_done - ctx.t_sip_estab) * 1000
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] RTP done  pkts={ctx.rtp_packets_sent}"
            f"  loss={ctx.rtp_loss_pct:.1f}%  jitter={ctx.rtp_jitter_ms:.1f}ms"
            f"  ({_ms:.0f}ms)")

        kpi.rtp_quality(ctx.ue_id, ctx.rtp_loss_pct,
                        ctx.rtp_jitter_ms, ctx.negotiated_codec)
        kpi.call_ended(ctx.ue_id, "completed")

        # Phase 5: RRC Release (optional)
        if enable_rrc and _rrc is not None:
            self._run_rrc_release(ctx, _rrc)

        ctx.t_done = time.monotonic()
        total_ms = (ctx.t_done - ctx.t_start) * 1000
        self._ctx_update(state="COMPLETED")
        self._ctx_kpi("total_setup_ms", ctx.total_setup_ms)
        self._ctx_kpi("total_ms", round(total_ms, 1))
        self._ctx_mark("done")
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] Complete  total={total_ms:.0f}ms"
            f"  setup={ctx.total_setup_ms}ms"
            + (f"  rrc_setup={ctx.rrc_setup_ms:.0f}ms"
               f"  drb={ctx.drb_setup_ms:.0f}ms" if enable_rrc else ""))
        return True

    def _ctx_update(self, **fields) -> None:
        if self.session_mgr and self.ctx.ue_id:
            self.session_mgr.update_context(self.ctx.ue_id, **fields)

    def _ctx_layer(self, layer: str, **values) -> None:
        if self.session_mgr and self.ctx.ue_id:
            self.session_mgr.set_layer(self.ctx.ue_id, layer, **values)

    def _ctx_kpi(self, name: str, value) -> None:
        if self.session_mgr and self.ctx.ue_id:
            self.session_mgr.set_kpi(self.ctx.ue_id, name, value)

    def _ctx_mark(self, event: str) -> None:
        if self.session_mgr and self.ctx.ue_id:
            self.session_mgr.mark(self.ctx.ue_id, event)

    # ── Phase 0: RRC Setup ────────────────────────────────────────────────────

    def _run_rrc_setup(self, ctx) -> "RRCStateMachine":
        from engines.state_machines.rrc_sm import RRCStateMachine
        rrc = RRCStateMachine(
            ue_id        = ctx.ue_id,
            ue_category  = self.config.get("ue_category", "NR_CAT1"),
            timing_scale = float(self.config.get("rrc_timing_scale", 1.0)),
        )
        rrc.setup()
        ctx.rrc_setup_ms    = rrc.kpi.rrc_setup_ms
        ctx.rrc_ok          = True
        ctx.t_rrc_connected = time.monotonic()
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] RRC_CONNECTED  setup={ctx.rrc_setup_ms:.1f}ms")
        return rrc

    # ── Phase 2.5: DRB setup ──────────────────────────────────────────────────

    def _run_drb_setup(self, ctx, rrc) -> None:
        rrc.setup_drb()
        ctx.drb_setup_ms = rrc.kpi.drb_setup_ms
        ctx.t_drb_active = time.monotonic()
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] DRB_ACTIVE  drb={ctx.drb_setup_ms:.1f}ms")

    # ── Phase 5: RRC Release ──────────────────────────────────────────────────

    def _run_rrc_release(self, ctx, rrc) -> None:
        rrc.release()
        ctx.rrc_release_ms = rrc.kpi.rrc_release_ms
        log("INFO", "IntegratedUE",
            f"[{ctx.ue_id}] RRC_COMPLETED  release={ctx.rrc_release_ms:.1f}ms"
            f"  rrc_total={rrc.kpi.total_ms:.1f}ms")

    # ── Phase 1: NAS Registration ─────────────────────────────────────────────

    def _run_nas(self) -> bool:
        ctx = self.ctx
        try:
            from engines.state_machines.nas5g_sm import NAS5GStateMachine
            sm = NAS5GStateMachine(
                target_ip = ctx.target_ip,
                imsi      = ctx.imsi,
                mcc       = ctx.mcc,
                mnc       = ctx.mnc,
                apn       = ctx.apn,
                timeout   = self.timeout,
                strict    = self.strict,
                port      = int(self.config.get("nas_port", 38412)),
            )
            ok = sm.run_full_flow()
            ctx.nas_ok = ok
            # Extract simulated UE IP if NAS SM exposes it
            if hasattr(sm, "ue_ip") and sm.ue_ip:
                ctx.pdn_ip = sm.ue_ip
            return ok
        except Exception as e:
            log("WARNING", "IntegratedUE", f"[{ctx.ue_id}] NAS error: {e}")
            return False

    # ── Phase 2: GTP-C Bearer Setup ───────────────────────────────────────────

    def _run_gtp(self) -> bool:
        ctx = self.ctx
        try:
            from engines.state_machines.gtpv2_sm import GTPv2StateMachine
            sm = GTPv2StateMachine(
                target_ip = ctx.target_ip,
                imsi      = ctx.imsi,
                msisdn    = ctx.msisdn,
                mcc       = ctx.mcc,
                mnc       = ctx.mnc,
                apn       = ctx.apn,
                local_ip  = ctx.local_ip,
                timeout   = self.timeout,
                strict    = self.strict,
            )
            ok = sm.run_full_flow()
            # Capture GTP layer state into UE context
            ctx.local_teid_c = sm.local_teid
            ctx.sgw_teid_c = sm.sgw_teid_c
            ctx.sgw_teid_u = sm.sgw_teid_u
            ctx.sgw_ip     = sm.sgw_ip
            ctx.sgw_ip_u   = sm.sgw_ip_u
            # In real network: PDN IP comes from Create Session Response
            # PAA IE (PDN Address Allocation). In sim mode we keep local_ip.
            # If SGW responded and assigned a TEID, it likely assigned a PDN IP too.
            # For now: pdn_ip stays as local_ip (routable).
            return ok
        except Exception as e:
            log("WARNING", "IntegratedUE", f"[{ctx.ue_id}] GTP error: {e}")
            return False

    # ── Phase 3: SIP Registration + Call ─────────────────────────────────────

    def _run_sip(self) -> bool:
        ctx = self.ctx
        try:
            from engines.state_machines.sip_sm import SIPStateMachine
            ue_idx = int(ctx.ue_id.split("_")[-1]) if "_" in ctx.ue_id else 0
            sm = SIPStateMachine(
                proxy_ip       = ctx.target_ip,
                from_user      = f"ue{ue_idx:04d}",
                to_user        = self.config.get("to_user", "pstn001"),
                domain         = self.config.get("domain", ctx.target_ip),
                username       = self.config.get("username", f"ue{ue_idx:04d}"),
                password       = self.config.get("password", ""),
                # Use PDN IP so SDP c= line reflects UE's packet-core IP
                local_ip       = ctx.pdn_ip or ctx.local_ip,
                rtp_port       = ctx.rtp_port or (20000 + (ue_idx * 2)),
                timeout        = self.timeout,
                call_duration  = float(self.config.get("call_duration", 1.0)),
                strict         = self.strict,
                skip_register  = self.config.get("skip_register", False),
                call_id        = ctx.sip_call_id,
                rtp_ssrc       = ctx.rtp_ssrc,
            )
            ok = sm.run_full_flow()
            # Pull SIP/SDP results back into UE context
            ctx.sip_call_id      = sm.dialog.call_id
            ctx.sip_from_tag     = sm.dialog.from_tag or ""
            ctx.sip_to_tag       = sm.dialog.to_tag or ""
            ctx.remote_rtp_ip    = sm.remote_rtp_ip   or ctx.target_ip
            ctx.remote_rtp_port  = sm.remote_rtp_port or 4000
            ctx.negotiated_codec = sm.negotiated_codec
            ctx.rtp_port         = sm.rtp_port
            return ok
        except Exception as e:
            log("WARNING", "IntegratedUE", f"[{ctx.ue_id}] SIP error: {e}")
            return False

    # ── Phase 4: RTP Media ────────────────────────────────────────────────────

    def _run_rtp(self) -> bool:
        ctx = self.ctx
        try:
            from engines.rtp_engine import start_rtp, RTPStreamStats
            packets = int(self.config.get("rtp_packets", 100))
            condition = self.config.get("condition", "good")

            start_rtp(
                target_ip = ctx.rtp_target_ip,
                port      = ctx.rtp_target_port,
                packets   = packets,
                codec     = ctx.negotiated_codec,
                condition = condition,
                ue_id     = ctx.ue_id,
                ssrc      = ctx.rtp_ssrc or None,
                call_id   = ctx.sip_call_id,
            )
            # RTP engine calls kpi.rtp_quality() internally when ue_id is provided
            # Also pull stats from the rtp engine if it exposes them
            ctx.rtp_packets_sent = packets
            ctx.rtp_ok = True
            return True
        except Exception as e:
            log("WARNING", "IntegratedUE", f"[{ctx.ue_id}] RTP error: {e}")
            return False


# ── Multi-UE runner ────────────────────────────────────────────────────────────

def run_integrated(data: dict):
    """
    Run N UEs through the full NAS→GTP→SIP→RTP flow concurrently.

    data keys:
      target      : IP of the test network node (AMF/SGW/P-CSCF combined target)
      ue_count    : number of UEs to simulate (default 1)
      max_workers : thread pool size (default min(ue_count, 100))
      imsi_prefix : first 10 digits of IMSI (default "0010100000")
      mcc, mnc    : network codes (default "001", "01")
      apn         : APN string
      timeout     : per-exchange socket timeout (default 3.0)
      call_duration : seconds to hold call before BYE (default 1.0)
      rtp_packets : RTP packets per call (default 100 = 2 seconds AMR-NB 20ms)
      strict      : abort flow on any timeout (default False)
      to_user     : SIP callee (default "pstn001")
      skip_register : skip SIP REGISTER (default False)
    """
    target      = data.get("target", "127.0.0.1")
    ue_count    = int(data.get("ue_count", 1))
    max_workers = min(int(data.get("max_workers", ue_count)), 200)
    imsi_prefix = data.get("imsi_prefix", "0010100000")
    session_contexts = data.get("_session_contexts") or []

    log("INFO", "IntegratedEngine",
        f"▶ Integrated VoLTE  {ue_count} UE(s) → {target}"
        f"  workers={max_workers}  NAS→GTP→SIP→RTP")

    contexts = []
    for i in range(ue_count):
        src = session_contexts[i] if i < len(session_contexts) else {}
        ctx = UEContext(
            session_id = src.get("session_id", ""),
            ue_id      = src.get("ue_id", f"ue_{i:04d}"),
            imsi       = src.get("imsi", f"{imsi_prefix}{i:05d}"),
            msisdn     = src.get("msisdn", f"447{i:09d}"),
            mcc        = src.get("mcc", data.get("mcc", "001")),
            mnc        = src.get("mnc", data.get("mnc", "01")),
            apn        = src.get("apn", data.get("apn", "internet.mnc001.mcc001.gprs")),
            local_teid_c = int(src.get("local_teid_c", 0) or 0),
            local_teid_u = int(src.get("local_teid_u", 0) or 0),
            sip_call_id  = src.get("sip_call_id", ""),
            rtp_port     = int(src.get("rtp_local_port", 0) or (20000 + i * 2)),
            rtp_ssrc     = int(src.get("rtp_ssrc", 0) or 0),
            target_ip = target,
        )
        contexts.append(ctx)

    ok_count  = 0
    err_count = 0
    t0        = time.monotonic()

    def _run_one(ctx: UEContext) -> bool:
        from orchestrator.capture import set_session, clear_session
        set_session(ctx.session_id or None, ctx.ue_id)
        try:
            flow = IntegratedUEFlow(ctx, data)
            return flow.run()
        finally:
            clear_session()

    with ThreadPoolExecutor(max_workers=max_workers,
                            thread_name_prefix="IntegratedTG") as pool:
        futures = {pool.submit(_run_one, ctx): ctx for ctx in contexts}
        for fut in as_completed(futures):
            ctx = futures[fut]
            try:
                ok = fut.result()
                if ok:
                    ok_count += 1
                else:
                    err_count += 1
                increment_packets()
            except Exception as e:
                err_count += 1
                log("ERROR", "IntegratedEngine", f"[{ctx.ue_id}] {e}")

            done = ok_count + err_count
            if done % max(1, ue_count // 10) == 0:
                elapsed = time.monotonic() - t0
                rate    = done / elapsed if elapsed > 0 else 0
                log("DEBUG", "IntegratedEngine",
                    f"  {done}/{ue_count}  ok={ok_count}  err={err_count}"
                    f"  {rate:.1f} UE/s")

    elapsed = time.monotonic() - t0
    log("INFO", "IntegratedEngine",
        f"Done — {ue_count} UE(s)  ok={ok_count}  err={err_count}"
        f"  elapsed={elapsed:.1f}s"
        f"  rate={ue_count/elapsed:.1f} UE/s")

    return {"ok": ok_count, "err": err_count, "total": ue_count,
            "elapsed_s": round(elapsed, 2)}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _detect_ip(target: str) -> str:
    """Detect real outbound IP toward target (no packets sent)."""
    try:
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        s.connect((target, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"
