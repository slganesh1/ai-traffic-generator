"""
Stateful Traffic Engine

Runs protocol state machines for N UEs concurrently using a thread pool.
Each UE executes a full request/response flow with real state tracking:

  GTPv2-C: Create Session → Modify Bearer → Delete Session
  SIP:     REGISTER → INVITE → 100/180/200 → ACK → hold → BYE
  5G NAS:  Registration → PDU Session Establishment → De-registration

Unlike the fire-and-forget socket_engine, this engine:
  - Waits for real responses before advancing state
  - Extracts SGW TEIDs, To-tags, GUTIs from responses
  - Falls back to simulated values only when strict=False (default)
  - Reports per-UE outcomes (COMPLETED / ERROR / TIMEOUT)
"""

import time

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from engines.concurrency import BoundedWorkerPool, TokenBucket, ProgressTracker


# ── Per-protocol runner ────────────────────────────────────────────────────────

def _run_gtpv2_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one UE through the full GTPv2-C state machine."""
    from engines.state_machines.gtpv2_sm import GTPv2StateMachine

    ctx = config.get("_session_context") or {}
    imsi  = ctx.get("imsi") or f"00101{ue_index:010d}"
    msisdn = ctx.get("msisdn") or f"447{ue_index:09d}"
    sm = GTPv2StateMachine(
        target_ip = target_ip,
        imsi      = imsi,
        msisdn    = msisdn,
        mcc       = ctx.get("mcc", config.get("mcc", "001")),
        mnc       = ctx.get("mnc", config.get("mnc", "01")),
        apn       = config.get("apn", "internet.mnc001.mcc001.gprs"),
        timeout   = config.get("timeout", 3.0),
        strict    = config.get("strict", False),
    )
    if ctx.get("local_teid_c"):
        sm.local_teid = int(ctx["local_teid_c"])
    ok = sm.run_full_flow()
    increment_packets()  # count as one completed flow
    return {
        "ue":    f"UE-{ue_index}",
        "imsi":  imsi,
        "state": sm.state.value,
        "ok":    ok,
        "local_teid_c": sm.local_teid,
        "remote_teid_c": sm.sgw_teid_c,
        "remote_teid_u": sm.sgw_teid_u,
        "upf_ip": sm.sgw_ip_u or sm.sgw_ip,
        "assigned_ip": sm.ue_ip,
        "bearer_id": sm.ebi,
    }


def _run_sip_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one UE through the full SIP dialog state machine."""
    from engines.state_machines.sip_sm import SIPStateMachine

    ctx = config.get("_session_context") or {}
    from_user = config.get("from_user") or (
        ctx.get("ue_id", "").replace(" ", "_") if ctx.get("ue_id") else f"ue{ue_index:04d}"
    )
    to_user   = config.get("to_user", "pstn001")
    rtp_port = int(config.get("rtp_port") or ctx.get("rtp_local_port") or (20000 + (ue_index * 2)))
    sm = SIPStateMachine(
        proxy_ip       = target_ip,
        from_user      = from_user,
        to_user        = to_user,
        domain         = config.get("domain", target_ip),
        username       = config.get("username", from_user),
        password       = config.get("password", ""),
        rtp_port       = rtp_port,
        timeout        = config.get("timeout", 3.0),
        call_duration  = config.get("call_duration", 1.0),
        strict         = config.get("strict", False),
        skip_register  = config.get("skip_register", False),
        send_update    = config.get("send_update", False),
        call_id        = ctx.get("sip_call_id", ""),
        rtp_ssrc       = int(ctx.get("rtp_ssrc") or 0),
        user_agent     = config.get("user_agent", ""),
        p_headers      = config.get("p_headers", {}),
        sdp_codecs     = config.get("sdp_codecs", []),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":    f"UE-{ue_index}",
        "from":  from_user,
        "state": sm.state.value,
        "ok":    ok,
        "call_id": sm.dialog.call_id,
        "sip_to_tag": sm.dialog.to_tag or "",
        "sip_from_tag": sm.dialog.from_tag or "",
        "rtp_local_port": sm.rtp_port,
        "rtp_remote_ip": sm.remote_rtp_ip,
        "rtp_remote_port": sm.remote_rtp_port,
        "rtp_ssrc": sm.rtp_ssrc,
        "codec": sm.negotiated_codec,
    }


def _run_nas5g_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one UE through the 5G NAS registration state machine."""
    from engines.state_machines.nas5g_sm import NAS5GStateMachine

    ctx = config.get("_session_context") or {}
    imsi = ctx.get("imsi") or f"00101{ue_index:010d}"
    sm = NAS5GStateMachine(
        target_ip = target_ip,
        imsi      = imsi,
        mcc       = config.get("mcc", "001"),
        mnc       = config.get("mnc", "01"),
        apn       = config.get("apn", "internet"),
        timeout   = config.get("timeout", 3.0),
        strict    = config.get("strict", False),
        port      = config.get("port", 38412),
        imeisv    = ctx.get("imeisv", config.get("imeisv", "3569900000000001")),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":   f"UE-{ue_index}",
        "imsi": imsi,
        "state": sm.state.value,
        "ue_ip": sm.ue_ip,
        "guti":  sm.guti,
        "pdu_session_id": sm.pdu_session_id,
        "ok":   ok,
    }


def _run_gtp_session_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Full LTE/5G data session: GTPv2-C bearer setup → GTP-U user-plane stream
    → GTPv2-C bearer teardown.

    Flow:
      Create Session Request  → CSR Response  (extract sgw_teid_u)
      Modify Bearer Request   → MBR Response  (ESTABLISHED)
      → GTP-U G-PDU stream   (user plane data to UPF on UDP 2152)
      Delete Session Request  → DSR Response  (COMPLETED)
    """
    from engines.state_machines.gtpv2_sm import GTPv2StateMachine
    from engines.state_machines.gtpu_sm import GTPUEngine

    ctx = config.get("_session_context") or {}
    imsi   = ctx.get("imsi") or f"00101{ue_index:010d}"
    msisdn = ctx.get("msisdn") or f"447{ue_index:09d}"
    ue_id  = ctx.get("ue_id") or f"GTP-{ue_index:04d}"

    # Build the GTP-U engine upfront — parameters come from config.
    # The actual send happens inside on_established, once the bearer is up.
    gtpu_cfg = {
        "pps":          float(config.get("gtpu_pps", 50.0)),
        "duration_s":   float(config.get("gtpu_duration_s", 0.0)),
        "packet_count": int(config.get("gtpu_packets", 100)),
        "traffic_type": config.get("gtpu_traffic_type", "udp"),
        "payload_size": int(config.get("gtpu_payload_size", 100)),
        "remote_ip":    config.get("gtpu_remote_ip", "8.8.8.8"),
        "dns_ip":       config.get("gtpu_dns_ip", "8.8.8.8"),
        "use_seq":      config.get("gtpu_use_seq", False),
        "strict":       config.get("strict", False),
    }
    gtpu_result = {}

    def _on_established(sm):
        upf_ip   = sm.sgw_ip_u  if sm.sgw_ip_u  else sm.sgw_ip
        upf_teid = sm.sgw_teid_u if sm.sgw_teid_u else sm.sgw_teid_c
        ue_ip    = sm.ue_ip if sm.ue_ip else "10.0.0.1"

        log("INFO", "GTPSession",
            f"[{ue_id}] Starting GTP-U stream → {upf_ip} "
            f"TEID=0x{upf_teid:08X} type={gtpu_cfg['traffic_type']}")

        engine = GTPUEngine(
            upf_ip       = upf_ip,
            upf_teid     = upf_teid,
            ue_ip        = ue_ip,
            remote_ip    = gtpu_cfg["remote_ip"],
            dns_ip       = gtpu_cfg["dns_ip"],
            pps          = gtpu_cfg["pps"],
            duration_s   = gtpu_cfg["duration_s"],
            packet_count = gtpu_cfg["packet_count"],
            traffic_type = gtpu_cfg["traffic_type"],
            payload_size = gtpu_cfg["payload_size"],
            use_seq      = gtpu_cfg["use_seq"],
            strict       = gtpu_cfg["strict"],
            ue_id        = ue_id,
        )
        res = engine.run_stream()
        gtpu_result.update(res.as_dict())

    # ── Optional RRC layer ────────────────────────────────────────────────────
    enable_rrc = config.get("enable_rrc", False)
    rrc_kpi    = {}

    if enable_rrc:
        from engines.state_machines.rrc_sm import RRCStateMachine
        _rrc = RRCStateMachine(
            ue_id        = ue_id,
            ue_category  = config.get("ue_category", "NR_CAT1"),
            timing_scale = float(config.get("rrc_timing_scale", 1.0)),
        )
        _rrc.setup()     # RACH + SRB1 — UE now RRC_CONNECTED, NAS can start

    sm = GTPv2StateMachine(
        target_ip = target_ip,
        imsi      = imsi,
        msisdn    = msisdn,
        mcc       = config.get("mcc", "001"),
        mnc       = config.get("mnc", "01"),
        apn       = config.get("apn", "internet.mnc001.mcc001.gprs"),
        timeout   = config.get("timeout", 3.0),
        strict    = config.get("strict", False),
    )
    if ctx.get("local_teid_c"):
        sm.local_teid = int(ctx["local_teid_c"])

    def _on_established_with_rrc(sm_ref):
        # DRB setup happens after PDU bearer is established
        if enable_rrc:
            _rrc.setup_drb()
        # Then run user-plane data
        _on_established(sm_ref)

    ok = sm.run_full_flow(
        on_established=_on_established_with_rrc if enable_rrc else _on_established
    )

    if enable_rrc:
        _rrc.release()   # RRC Release after all data + GTP teardown
        rrc_kpi = _rrc.kpi.as_dict()

    increment_packets()

    result = {
        "ue":    ue_id,
        "imsi":  imsi,
        "state": sm.state.value,
        "ok":    ok,
        "local_teid_c": sm.local_teid,
        "remote_teid_c": sm.sgw_teid_c,
        "remote_teid_u": sm.sgw_teid_u,
        "upf_ip": sm.sgw_ip_u or sm.sgw_ip,
        "assigned_ip": sm.ue_ip,
        "bearer_id": sm.ebi,
    }
    if gtpu_result:
        result["gtpu"] = gtpu_result
    if rrc_kpi:
        result["rrc"] = rrc_kpi
    return result


def _run_smpp_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one ESME through a full SMPP session (bind → submit × N → unbind).

    config keys:
      system_id           : ESME system ID (default "smpptest")
      password            : ESME password (default "password")
      system_type         : system type string (default "")
      source_addr         : source MSISDN / short code (default "12345")
      source_addr_ton     : TON for source (default 1 = international)
      source_addr_npi     : NPI for source (default 1 = ISDN/E.164)
      dest_addr_ton       : TON for destination (default 1)
      dest_addr_npi       : NPI for destination (default 1)
      message_template    : SMS text; {seq}/{ue}/{n} substituted (default generic)
      submit_count        : submit_sm PDUs per session (default 1)
      dest_prefix         : destination number prefix (default "447")
      data_coding         : SMPP data_coding byte (default 0)
      registered_delivery : 0=none, 1=receipt (default 1)
      send_enquire        : send enquire_link after submits (default True)
      port                : SMPP TCP port (default 2775)
      timeout             : per-exchange timeout (default 5.0)
      strict              : abort on bind failure (default False)
    """
    from engines.state_machines.smpp_sm import SMPPStateMachine

    ue_id = f"SMPP-{ue_index:04d}"
    sm = SMPPStateMachine(
        target_ip           = target_ip,
        port                = int(config.get("port", 2775)),
        system_id           = config.get("system_id", "smpptest"),
        password            = config.get("password", "password"),
        system_type         = config.get("system_type", ""),
        source_addr         = config.get("source_addr", "12345"),
        source_addr_ton     = int(config.get("source_addr_ton", 1)),
        source_addr_npi     = int(config.get("source_addr_npi", 1)),
        dest_addr_ton       = int(config.get("dest_addr_ton", 1)),
        dest_addr_npi       = int(config.get("dest_addr_npi", 1)),
        message_template    = config.get("message_template",
                                         "Test SMS {seq} from AI-TrafficGen"),
        submit_count        = int(config.get("submit_count", 1)),
        dest_prefix         = config.get("dest_prefix", "447"),
        data_coding         = int(config.get("data_coding", 0)),
        registered_delivery = int(config.get("registered_delivery", 1)),
        send_enquire        = bool(config.get("send_enquire", True)),
        timeout             = float(config.get("timeout", 5.0)),
        strict              = config.get("strict", False),
        ue_id               = ue_id,
        ue_index            = ue_index,
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":    ue_id,
        "state": sm.state.value,
        "ok":    ok,
        **sm.kpi.as_dict(),
    }


def _run_ldap_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one client through a full LDAP session (Bind → Search → Modify → Unbind).

    config keys:
      bind_dn         : Bind DN; "" = anonymous (default "")
      bind_password   : Bind password (default "")
      base_dn         : Search base DN (default "dc=example,dc=com")
      search_attr     : attribute for equality filter (default "uid")
      search_value    : value; default auto from ue_index
      search_scope    : 0=base 1=onelevel 2=subtree (default 2)
      return_attrs    : comma-separated attribute names to return; "" = all
      modify_dn       : DN to modify; "" = skip modify
      skip_search     : True = Bind+Unbind only (default False)
      port            : LDAP TCP port (default 389)
      timeout         : per-exchange timeout (default 5.0)
      strict          : abort on bind failure (default False)
    """
    from engines.state_machines.ldap_sm import LDAPStateMachine

    search_value = (config.get("search_value")
                    or f"user{ue_index:06d}")
    ue_id = f"LDAP-{ue_index:04d}"

    # Build modify_ops from config if present
    modify_ops = []
    if config.get("modify_attr") and config.get("modify_value"):
        from engines.protocols.ldap import MOD_REPLACE
        op_code = int(config.get("modify_op", MOD_REPLACE))
        modify_ops = [(op_code,
                       config["modify_attr"],
                       [config["modify_value"]])]

    return_attrs = [a.strip() for a in
                    config.get("return_attrs", "").split(",")
                    if a.strip()]

    sm = LDAPStateMachine(
        target_ip      = target_ip,
        port           = int(config.get("port", 389)),
        bind_dn        = config.get("bind_dn", ""),
        bind_password  = config.get("bind_password", ""),
        base_dn        = config.get("base_dn", "dc=example,dc=com"),
        search_attr    = config.get("search_attr", "uid"),
        search_value   = search_value,
        search_scope   = int(config.get("search_scope", 2)),
        return_attrs   = return_attrs,
        modify_dn      = config.get("modify_dn", ""),
        modify_ops     = modify_ops,
        skip_search    = bool(config.get("skip_search", False)),
        timeout        = float(config.get("timeout", 5.0)),
        strict         = config.get("strict", False),
        ue_id          = ue_id,
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":    ue_id,
        "state": sm.state.value,
        "ok":    ok,
        **sm.kpi.as_dict(),
    }


def _run_radius_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one subscriber through the full RADIUS AAA session lifecycle.

    Flow:
      Access-Request (PAP) → Accounting-Start → [Interim × N] → Accounting-Stop

    config keys:
      username        : subscriber username (default auto from index)
      password        : PAP password (default "password")
      secret          : shared secret (default "testing123")
      auth_port       : authentication UDP port (default 1812)
      acct_port       : accounting UDP port (default 1813)
      nas_identifier  : NAS-Identifier string (default "AI-TrafficGen")
      calling_id      : Calling-Station-Id (e.g. UE MAC)
      called_id       : Called-Station-Id  (e.g. APN / SSID)
      nas_port_type   : NAS-Port-Type (default 19 = 802.11)
      interim_count   : number of Interim-Update records (default 0)
      session_time_s  : session duration for Acct-Stop (default 60)
      timeout         : per-exchange UDP timeout (default 3.0)
      strict          : abort on Access-Reject (default False)
    """
    from engines.state_machines.radius_sm import RADIUSStateMachine

    username = config.get("username") or f"user{ue_index:06d}@example.com"
    ue_id    = f"RADIUS-{ue_index:04d}"

    sm = RADIUSStateMachine(
        target_ip      = target_ip,
        auth_port      = int(config.get("auth_port", 1812)),
        acct_port      = int(config.get("acct_port", 1813)),
        username       = username,
        password       = config.get("password", "password"),
        secret         = config.get("secret", "testing123"),
        nas_identifier = config.get("nas_identifier", "AI-TrafficGen"),
        calling_id     = config.get("calling_id", ""),
        called_id      = config.get("called_id", ""),
        nas_port_type  = int(config.get("nas_port_type", 19)),
        framed_ip      = config.get("framed_ip", ""),
        interim_count  = int(config.get("interim_count", 0)),
        session_time_s = int(config.get("session_time_s", 60)),
        timeout        = float(config.get("timeout", 3.0)),
        strict         = config.get("strict", False),
        ue_id          = ue_id,
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":        ue_id,
        "username":  username,
        "session_id": sm.session_id,
        "state":     sm.state.value,
        "ok":        ok,
        **sm.kpi.as_dict(),
    }


def _run_ngap_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one UE through the full NGAP / N2 session lifecycle (gNB→AMF).

    Flow:
      NG Setup → Initial UE Message → NAS exchange (Auth+SecMode)
      → Initial Context Setup → PDU Session Resource Setup
      → UE Context Release

    config keys:
      mcc / mnc     : PLMN identifiers (default "001" / "01")
      gnb_id        : gNB identifier (default random per run)
      tac           : Tracking Area Code (default 1)
      imeisv        : UE IMEISV (default fixed)
      port          : NGAP TCP/SCTP port (default 38412)
      timeout       : per-exchange timeout (default 5.0)
      strict        : abort on transport error (default False)
    """
    from engines.state_machines.ngap_sm import NGAPStateMachine

    ctx = config.get("_session_context") or {}
    imsi = ctx.get("imsi") or f"00101{ue_index:010d}"
    ue_id = ctx.get("ue_id") or f"NGAP-{ue_index:04d}"
    sm = NGAPStateMachine(
        target_ip = target_ip,
        port      = int(config.get("port", 38412)),
        imsi      = imsi,
        mcc       = config.get("mcc", "001"),
        mnc       = config.get("mnc", "01"),
        gnb_id    = config.get("gnb_id"),   # None → random per UE
        tac       = int(config.get("tac", 1)),
        imeisv    = ctx.get("imeisv", config.get("imeisv", "3569900000000001")),
        timeout   = float(config.get("timeout", 5.0)),
        strict    = config.get("strict", False),
        ue_id     = ue_id,
    )
    if ctx.get("ran_ue_id"):
        sm.ran_ue_id = int(ctx["ran_ue_id"])
    if ctx.get("amf_ue_id"):
        sm.amf_ue_id = int(ctx["amf_ue_id"])
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":        ue_id,
        "imsi":      imsi,
        "amf_ue_id": sm.amf_ue_id,
        "ran_ue_id": sm.ran_ue_id,
        "gnb_id":    sm.gnb_id,
        "transport": sm._transport,
        "state":     sm.state.value,
        "ok":        ok,
        **sm.kpi.as_dict(),
    }


def _run_pfcp_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one PDU session through the PFCP N4 state machine (SMF→UPF).

    Flow:
      Association Setup → Session Establishment → Session Modification
      → Session Deletion

    config keys:
      ue_ip       : UE allocated IP (default auto-generated per index)
      gnb_ip      : gNB IP for DL GTP-U encap (default "" = sim)
      gnb_teid    : gNB TEID (default 0 = buffer then sim-install)
      access_net  : network instance label, access side (default "internet")
      core_net    : network instance label, core side   (default "internet")
      local_ip    : SMF IP (default auto)
      timeout     : UDP timeout per exchange (default 3.0)
      strict      : abort on timeout (default False)
    """
    from engines.state_machines.pfcp_sm import PFCPStateMachine

    ctx = config.get("_session_context") or {}
    # Generate a stable UE IP per index (10.ue_index/8 space)
    ue_ip = config.get("ue_ip") or ctx.get("assigned_ip") or ctx.get("pdn_ip") or (
        f"10.{(ue_index >> 16) & 0xFF}.{(ue_index >> 8) & 0xFF}.{ue_index & 0xFF or 1}"
    )
    ue_id = ctx.get("ue_id") or f"PFCP-{ue_index:04d}"
    gnb_teid = int(config.get("gnb_teid") or ctx.get("gnb_teid") or ctx.get("local_teid_u") or 0)
    gnb_ip = config.get("gnb_ip") or ctx.get("gnb_ip") or ctx.get("local_ip") or ""

    sm = PFCPStateMachine(
        target_ip  = target_ip,
        local_ip   = config.get("local_ip", ctx.get("local_ip", "")),
        ue_ip      = ue_ip,
        gnb_ip     = gnb_ip,
        gnb_teid   = gnb_teid,
        access_net = config.get("access_net", ctx.get("dnn", "internet")),
        core_net   = config.get("core_net", ctx.get("dnn", "internet")),
        timeout    = float(config.get("timeout", 3.0)),
        strict     = config.get("strict", False),
        ue_id      = ue_id,
    )
    if ctx.get("pfcp_seid"):
        sm.cp_seid = int(ctx["pfcp_seid"])
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":     ue_id,
        "ue_ip":  ue_ip,
        "cp_seid": sm.cp_seid,
        "up_seid": sm.up_seid,
        "upf_ip": sm.up_ip or target_ip,
        "gnb_ip": sm.gnb_ip,
        "gnb_teid": sm.gnb_teid,
        "state":  sm.state.value,
        "ok":     ok,
        **sm.kpi.as_dict(),
    }


def _run_diameter_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one subscriber through a Diameter session state machine.

    Supports two interfaces (config key 'diameter_interface'):
      's6a'  — MME→HSS: AIR/AIA → ULR/ULA → PUR/PUA  (default)
      'gx'   — PCEF→PCRF: CCR-Initial → CCR-Update(s) → CCR-Termination

    Additional config keys:
      diameter_interface : "s6a" | "gx"          (default "s6a")
      port               : TCP port               (default 3868)
      origin_host        : Diameter Origin-Host   (default auto)
      origin_realm       : Diameter Origin-Realm  (default auto from MCC/MNC)
      dest_realm         : Diameter Dest-Realm    (default same as origin)
      dest_host          : Diameter Dest-Host     (default "" = realm routing)
      skip_purge         : S6a: skip PUR step     (default False)
      ccr_updates        : Gx: number of CCR-Updates (default 1)
      ue_ip              : Gx: UE IP for Framed-IP-Address AVP
    """
    from engines.state_machines.diameter_sm import DiameterStateMachine

    imsi = f"00101{ue_index:010d}"
    # Allow protocol shorthand ("s6a", "gx") to set the interface automatically
    _proto    = config.get("protocol", "diameter").lower()
    interface = config.get("diameter_interface",
                           _proto if _proto in ("s6a", "gx") else "s6a").lower()
    mcc       = config.get("mcc", "001")
    mnc       = config.get("mnc", "01")
    realm     = f"mnc{mnc}.mcc{mcc}.3gppnetwork.org"
    node_name = "mme" if interface == "s6a" else "pcef"

    sm = DiameterStateMachine(
        target_ip    = target_ip,
        port         = int(config.get("port", 3868)),
        interface    = interface,
        imsi         = imsi,
        apn          = config.get("apn", "internet"),
        mcc          = mcc,
        mnc          = mnc,
        origin_host  = config.get("origin_host",
                                  f"{node_name}.{realm}"),
        origin_realm = config.get("origin_realm", realm),
        dest_realm   = config.get("dest_realm", realm),
        dest_host    = config.get("dest_host", ""),
        skip_purge   = config.get("skip_purge", False),
        ccr_updates  = int(config.get("ccr_updates", 1)),
        ue_ip        = config.get("ue_ip", ""),
        timeout      = float(config.get("timeout", 5.0)),
        strict       = config.get("strict", False),
        ue_id        = f"DIAM-{ue_index:04d}",
    )
    ok = sm.run_full_flow()
    increment_packets()
    result = {
        "ue":       f"DIAM-{ue_index:04d}",
        "imsi":     imsi,
        "iface":    interface,
        "state":    sm.state.value,
        "ok":       ok,
        **sm.kpi.as_dict(),
    }
    return result


def _run_http_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one client through the full HTTP session state machine."""
    from engines.state_machines.http_sm import HTTPSessionMachine
    from engines.payload_realism import PayloadProfile

    # Build a PayloadProfile when the caller opts into realistic traffic.
    # Any key prefixed with "realism_" is forwarded to PayloadProfile.
    realism_cfg = {
        k[len("realism_"):]: v
        for k, v in config.items()
        if k.startswith("realism_")
    }
    profile: PayloadProfile | None = None
    if config.get("realistic", False) or realism_cfg:
        profile = PayloadProfile(
            ua_class        = realism_cfg.get("ua_class",        "random"),
            url_category    = realism_cfg.get("url_category",    "random"),
            size_profile    = realism_cfg.get("size_profile",    "small"),
            body_type       = realism_cfg.get("body_type",       "json"),
            auth_type       = realism_cfg.get("auth_type",       "none"),
            auth_username   = realism_cfg.get("auth_username",   ""),
            auth_password   = realism_cfg.get("auth_password",   ""),
            cookie_jar      = realism_cfg.get("cookie_jar",      {}),
            extra_headers   = realism_cfg.get("extra_headers",   {}),
            accept_encoding = realism_cfg.get("accept_encoding", None),
            compress_body   = bool(realism_cfg.get("compress_body", False)),
        )

    # Auto-detect HTTPS from port or explicit flag
    port = int(config.get("port", 80))
    tls  = bool(config.get("tls", config.get("https", port == 443)))

    sm = HTTPSessionMachine(
        target_ip            = target_ip,
        port                 = port,
        method               = config.get("method", "GET"),
        path                 = config.get("path", "/"),
        host                 = config.get("host", target_ip),
        body                 = config.get("body", b"") or b"",
        timeout              = float(config.get("timeout", 5.0)),
        strict               = config.get("strict", False),
        max_redirects        = int(config.get("max_redirects", 3)),
        requests_per_session = int(config.get("requests_per_session", 1)),
        ue_id                = f"HTTP-{ue_index:04d}",
        payload_profile      = profile,
        tls                  = tls,
        tls_verify           = bool(config.get("tls_verify", False)),
        ja3_profile          = config.get("ja3_profile", None),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":    f"HTTP-{ue_index:04d}",
        "state": sm.state.value,
        "ok":    ok,
        **sm.kpi.as_dict(),
    }


def _run_dns_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one resolver session through the full DNS session state machine."""
    from engines.state_machines.dns_sm import DNSSessionMachine

    ctx = config.get("_session_context") or {}
    ue_id = ctx.get("ue_id") or f"DNS-{ue_index:04d}"
    domains = config.get("domains") or config.get("domain") or config.get("_dns_hostname") or config.get("hostname")
    if isinstance(domains, str):
        domains = [domains]
    sm = DNSSessionMachine(
        target_ip           = target_ip,
        port                = int(config.get("port", 53)),
        queries_per_session = int(config.get("queries_per_session", 0)),
        timeout             = float(config.get("timeout", 2.0)),
        strict              = config.get("strict", False),
        session_idx         = ue_index,
        domains             = domains,
    )
    sm.ue_id = ue_id
    ok = sm.run_full_flow()
    dns_cache = {}
    for query in sm.kpi.per_query:
        dns_cache[query.domain] = {
            "qtype": query.qtype,
            "rcode": query.rcode,
            "answer_count": query.answer_count,
            "ttl": query.ttl,
            "rtt_ms": query.rtt_ms,
            "resolver": target_ip,
            "cached_at": time.time(),
        }
    return {
        "ue":    ue_id,
        "state": sm.state.value,
        "ok":    ok,
        "dns_cache": dns_cache,
        "dns_last_domain": sm.kpi.last_domain,
        **sm.kpi.as_dict(),
    }


def _build_payload_profile(config: dict):
    """Build a PayloadProfile from config keys prefixed with 'realism_'."""
    from engines.payload_realism import PayloadProfile
    realism_cfg = {
        k[len("realism_"):]: v
        for k, v in config.items()
        if k.startswith("realism_")
    }
    if config.get("realistic", False) or realism_cfg:
        return PayloadProfile(
            ua_class        = realism_cfg.get("ua_class",        "random"),
            url_category    = realism_cfg.get("url_category",    "random"),
            size_profile    = realism_cfg.get("size_profile",    "small"),
            body_type       = realism_cfg.get("body_type",       "json"),
            auth_type       = realism_cfg.get("auth_type",       "none"),
            auth_username   = realism_cfg.get("auth_username",   ""),
            auth_password   = realism_cfg.get("auth_password",   ""),
            cookie_jar      = realism_cfg.get("cookie_jar",      {}),
            extra_headers   = realism_cfg.get("extra_headers",   {}),
            accept_encoding = realism_cfg.get("accept_encoding", None),
            compress_body   = bool(realism_cfg.get("compress_body", False)),
        )
    return None


def _run_http2_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one client through the full HTTP/2 session state machine."""
    from engines.state_machines.http2_sm import HTTP2SessionMachine

    ue_id = f"H2-{ue_index:04d}"
    sm = HTTP2SessionMachine(
        target_ip            = target_ip,
        port                 = int(config.get("port", 80)),
        method               = config.get("method", "GET"),
        path                 = config.get("path", "/"),
        host                 = config.get("host", target_ip),
        extra_headers        = config.get("extra_headers", {}),
        body                 = config.get("body", b"") or b"",
        timeout              = float(config.get("timeout", 5.0)),
        strict               = config.get("strict", False),
        requests_per_session = int(config.get("requests_per_session", 1)),
        ue_id                = ue_id,
        payload_profile      = _build_payload_profile(config),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {"ue": ue_id, "state": sm.state.value, "ok": ok, **sm.kpi.as_dict()}


def _run_http3_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one client through the full HTTP/3 (QUIC) session state machine."""
    from engines.state_machines.http3_sm import HTTP3SessionMachine

    ue_id = f"H3-{ue_index:04d}"
    sm = HTTP3SessionMachine(
        target_ip            = target_ip,
        port                 = int(config.get("port", 443)),
        method               = config.get("method", "GET"),
        path                 = config.get("path", "/"),
        host                 = config.get("host", target_ip),
        extra_headers        = config.get("extra_headers", {}),
        body                 = config.get("body", b"") or b"",
        timeout              = float(config.get("timeout", 5.0)),
        strict               = config.get("strict", False),
        requests_per_session = int(config.get("requests_per_session", 1)),
        verify_cert          = bool(config.get("verify_cert", False)),
        alpn_protocols       = config.get("alpn_protocols", ["h3"]),
        ue_id                = ue_id,
        payload_profile      = _build_payload_profile(config),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {"ue": ue_id, "state": sm.state.value, "ok": ok, **sm.kpi.as_dict()}


def _run_websocket_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one client through the full WebSocket session state machine."""
    from engines.state_machines.websocket_sm import (
        WebSocketSessionMachine, OP_TEXT, OP_BINARY,
    )

    ue_id = f"WS-{ue_index:04d}"

    # Parse messages list from config:  [{"opcode": "text", "payload": "..."}]
    raw_msgs = config.get("messages", [])
    messages: list[tuple[int, bytes]] = []
    for m in raw_msgs:
        opcode_str = str(m.get("opcode", "text")).lower()
        opcode = OP_BINARY if opcode_str == "binary" else OP_TEXT
        payload = m.get("payload", "")
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        messages.append((opcode, payload))

    sm = WebSocketSessionMachine(
        target_ip       = target_ip,
        port            = int(config.get("port", 80)),
        path            = config.get("path", "/"),
        host            = config.get("host", target_ip),
        subprotocols    = config.get("subprotocols", []),
        messages        = messages or None,
        ping_interval   = int(config.get("ping_interval", 0)),
        timeout         = float(config.get("timeout", 5.0)),
        strict          = config.get("strict", False),
        payload_profile = _build_payload_profile(config),
        ue_id           = ue_id,
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {"ue": ue_id, "state": sm.state.value, "ok": ok, **sm.kpi.as_dict()}


def _run_grpc_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """Run one client through the full gRPC session state machine."""
    from engines.state_machines.grpc_sm import GRPCSessionMachine

    ue_id = f"GRPC-{ue_index:04d}"

    # request_bytes may arrive as hex string from JSON API
    request_bytes = config.get("request_bytes", b"")
    if isinstance(request_bytes, str):
        request_bytes = bytes.fromhex(request_bytes)

    sm = GRPCSessionMachine(
        target_ip        = target_ip,
        port             = int(config.get("port", 50051)),
        service_path     = config.get("service_path", "/grpc.health.v1.Health/Check"),
        request_bytes    = request_bytes,
        authority        = config.get("authority", ""),
        metadata         = config.get("metadata", {}),
        timeout_ms       = int(config.get("timeout_ms", 5000)),
        socket_timeout   = float(config.get("timeout", 5.0)),
        strict           = config.get("strict", False),
        streaming        = bool(config.get("streaming", False)),
        rpcs_per_session = int(config.get("rpcs_per_session", 1)),
        payload_profile  = _build_payload_profile(config),
        ue_id            = ue_id,
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {"ue": ue_id, "state": sm.state.value, "ok": ok, **sm.kpi.as_dict()}


def _run_learned_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run a session generated by the AI BehaviorModel.

    The model generates a realistic config dict for a given session_type
    (or natural-language query), which is then dispatched to the appropriate
    existing protocol runner.

    config keys:
      model_path   : path to trained BehaviorModel JSON (required)
      query        : natural-language session request
                     e.g. "Generate a realistic VoIP call session"
                     OR exact session_type: "voip_rtp", "web_browse", etc.
      target_ip    : override target IP (default = target_ip arg)
      num_ues      : number of UEs (handled by caller)
      timeout      : per-session timeout (default 5.0)
      strict       : raise on error (default False)
    """
    from engines.ml.session_generator import SessionGenerator

    model_path = config.get("model_path", "model.json")
    query      = config.get("query", config.get("session_type", "web_browse"))
    ip         = config.get("target_ip", target_ip)

    try:
        gen = SessionGenerator(model_path)
    except FileNotFoundError:
        log("ERROR", "StatefulEngine",
            f"BehaviorModel not found: {model_path}. "
            f"Train one with: python -m engines.ml.trainer --synthetic --output {model_path}")
        return {"ue": f"LEARNED-{ue_index:04d}", "state": "ERROR",
                "ok": False, "error": f"model not found: {model_path}"}

    # Generate config from model
    generated = gen.generate(query, target_ip=ip,
                              timeout=config.get("timeout", 5.0))

    # Merge any explicit overrides from caller
    for k, v in config.items():
        if not k.startswith("_") and k not in ("model_path", "query", "protocol"):
            generated[k] = v

    # Dispatch to the appropriate protocol runner
    proto   = generated.get("protocol", "http").lower()
    runner  = _PROTOCOL_RUNNERS.get(proto)
    if runner is None or runner is _run_learned_ue:
        log("WARNING", "StatefulEngine",
            f"[LEARNED-{ue_index:04d}] Cannot dispatch generated protocol "
            f"'{proto}' — falling back to HTTP")
        runner = _run_http_ue
        generated["protocol"] = "http"

    log("DEBUG", "StatefulEngine",
        f"[LEARNED-{ue_index:04d}] '{query}' → {proto} "
        f"dur={generated.get('_model_duration_ms', 0):.0f}ms "
        f"seq={generated.get('_model_state_sequence', [])[:4]}")

    result = runner(ip, ue_index, generated)
    result["_query"]        = query
    result["_session_type"] = generated.get("_session_type", "unknown")
    result["_generated"]    = True
    return result


def _run_tls_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one client through the TLS handshake state machine.

    config keys:
      port            : TCP port (default 443)
      hostname        : SNI hostname (default = target_ip)
      mode            : "probe" (default) or "full"
      ja3_profile     : JA3 browser profile name (default "chrome_124")
                        Available: chrome_124, firefox_125, safari_17,
                                   edge_124, curl_8, python_requests,
                                   go_http, java_17
      alpn_protocols  : ALPN override list (default from profile)
      timeout         : socket timeout seconds (default 5.0)
      strict          : raise on error (default False)
    """
    from engines.state_machines.tls_sm import TLSSessionMachine

    ctx = config.get("_session_context") or {}
    ue_id = ctx.get("ue_id") or f"TLS-{ue_index:04d}"
    dns_cache = ctx.get("dns_cache") if isinstance(ctx.get("dns_cache"), dict) else {}
    hostname = (
        config.get("hostname")
        or config.get("host")
        or ctx.get("metadata", {}).get("dns_last_domain")
        or next(iter(dns_cache), "")
        or target_ip
    )
    port = int(config.get("port", 443))
    sm = TLSSessionMachine(
        target_ip      = target_ip,
        port           = port,
        hostname       = hostname,
        mode           = config.get("mode", "probe"),
        ja3_profile    = config.get("ja3_profile", "chrome_124"),
        alpn_protocols = config.get("alpn_protocols"),
        timeout        = float(config.get("timeout", 5.0)),
        strict         = config.get("strict", False),
        ue_id          = ue_id,
    )
    ok = sm.run_full_flow()
    increment_packets()
    result = sm.result()
    tls_key = f"{hostname}:{port}"
    result["hostname"] = hostname
    result["tls_sessions"] = {
        tls_key: {
            "hostname": hostname,
            "target_ip": target_ip,
            "port": port,
            "state": result.get("state", ""),
            "ok": ok,
            "tls_version": result.get("tls_version", ""),
            "cipher_suite": result.get("cipher_suite", ""),
            "cipher_id": result.get("cipher_id", 0),
            "ja3_profile": result.get("ja3_profile", ""),
            "ja3_hash": result.get("ja3_hash", ""),
            "ja3s_hash": result.get("ja3s_hash", ""),
            "resumed": result.get("resumed", False),
            "psk_used": result.get("psk_used", False),
            "session_ticket": result.get("session_ticket", False),
            "cert_subject_cn": result.get("cert_subject_cn", ""),
            "cert_issuer_cn": result.get("cert_issuer_cn", ""),
            "cert_fingerprint": result.get("cert_fingerprint", ""),
            "tcp_connect_ms": result.get("tcp_connect_ms", 0.0),
            "tls_handshake_ms": result.get("tls_handshake_ms", 0.0),
            "updated_at": time.time(),
        }
    }
    result["tcp_connections"] = {
        tls_key: {
            "protocol": "TLS",
            "target_ip": target_ip,
            "port": port,
            "state": "CLOSED" if result.get("state") in ("COMPLETED", "ERROR") else result.get("state", ""),
            "handshake_ms": result.get("tcp_connect_ms", 0.0),
            "closed_by": "tls_probe",
            "updated_at": time.time(),
        }
    }
    return result


def _run_mqtt_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one IoT device through a full MQTT session
    (CONNECT → SUBSCRIBE → PUBLISH×N → PINGREQ → DISCONNECT).

    config keys:
      client_id        : MQTT client ID; auto-generated if "" (default "")
      username         : broker username (default "")
      password         : broker password (default "")
      clean_session    : CONNECT CleanSession flag (default True)
      keep_alive       : keep-alive seconds (default 60)
      subscribe_topics : comma-separated "topic:qos" pairs
                         e.g. "iot/cmd:1,iot/config:0"
                         default: "iot/device/<idx>/cmd:1"
      publish_topic    : topic to PUBLISH to (default "iot/device/<idx>/data")
      publish_count    : PUBLISH messages per session (default 5)
      publish_qos      : QoS 0 or 1 (default 1)
      publish_payload  : payload template; {n}/{ue}/{seq} substituted
      skip_subscribe   : True = skip SUBSCRIBE (publish-only, default False)
      skip_ping        : True = skip PINGREQ/PINGRESP (default False)
      port             : MQTT TCP port (default 1883)
      timeout          : per-exchange socket timeout (default 3.0)
      strict           : abort on CONNACK failure (default False)
    """
    from engines.state_machines.mqtt_sm import MQTTStateMachine

    ue_id = f"MQTT-{ue_index:04d}"

    # Parse subscribe_topics string → list of (topic, qos)
    raw_topics = config.get("subscribe_topics", "")
    if isinstance(raw_topics, str) and raw_topics:
        sub_topics = []
        for pair in raw_topics.split(","):
            parts = pair.strip().rsplit(":", 1)
            sub_topics.append((parts[0], int(parts[1]) if len(parts) > 1 else 1))
    elif isinstance(raw_topics, list):
        sub_topics = raw_topics
    else:
        sub_topics = None   # use default (iotdev<idx>/cmd)

    # Accept both canonical keys and the short aliases set by user_behavior.py
    publish_topic   = (config.get("publish_topic")
                       or config.get("topic", ""))
    publish_count   = int(config.get("publish_count")
                          or config.get("publishes", 5))
    publish_qos     = int(config.get("publish_qos")
                          or config.get("qos", 1))
    # payload may be bytes (from app_profiles.mqtt_payload) or a string template
    raw_payload = config.get("publish_payload") or config.get("payload")
    if isinstance(raw_payload, (bytes, bytearray)):
        raw_payload = raw_payload.decode("utf-8", errors="replace")
    publish_payload = raw_payload or "hello from UE {ue} msg {n}"

    sm = MQTTStateMachine(
        broker_ip        = target_ip,
        client_id        = config.get("client_id", ""),
        ue_index         = ue_index,
        port             = int(config.get("port", 1883)),
        keep_alive       = int(config.get("keep_alive", 60)),
        username         = config.get("username", ""),
        password         = config.get("password", ""),
        clean_session    = bool(config.get("clean_session", True)),
        subscribe_topics = sub_topics,
        publish_topic    = publish_topic,
        publish_count    = publish_count,
        publish_qos      = publish_qos,
        publish_payload  = publish_payload,
        publish_retain   = bool(config.get("retain", False)),
        skip_subscribe   = bool(config.get("skip_subscribe", False)),
        skip_ping        = bool(config.get("skip_ping", False)),
        timeout          = float(config.get("timeout", 3.0)),
        strict           = config.get("strict", False),
    )
    ok = sm.run_full_flow()
    increment_packets()
    return {
        "ue":    ue_id,
        "state": sm.state.value,
        "ok":    ok,
        **sm.kpi_dict(),
    }


def _run_tcp_emulation_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one TCP flow with stack emulation (3-way handshake + impairments).

    config keys:
      port             : destination port (default 80)
      payload_size     : bytes to transfer per flow (default 4096)
      payload          : raw payload string/bytes (overrides payload_size)
      loss_model       : "none" | "uniform" | "burst"  (default "none")
      loss_rate        : 0.0–1.0  (default 0.01 = 1%)
      burst_p_gb       : good→bad probability for burst model (default 0.05)
      burst_p_bg       : bad→good probability for burst model (default 0.5)
      burst_loss_rate  : loss rate in burst-bad state (default 0.8)
      reorder          : True/False inject out-of-order segments (default False)
      reorder_prob     : probability to hold a segment (default 0.1)
      reorder_max_ms   : max hold-back delay in ms (default 50)
      window_scale     : 0–14 RFC-1323 window scale factor (default 0)
      mss              : maximum segment size (default 1460)
      force_mode       : "raw" | "socket" | "" auto
      timeout          : per-flow timeout seconds (default 5.0)
    """
    from engines.protocols.tcp_stack import ImpairmentConfig, LossModel
    from engines.state_machines.tcp_flow_sm import run_tcp_flow

    ctx = config.get("_session_context") or {}
    ue_id = ctx.get("ue_id") or f"TCP-{ue_index:04d}"
    dst_port = int(config.get("port", 80))
    connection_key = f"{target_ip}:{dst_port}"
    loss_model_str = config.get("loss_model", "none").lower()
    loss_model = {
        "none":    LossModel.NONE,
        "uniform": LossModel.UNIFORM,
        "burst":   LossModel.BURST,
    }.get(loss_model_str, LossModel.NONE)

    cfg = ImpairmentConfig(
        loss_model      = loss_model,
        loss_rate       = float(config.get("loss_rate",      0.01)),
        burst_p_gb      = float(config.get("burst_p_gb",     0.05)),
        burst_p_bg      = float(config.get("burst_p_bg",     0.5)),
        burst_loss_rate = float(config.get("burst_loss_rate",0.8)),
        reorder         = bool(config.get("reorder",         False)),
        reorder_prob    = float(config.get("reorder_prob",   0.1)),
        reorder_max_ms  = float(config.get("reorder_max_ms", 50.0)),
        window_scale    = int(config.get("window_scale",     0)),
        mss             = int(config.get("mss",              1460)),
    )

    raw_payload = config.get("payload", "")
    if isinstance(raw_payload, str) and raw_payload:
        payload = raw_payload.encode("utf-8")
    elif isinstance(raw_payload, bytes):
        payload = raw_payload
    else:
        size    = int(config.get("payload_size", 4096))
        payload = b"X" * size

    kpi = run_tcp_flow(
        dst_ip      = target_ip,
        dst_port    = dst_port,
        cfg         = cfg,
        payload     = payload,
        ue_index    = ue_index,
        timeout     = float(config.get("timeout", 5.0)),
        force_mode  = config.get("force_mode", ""),
        timing_data = config,   # pass full config; timer_from_config picks timing_* keys
    )
    increment_packets()
    kpi_data = kpi.as_dict()
    return {
        "ue":  ue_id,
        "ok":  kpi.completed,
        "tcp_connections": {
            connection_key: {
                "protocol": "TCP",
                "target_ip": target_ip,
                "port": dst_port,
                "state": "CLOSED" if kpi.completed else "ERROR",
                "payload_bytes": len(payload),
                "updated_at": time.time(),
                **kpi_data,
            }
        },
        **kpi_data,
    }


def _run_webrtc_ue(target_ip: str, ue_index: int, config: dict) -> dict:
    """
    Run one WebRTC/STUN/TURN/ICE session.

    config keys:
      stun_port      : STUN server port           (default 3478)
      turn_port      : TURN server port           (default 3478)
      turn_username  : TURN credential username   (default "")
      turn_password  : TURN credential password   (default "")
      n_rtp_packets  : RTP packets to emit        (default 50 ≈ 1s Opus)
      payload_type   : RTP PT  111=Opus 0=PCMU 8=PCMA 96=H264  (default 111)
      ptime_ms       : RTP packetisation interval (default 20)
      timeout        : UDP socket timeout seconds (default 2.0)
      strict         : abort on first error       (default False)
    """
    from engines.state_machines.webrtc_sm import WebRTCSessionMachine

    sm = WebRTCSessionMachine(
        target_ip     = target_ip,
        stun_port     = int(config.get("stun_port",     3478)),
        turn_port     = int(config.get("turn_port",     3478)),
        turn_username = config.get("turn_username", ""),
        turn_password = config.get("turn_password", ""),
        n_rtp_packets = int(config.get("n_rtp_packets", 50)),
        payload_type  = int(config.get("payload_type",  111)),
        ptime_ms      = int(config.get("ptime_ms",      20)),
        timeout       = float(config.get("timeout",     2.0)),
        strict        = bool(config.get("strict",       False)),
        ue_id         = "WEBRTC-%04d" % ue_index,
    )
    sm.run_full_flow()
    return sm.result()


# ── Protocol dispatch ──────────────────────────────────────────────────────────

_PROTOCOL_RUNNERS = {
    "gtpv2":      _run_gtpv2_ue,
    "gtp":        _run_gtpv2_ue,
    "sip":        _run_sip_ue,
    "nas5g":      _run_nas5g_ue,
    "5g":         _run_nas5g_ue,
    "http":       _run_http_ue,
    "http2":      _run_http2_ue,         # HTTP/2 over TCP (h2 library)
    "h2":         _run_http2_ue,         # alias
    "http3":      _run_http3_ue,         # HTTP/3 over QUIC (aioquic)
    "h3":         _run_http3_ue,         # alias
    "quic":       _run_http3_ue,         # alias
    "websocket":  _run_websocket_ue,     # WebSocket RFC 6455
    "ws":         _run_websocket_ue,     # alias
    "grpc":       _run_grpc_ue,          # gRPC unary/streaming over HTTP/2
    "tls":        _run_tls_ue,           # TLS 1.2/1.3 handshake + JA3 probe
    "ssl":        _run_tls_ue,           # alias
    "learned":    _run_learned_ue,       # AI-generated session from BehaviorModel
    "gtpsession": _run_gtp_session_ue,   # GTPv2-C control + GTP-U user plane
    "diameter":   _run_diameter_ue,      # S6a (MME→HSS) or Gx (PCEF→PCRF)
    "s6a":        _run_diameter_ue,      # shorthand for diameter_interface=s6a
    "gx":         _run_diameter_ue,      # shorthand for diameter_interface=gx
    "pfcp":       _run_pfcp_ue,          # N4: SMF→UPF session lifecycle
    "n4":         _run_pfcp_ue,          # alias
    "ngap":       _run_ngap_ue,          # N2: gNB→AMF full procedure
    "n2":         _run_ngap_ue,          # alias
    "radius":     _run_radius_ue,        # AAA: Access-Request + Accounting
    "ldap":       _run_ldap_ue,          # Directory: Bind + Search + Modify + Unbind
    "smpp":       _run_smpp_ue,          # SMS gateway: bind + submit×N + unbind
    "mqtt":       _run_mqtt_ue,          # IoT: CONNECT + SUB + PUB×N + PING + DISCONNECT
    "tcpstack":   _run_tcp_emulation_ue, # TCP stack emulation with impairments
    "dns":        _run_dns_ue,           # DNS resolver session: A/AAAA/MX/TXT/SRV
    "https":      _run_http_ue,          # HTTPS alias — port 443 + TLS auto-detected
    "webrtc":     _run_webrtc_ue,        # WebRTC: STUN/TURN/ICE + DTLS + RTP
    "stun":       _run_webrtc_ue,        # alias — STUN-only targets
    "turn":       _run_webrtc_ue,        # alias — TURN-only targets
    "ice":        _run_webrtc_ue,        # alias
}


# ── Main entry point ───────────────────────────────────────────────────────────

def run_stateful(data: dict):
    """
    Run N UEs through a protocol state machine concurrently.

    data keys:
      protocol          : "gtpv2" | "sip" | "nas5g"
      target            : IP address of target node
      ue_count          : number of UEs to simulate      (default 1)
      max_workers       : thread pool size               (default min(ue_count, 200))
      queue_size        : backpressure queue depth       (default max_workers × 4)
      per_target_limit  : max concurrent flows to one IP (default 0 = unlimited)
      pps               : flow start rate limit          (default 0 = unlimited)
      strict            : abort on first timeout         (default False)
      timeout           : per-exchange socket timeout    (default 3.0)
    """
    protocol         = data.get("protocol", "gtpv2").lower()
    target           = data.get("target", "127.0.0.1")
    ue_count         = int(data.get("ue_count", 1))
    max_workers      = min(int(data.get("max_workers", ue_count)), 1000)
    queue_size       = int(data.get("queue_size", max_workers * 4))
    per_target_limit = int(data.get("per_target_limit", 0))
    pps              = float(data.get("pps", 0))
    session_contexts = data.get("_session_contexts") or []
    session_mgr      = data.get("_session_manager")

    runner = _PROTOCOL_RUNNERS.get(protocol)
    if not runner:
        log("ERROR", "StatefulEngine",
            f"Unknown protocol '{protocol}'. Use: {list(_PROTOCOL_RUNNERS.keys())}")
        return

    log("INFO", "StatefulEngine",
        f"▶ {protocol.upper()} stateful  {ue_count} UE(s) → {target}"
        f"  workers={max_workers}  queue={queue_size}"
        + (f"  per_target_limit={per_target_limit}" if per_target_limit else "")
        + (f"  pps={pps}" if pps else ""))

    tracker = ProgressTracker(ue_count, protocol.upper())
    bucket  = TokenBucket(pps) if pps > 0 else None

    # Build inter-UE timing engine (spreads UE launch times realistically)
    from engines.timing import timer_from_config
    _ue_timer = timer_from_config(data)
    _timing_active = _ue_timer.cfg.mean_ms > 0

    # Reset progress singleton at run start
    try:
        import sys, types as _t
        if "__tg_prog__" not in sys.modules:
            sys.modules["__tg_prog__"] = _t.SimpleNamespace()
        p = sys.modules["__tg_prog__"]
        p.label  = protocol.upper()
        p.total  = ue_count
        p.done   = 0
        p.ok     = 0
        p.err    = 0
        p.pct    = 0.0
        p.rate   = ""
        p.eta_s  = ""
        p.active = True
    except Exception:
        pass

    def _run_one(ue_index: int) -> dict:
        # Tag every capture() call in this thread with the session context so
        # the Inspector can group packets by UE session rather than just protocol.
        from orchestrator.capture import set_session, clear_session
        _ctx = session_contexts[ue_index] if ue_index < len(session_contexts) else {}
        _sid = _ctx.get("session_id") or data.get("session_id")
        _uid = _ctx.get("ue_id") or "%s-%04d" % (protocol.upper(), ue_index)
        set_session(_sid, _uid)
        try:
            if session_mgr:
                session_mgr.update_state(_uid, "%s_START" % protocol.upper())
                session_mgr.mark(_uid, "%s_start" % protocol)
            if bucket:
                bucket.acquire()          # rate-limit flow starts (legacy pps)
            if _timing_active:
                _ue_timer.sleep()         # inter-UE timing jitter
            result = runner(target, ue_index, {**data, "_session_context": _ctx})
            increment_packets()
            tracker.record(result.get("ok", False))
            if session_mgr:
                session_mgr.set_layer(_uid, protocol, **result)
                session_mgr.update_context(_uid, **_context_record_from_result(result))
                session_mgr.update_state(
                    _uid,
                    "%s_DONE" % protocol.upper()
                    if result.get("ok", False) else "%s_ERROR" % protocol.upper(),
                )
                session_mgr.mark(_uid, "%s_done" % protocol)
            return result
        except Exception:
            if session_mgr:
                session_mgr.update_state(_uid, "%s_ERROR" % protocol.upper())
                session_mgr.mark(_uid, "%s_error" % protocol)
            raise
        finally:
            clear_session()

    def _on_progress(done, total, ok, err):
        s = tracker.summary()
        log("DEBUG", "StatefulEngine",
            f"  {done}/{total}  ok={ok} err={err}"
            f"  rate={s['rate']}  eta={s['eta_s']}s")
        # Publish live progress to UI singleton
        try:
            import sys, types as _t
            if "__tg_prog__" not in sys.modules:
                sys.modules["__tg_prog__"] = _t.SimpleNamespace()
            p = sys.modules["__tg_prog__"]
            p.label  = protocol.upper()
            p.total  = total
            p.done   = done
            p.ok     = ok
            p.err    = err
            p.pct    = done / total * 100 if total else 0.0
            p.rate   = s["rate"]
            p.eta_s  = s["eta_s"]
            p.active = done < total
        except Exception:
            pass

    with BoundedWorkerPool(max_workers=max_workers,
                           queue_size=queue_size,
                           per_target_limit=per_target_limit,
                           thread_prefix="StatefulTG") as pool:
        results = pool.run_batch(
            fn          = _run_one,
            arg_list    = [(i,) for i in range(ue_count)],
            target      = target,
            on_progress = _on_progress,
        )

    s = tracker.summary()
    ts = _ue_timer.stats()
    log("INFO", "StatefulEngine",
        f"Done — {ue_count} UE(s)  ok={s['ok']} err={s['err']}"
        f"  elapsed={s['elapsed_s']}s  rate={s['rate']}"
        + (f"  ipd_mean={ts['mean_ms']}ms  ipd_jitter={ts['jitter_ms']}ms"
           if ts["sent"] > 0 else ""))
    try:
        import sys
        if "__tg_prog__" in sys.modules:
            sys.modules["__tg_prog__"].active = False
    except Exception:
        pass

    # Register results in the report store (non-fatal if report module is absent)
    try:
        from orchestrator.report import record_run
        record_run(
            protocol  = protocol,
            target    = target,
            ue_count  = ue_count,
            results   = results or [],
            exec_mode = data.get("exec_mode", "threaded"),
        )
    except Exception:
        pass

    return results


def _context_fields_from_result(result: dict) -> dict:
    """Map common engine result fields into canonical SessionContext names."""
    if not isinstance(result, dict):
        return {}

    fields = {}
    mapping = {
        "imsi": "imsi",
        "ue_ip": "assigned_ip",
        "assigned_ip": "assigned_ip",
        "session_id": "metadata_session_id",
        "call_id": "sip_call_id",
        "sip_to_tag": "sip_to_tag",
        "sip_from_tag": "sip_from_tag",
        "rtp_local_port": "rtp_local_port",
        "rtp_remote_ip": "rtp_remote_ip",
        "rtp_remote_port": "rtp_remote_port",
        "rtp_ssrc": "rtp_ssrc",
        "codec": "codec",
        "amf_ue_id": "amf_ue_id",
        "ran_ue_id": "ran_ue_id",
        "local_teid_c": "local_teid_c",
        "remote_teid_c": "remote_teid_c",
        "remote_teid_u": "remote_teid_u",
        "upf_ip": "upf_ip",
        "up_seid": "metadata_up_seid",
        "cp_seid": "pfcp_seid",
        "gnb_id": "metadata_gnb_id",
        "gnb_ip": "gnb_ip",
        "gnb_teid": "gnb_teid",
        "bearer_id": "bearer_id",
        "pdu_session_id": "pdu_session_id",
        "guti": "metadata_guti",
        "dns_cache": "dns_cache",
        "tls_sessions": "tls_sessions",
        "tcp_connections": "tcp_connections",
        "dns_last_domain": "metadata_dns_last_domain",
        "hostname": "metadata_hostname",
    }
    for src, dst in mapping.items():
        if src in result and result[src] not in (None, ""):
            fields[dst] = result[src]

    if "gtpu" in result and isinstance(result["gtpu"], dict):
        gtpu = result["gtpu"]
        if "teid" in gtpu:
            try:
                fields["upf_teid"] = int(str(gtpu["teid"]), 16)
            except ValueError:
                pass
        if "upf_ip" in gtpu:
            fields["upf_ip"] = gtpu["upf_ip"]

    if "transport" in result:
        fields["metadata_transport"] = result["transport"]

    if result.get("remote_teid_u"):
        fields["upf_teid"] = result["remote_teid_u"]

    return fields


def _context_record_from_result(result: dict) -> dict:
    """Return context-mapping fields plus non-canonical metadata values."""
    fields = _context_fields_from_result(result)
    if not isinstance(result, dict):
        return fields
    metadata = {}
    for key in (
        "session_id", "guti", "transport", "gnb_id", "up_seid",
        "assoc_rtt_ms", "estab_rtt_ms", "mod_rtt_ms", "del_rtt_ms",
        "ng_setup_ms", "initial_ue_ms", "context_setup_ms",
        "pdu_session_ms", "release_ms",
    ):
        if key in result and result[key] not in (None, ""):
            metadata[key] = result[key]
    if metadata:
        fields["metadata"] = metadata
    return fields
