"""
UERANSIM Engine Runner
=======================

Entry point for 5G NR traffic simulation.  Supports three operating modes:

  1. real     — Launch actual UERANSIM (nr-ue / nr-gnb) binaries
  2. stateful — Use NAS5G + NGAP state machines (no binary required)
  3. sim      — Lightweight UDP socket simulation (fastest, minimal CPU)

New in this version
-------------------
  Multi-gNB topology
    Pass a list of gNB definitions; UEs are distributed across cells.

  Mobility simulation
    Each UE follows a MobilityModel (linear, random-walk, waypoint, highway).
    Positions are sampled at step_s intervals.

  Handover scenarios
    HandoverCoordinator evaluates A3/A5 triggers at each mobility step.
    Triggers RRCStateMachine.handover() when TTT elapses.

Scenarios
---------
  "attach"       — Simple Registration + PDU Session (default)
  "mobility"     — UE moves through cells, triggering handovers
  "highway"      — N UEs on a highway at vehicle speed
  "ping_pong"    — Two cells, UE oscillates to stress HO ping-pong guard
  "load_balance" — N UEs distributed across M gNBs, admin HO for balance
  "indoor"       — Random-walk pedestrian, low speed, short cells

Config keys
-----------
  General:
    protocol       : "5G" / "UERANSIM" (ignored — this file always runs 5G)
    ue_count       : number of UEs (default 1)
    target         : single gNB/AMF IP (used if no gnbs list provided)
    count          : NAS packet count per UE in sim mode (default 100)
    mode           : "real" | "stateful" | "sim" (default "sim")
    scenario       : one of the scenario names above (default "attach")

  Multi-gNB:
    gnbs           : list of gNB dicts (gnb_id, ip, tac, nci, position, ...)
    topology_type  : "linear" | "grid" | "custom" (default "linear")
    gnb_count      : number of gNBs for linear/grid (default 3)
    gnb_spacing_km : spacing for linear/grid topology (default 0.5)

  Mobility:
    mobility       : dict with "type" and model-specific keys (see mobility.py)
    duration_s     : simulation duration in seconds (default 60)
    step_s         : mobility sampling interval (default 1.0)

  Handover:
    a3_hysteresis_db : A3 hysteresis (default 2 dB)
    a3_offset_db     : A3 event offset (default 3 dB)
    ttt_s            : Time-To-Trigger (default 0.16 s)
    simulate_timing  : if True sleep for modelled HO latency (default False)
    enable_rrc       : enable RRC state machine per UE (default True for mobility)

Examples
--------
    # Simple 5G attach (sim mode)
    run_ueransim({"ue_count": 5, "target": "10.0.0.1"})

    # Highway scenario: 3 UEs at 120 km/h through 5 gNBs
    run_ueransim({
        "scenario":       "highway",
        "ue_count":       3,
        "gnb_count":      5,
        "gnb_spacing_km": 0.5,
        "mobility": {
            "type":      "linear",
            "start":     [0.0, 0.0],
            "end":       [2.0, 0.0],
            "speed_kmh": 120.0,
        },
        "duration_s": 70.0,
    })

    # Random walk pedestrian
    run_ueransim({
        "scenario": "mobility",
        "ue_count": 10,
        "mobility": {"type": "random_walk", "speed_kmh": 5.0,
                     "bounds": [-1.0, -1.0, 1.0, 1.0]},
        "duration_s": 120.0,
    })
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture


# ── Main entry point ──────────────────────────────────────────────────────────

def run_ueransim(data: dict) -> list:
    """
    Main entry point dispatched by orchestrator/router.py for 5G/UERANSIM.

    Returns a list of result dicts, one per UE.
    """
    scenario = data.get("scenario", "attach").lower()
    mode     = data.get("mode", "sim").lower()

    # Real binary mode
    if mode == "real" or (mode == "auto" and _ueransim_available()):
        return _run_real(data)

    # Stateful NAS5G / NGAP state machines
    if mode == "stateful":
        return _run_stateful(data)

    # Dispatch scenario-specific sim
    if scenario in ("mobility", "highway", "ping_pong", "indoor"):
        return _run_mobility_scenario(data)

    if scenario == "load_balance":
        return _run_load_balance(data)

    # Default: simple attach simulation
    return _run_attach_sim(data)


# ── Real UERANSIM binary ──────────────────────────────────────────────────────

def _ueransim_available() -> bool:
    import shutil
    return shutil.which("nr-ue") is not None


def _run_real(data: dict) -> list:
    from .ue_controller    import start_ue
    from .config_generator import generate_ue_config

    ue_count   = data.get("ue_count", 1)
    topology   = _build_topology(data)
    config_dir = os.path.join(os.path.dirname(__file__), "..", "..", "tmp", "ueransim")
    os.makedirs(config_dir, exist_ok=True)

    log("INFO", "UERANSIM", "Starting %d UE(s) — real binary" % ue_count)
    processes = []
    for i in range(ue_count):
        imsi      = "00101%010d" % i
        gnb       = topology.find_best_gnb((0.0, 0.0)) or topology.gnbs[0]
        cfg_file  = os.path.join(config_dir, "ue_%d.yaml" % i)
        generate_ue_config(imsi, cfg_file, gnb_ip=gnb.ip)
        try:
            proc = start_ue(cfg_file)
            processes.append(proc)
            log("INFO", "UERANSIM", "UE %d started (IMSI=%s gnb=%s)" % (
                i, imsi, gnb.label))
        except FileNotFoundError as exc:
            log("WARNING", "UERANSIM", "Binary not found: %s" % exc)
        time.sleep(0.5)

    log("INFO", "UERANSIM", "%d/%d UEs started" % (len(processes), ue_count))
    return processes


# ── Stateful NAS5G + NGAP state machines ─────────────────────────────────────

def _run_stateful(data: dict) -> list:
    from engines.stateful_engine import run_stateful
    topology = _build_topology(data)
    ue_count = data.get("ue_count", 1)
    results  = []
    for i in range(ue_count):
        gnb = topology.gnbs[i % len(topology.gnbs)]
        cfg = dict(data)
        cfg["protocol"]  = "nas5g"
        cfg["target_ip"] = gnb.ip
        try:
            run_stateful(cfg)
            results.append({"ue": "UE-%d" % i, "gnb": gnb.label, "ok": True})
        except Exception as exc:
            results.append({"ue": "UE-%d" % i, "gnb": gnb.label,
                            "ok": False, "error": str(exc)})
    return results


# ── Simple attach simulation (NAS state machine per UE) ───────────────────────

def _run_attach_sim(data: dict) -> list:
    """
    Per-UE 3GPP TS 24.501 NAS attach simulation.

    Each UE runs a full NAS state machine flow:
      Registration Request → [Auth Request → Auth Response →
      Security Mode Command → Security Mode Complete →]
      Registration Accept → Registration Complete →
      PDU Session Establishment Request → [PDU Session Accept →]
      Deregistration Request

    In sim mode (no real AMF) the state machine captures every TX message
    and transitions forward on timeout, producing a realistic and varied
    packet capture without duplicate/static payloads.

    UE identities are unique per UE (random MSIN prefix per run).
    Multiple UEs are staggered 50–200 ms apart to model real attach bursts.
    """
    import random
    import threading
    from engines.state_machines.nas5g_sm import NAS5GStateMachine

    ue_count = data.get("ue_count", 1)
    topology = _build_topology(data)
    apn      = data.get("apn", "internet")
    port     = int(data.get("port", 38412))
    mcc      = data.get("mcc", "001")
    mnc      = data.get("mnc", "01")
    strict   = bool(data.get("strict", False))
    # In sim mode (no real AMF) use a short probe timeout so the state machine
    # detects "no response" quickly and switches to the synthetic exchange path.
    # In strict mode keep a generous timeout for real AMF interop testing.
    _default_timeout = 3.0 if strict else 0.4
    timeout  = float(data.get("timeout", _default_timeout))

    seed = data.get("seed")
    rng  = random.Random(seed)

    # Unique MSIN prefix for this run so repeated runs produce distinct IMSIs
    msin_prefix = rng.randint(1000, 9999)
    imsi_head   = mcc + mnc   # e.g. "00101"

    # Pre-compute per-UE identity + stagger so the RNG is not shared across threads
    ue_configs = []
    for i in range(ue_count):
        imsi      = "%s%04d%06d" % (imsi_head, msin_prefix, i)   # 15 digits
        imeisv    = "35699%011d" % i                               # 16 digits
        gnb       = topology.gnbs[i % len(topology.gnbs)]
        stagger_s = i * rng.uniform(0.05, 0.20)                   # 50–200 ms spacing
        ue_configs.append((imsi, imeisv, gnb, stagger_s))

    log("INFO", "5G-Sim",
        "attach sim (NAS SM): %d UE(s)  %d gNB(s)  msin_prefix=%04d" % (
            ue_count, len(topology.gnbs), msin_prefix))

    results      = []
    results_lock = threading.Lock()

    def _run_ue(ue_idx: int) -> None:
        imsi, imeisv, gnb, stagger_s = ue_configs[ue_idx]

        # Tag every capture() call in this thread so the Inspector can group
        # all 11 NAS messages together under this UE's session.
        from orchestrator.capture import set_session, clear_session
        _sid = "nas5g-%s" % imsi[-8:]
        set_session(_sid, "IMSI-%s" % imsi)

        # Stagger start to model real UE attach bursts
        if stagger_s > 0:
            time.sleep(stagger_s)

        log("INFO", "5G-Sim",
            "UE %d  IMSI=%s  IMEISV=%s -> %s (%s)" % (
                ue_idx, imsi, imeisv, gnb.label, gnb.ip))

        sm = NAS5GStateMachine(
            target_ip = gnb.ip,
            imsi      = imsi,
            mcc       = mcc,
            mnc       = mnc,
            apn       = apn,
            imeisv    = imeisv,
            timeout   = timeout,
            strict    = strict,
            port      = port,
        )

        try:
            ok = sm.run_full_flow()
        except Exception as exc:
            log("WARNING", "5G-Sim", "UE %d error: %s" % (ue_idx, exc))
            ok = False
        finally:
            clear_session()

        increment_packets()   # count the UE's NAS session

        with results_lock:
            results.append({
                "ue":    "UE-%d" % ue_idx,
                "imsi":  imsi,
                "gnb":   gnb.label,
                "state": sm.state.value,
                "ok":    ok,
            })

    if ue_count == 1:
        _run_ue(0)
    else:
        threads = [
            threading.Thread(target=_run_ue, args=(i,), daemon=True)
            for i in range(ue_count)
        ]
        for t in threads:
            t.start()
        for t in threads:
            # Allow up to 60s per UE (generous for slow sims)
            t.join(timeout=60.0 + ue_configs[threads.index(t)][3])

    ok_count = sum(1 for r in results if r.get("ok"))
    log("INFO", "5G-Sim",
        "attach sim done: %d/%d UEs completed" % (ok_count, ue_count))
    return results


# ── Mobility + Handover simulation ────────────────────────────────────────────

def _run_mobility_scenario(data: dict) -> list:
    """
    Drive N UEs through a mobility model, triggering handovers when A3/A5
    conditions are met.  Records per-UE traces and handover events.
    """
    from .topology  import GNBTopology
    from .mobility  import make_mobility, StationaryMobility
    from .handover  import HandoverCoordinator
    from engines.state_machines.rrc_sm import RRCStateMachine

    ue_count       = data.get("ue_count", 1)
    duration_s     = float(data.get("duration_s", 60.0))
    step_s         = float(data.get("step_s", 1.0))
    enable_rrc     = data.get("enable_rrc", True)
    timing_scale   = float(data.get("rrc_timing_scale", 0.01))  # fast sim default
    mob_cfg        = data.get("mobility", {"type": "linear",
                                            "start": [0.0, 0.0],
                                            "end":   [2.0, 0.0],
                                            "speed_kmh": 50.0})

    topology = _build_topology(data)
    coord    = HandoverCoordinator(
        topology         = topology,
        a3_hysteresis_db = float(data.get("a3_hysteresis_db", 2.0)),
        a3_offset_db     = float(data.get("a3_offset_db",     3.0)),
        ttt_s            = float(data.get("ttt_s",            0.16)),
        ho_min_gap_s     = float(data.get("ho_min_gap_s",     2.0)),
        simulate_timing  = bool(data.get("simulate_timing",   False)),
    )

    log("INFO", "5G-Mobility",
        "scenario=%s  ue_count=%d  duration=%.0fs  gnbs=%d  mob=%s" % (
            data.get("scenario", "mobility"), ue_count, duration_s,
            len(topology.gnbs), mob_cfg.get("type", "?")))

    results = []

    for ue_idx in range(ue_count):
        ue_id    = "UE-%04d" % ue_idx
        imsi     = "00101%010d" % ue_idx

        # Build mobility model (offset start slightly per UE for realism)
        import copy, random
        ue_mob_cfg = copy.deepcopy(mob_cfg)
        if "start" in ue_mob_cfg:
            # Stagger UE starts along the path
            offset = (ue_idx / max(1, ue_count)) * (
                _path_length(ue_mob_cfg.get("start", [0, 0]),
                             ue_mob_cfg.get("end",   [1, 0])))
            sx = ue_mob_cfg["start"][0] + offset * _unit_x(ue_mob_cfg)
            sy = ue_mob_cfg["start"][1]
            ue_mob_cfg["start"] = [sx, sy]
        ue_mob_cfg["seed"] = ue_idx   # reproducible per UE

        model   = make_mobility(ue_mob_cfg)
        trace   = model.generate(duration_s=duration_s, step_s=step_s)

        # Find initial serving gNB
        first_pos     = trace[0].pos
        serving_gnb   = topology.find_best_gnb(first_pos)
        serving_gnb_id= serving_gnb.gnb_id if serving_gnb else topology.gnbs[0].gnb_id

        # RRC state machine for this UE
        rrc = None
        if enable_rrc:
            rrc = RRCStateMachine(
                ue_id          = ue_id,
                ue_category    = data.get("ue_category", "eMBB"),
                timing_scale   = timing_scale,
                serving_gnb_id = serving_gnb_id,
            )
            rrc.setup()
            rrc.setup_drb()

        handovers    = []
        rsrp_samples = []
        pos_log      = []

        for snap in trace:
            pos = snap.pos

            # RSRP measurement
            rsrp = topology.get_rsrp(pos, topology.get(serving_gnb_id)
                                     or topology.gnbs[0])
            rsrp_samples.append(rsrp)
            pos_log.append({
                "t_s":          round(snap.t_s, 1),
                "x_km":         round(pos[0], 4),
                "y_km":         round(pos[1], 4),
                "serving_gnb":  serving_gnb_id,
                "rsrp_dbm":     round(rsrp, 1),
            })

            # Handover check
            ho_event = coord.update(
                ue_id          = ue_id,
                pos            = pos,
                serving_gnb_id = serving_gnb_id,
                t_s            = snap.t_s,
            )
            if ho_event:
                serving_gnb_id = ho_event.target_gnb.gnb_id
                handovers.append(ho_event.to_dict())

                if rrc:
                    rrc.handover(
                        target_gnb_id  = ho_event.target_gnb.gnb_id,
                        ho_type        = ho_event.ho_type.value,
                        trigger        = ho_event.trigger.value,
                        rsrp_source_db = ho_event.rsrp_source_db,
                        rsrp_target_db = ho_event.rsrp_target_db,
                    )

                capture("5G-HO", ho_event.target_gnb.ip, 38412, b"", {
                    "ue_id":        ue_id,
                    "ho_type":      ho_event.ho_type.value,
                    "trigger":      ho_event.trigger.value,
                    "source_gnb":   ho_event.source_gnb.label,
                    "target_gnb":   ho_event.target_gnb.label,
                    "total_ms":     ho_event.total_ms,
                })
                increment_packets()

                log("INFO", "5G-Mobility",
                    "[%s] t=%.0fs HO %s -> %s (%s, %.0fms)" % (
                        ue_id, snap.t_s,
                        ho_event.source_gnb.label,
                        ho_event.target_gnb.label,
                        ho_event.ho_type.value,
                        ho_event.total_ms))

        # Wrap up RRC
        if rrc:
            rrc.release()

        avg_rsrp = (sum(rsrp_samples) / len(rsrp_samples)) if rsrp_samples else -140.0
        min_rsrp = min(rsrp_samples) if rsrp_samples else -140.0

        result = {
            "ue":              ue_id,
            "imsi":            imsi,
            "ok":              True,
            "handover_count":  len(handovers),
            "handovers":       handovers,
            "avg_rsrp_dbm":    round(avg_rsrp, 1),
            "min_rsrp_dbm":    round(min_rsrp, 1),
            "distance_km":     round(trace.distance_km, 3),
            "duration_s":      round(trace.duration_s, 1),
            "trace_samples":   len(pos_log),
        }
        if rrc:
            result["rrc"] = rrc.kpi.as_dict()

        log("INFO", "5G-Mobility",
            "[%s] done  HOs=%d  avg_rsrp=%.0f dBm  dist=%.2f km" % (
                ue_id, len(handovers), avg_rsrp, trace.distance_km))
        results.append(result)

    # Summary
    total_ho = sum(r["handover_count"] for r in results)
    log("INFO", "5G-Mobility",
        "Mobility scenario complete: %d UE(s)  %d total handovers  "
        "topology=%s" % (ue_count, total_ho, topology))
    log("INFO", "5G-Mobility", "HO coordinator stats: %s" % coord.stats())

    return results


# ── Load-balance scenario ─────────────────────────────────────────────────────

def _run_load_balance(data: dict) -> list:
    """
    Distribute UEs evenly across gNBs using admin (forced) handovers.
    Simulates load-balancing / SON (Self-Organising Networks) behaviour.
    """
    from .handover import HandoverCoordinator

    ue_count  = data.get("ue_count", 9)
    topology  = _build_topology(data)
    coord     = HandoverCoordinator(topology)
    gnbs      = topology.gnbs
    n_gnbs    = len(gnbs)
    results   = []

    log("INFO", "5G-LB",
        "Load balance: %d UEs across %d gNBs" % (ue_count, n_gnbs))

    # Initial assignment: all UEs on first gNB
    for ue_idx in range(ue_count):
        ue_id        = "UE-%04d" % ue_idx
        serving_id   = gnbs[0].gnb_id
        target_id    = gnbs[ue_idx % n_gnbs].gnb_id

        ho = None
        if target_id != serving_id:
            ho = coord.force_handover(
                ue_id          = ue_id,
                serving_gnb_id = serving_id,
                target_gnb_id  = target_id,
                t_s            = 0.0,
            )

        results.append({
            "ue":          ue_id,
            "serving_gnb": gnbs[ue_idx % n_gnbs].label,
            "handover":    ho.to_dict() if ho else None,
            "ok":          True,
        })
        increment_packets()

    log("INFO", "5G-LB", "Load balance stats: %s" % coord.stats())
    return results


# ── Topology builder ──────────────────────────────────────────────────────────

def _build_topology(data: dict):
    """Build a GNBTopology from config data."""
    from .topology import GNBTopology, GNBNode

    # Explicit gNB list takes priority
    gnb_list = data.get("gnbs", [])
    if gnb_list:
        gnbs = []
        for g in gnb_list:
            gnbs.append(GNBNode(
                gnb_id           = int(g.get("gnb_id", len(gnbs) + 1)),
                ip               = str(g.get("ip", data.get("target", "127.0.0.1"))),
                port             = int(g.get("port", 38412)),
                mcc              = str(g.get("mcc", "001")),
                mnc              = str(g.get("mnc", "01")),
                tac              = int(g.get("tac", 1)),
                nci              = int(g.get("nci", len(gnbs) + 1)),
                position         = tuple(g.get("position", [0.0, 0.0])),
                freq_ghz         = float(g.get("freq_ghz", 3.5)),
                tx_power_dbm     = float(g.get("tx_power_dbm", 30.0)),
                coverage_radius_km = float(g.get("coverage_radius_km", 0.5)),
                xn_peers         = list(g.get("xn_peers", [])),
                amf_ip           = str(g.get("amf_ip", data.get("target", "127.0.0.1"))),
                label            = str(g.get("label", "")),
            ))
        return GNBTopology(gnbs)

    # Auto-generate topology
    topo_type   = data.get("topology_type", "linear").lower()
    gnb_count   = int(data.get("gnb_count", 3))
    spacing_km  = float(data.get("gnb_spacing_km", 0.5))
    target      = data.get("target", "127.0.0.1")
    amf_ip      = data.get("amf_ip", target)
    ip_base     = data.get("ip_base", "10.0.0")

    # Single-gNB fallback (legacy target= config)
    if gnb_count == 1 or (not data.get("gnbs") and not data.get("gnb_count")
                           and not data.get("topology_type")):
        gnbs = [GNBNode(gnb_id=1, ip=target, amf_ip=amf_ip, label="gNB-1")]
        return GNBTopology(gnbs)

    if topo_type == "grid":
        rows = int(data.get("gnb_rows", 2))
        cols = int(data.get("gnb_cols", gnb_count // rows or 3))
        return GNBTopology.grid(rows=rows, cols=cols,
                                spacing_km=spacing_km,
                                ip_base=ip_base, amf_ip=amf_ip)

    return GNBTopology.linear(n=gnb_count,
                              spacing_km=spacing_km,
                              ip_base=ip_base, amf_ip=amf_ip)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _path_length(start, end) -> float:
    import math
    dx = end[0] - start[0]
    dy = end[1] - start[1]
    return math.sqrt(dx * dx + dy * dy)


def _unit_x(mob_cfg: dict) -> float:
    """Return the x-component of the normalised direction vector."""
    import math
    s = mob_cfg.get("start", [0.0, 0.0])
    e = mob_cfg.get("end",   [1.0, 0.0])
    dx = e[0] - s[0]
    dy = e[1] - s[1]
    d  = math.sqrt(dx * dx + dy * dy)
    return dx / d if d > 0 else 1.0
