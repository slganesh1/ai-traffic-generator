"""
Handover Coordinator
=====================

Implements 5G NR handover procedures per 3GPP TS 38.300 and TS 38.413.

Handover types
--------------
  Xn-based (preferred)
    Source gNB decides to hand over, sends HO Request directly to target gNB
    over the Xn interface.  AMF is notified after completion via Path Switch.
    Lower latency (~20-40 ms preparation + ~5-15 ms execution).

  N2-based (fallback)
    Source gNB sends Handover Required to AMF (via N2/NGAP).
    AMF selects target gNB, sends HO Request.  Used when:
      - Target gNB is not on source's Xn peer list
      - Inter-AMF handover is required (TAC changes)
    Higher latency (~50-100 ms end-to-end).

Measurement event triggers (3GPP TS 38.331 §5.5.4)
----------------------------------------------------
  A3  Target RSRP > Source RSRP + hysteresis + a3_offset  [intra-freq, same PLMN]
  A5  Source RSRP < threshold1 AND Target RSRP > threshold2 [coverage-based]
  B1  Inter-RAT target RSRP > threshold (LTE/NR inter-RAT)

TTT (Time-To-Trigger): event must hold for TTT duration before triggering HO.
Default TTT = 160 ms (3GPP TS 38.331 Table 6.3.2-3).

Usage
-----
    from engines.ueransim_engine.handover import HandoverCoordinator
    from engines.ueransim_engine.topology import GNBTopology

    topo  = GNBTopology.linear(n=3)
    coord = HandoverCoordinator(topo)

    # Feed UE position + serving gNB each step; coordinator fires HO when triggered
    ho = coord.update(ue_id="UE-0001",
                      pos=(0.4, 0.0),
                      serving_gnb_id=1,
                      t_s=45.0)
    if ho:
        print(ho)   # HandoverEvent
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

from orchestrator.logger import log
from .topology import GNBNode, GNBTopology, compute_rsrp


# ── Enums ─────────────────────────────────────────────────────────────────────

class HandoverType(Enum):
    XN_BASED = "XN_BASED"    # Direct source-to-target (Xn interface)
    N2_BASED = "N2_BASED"    # Via AMF (N2/NGAP)


class HandoverTrigger(Enum):
    A3 = "A3"   # Target > Source + hysteresis
    A5 = "A5"   # Source < thresh1 AND Target > thresh2
    B1 = "B1"   # Inter-RAT threshold exceeded
    ADMIN = "ADMIN"  # Administrative / load-based (forced)


class HandoverPhase(Enum):
    """Sub-states of a handover procedure."""
    MEAS_TRIGGERED  = "MEAS_TRIGGERED"   # A3/A5 event satisfied + TTT elapsed
    HO_DECISION     = "HO_DECISION"      # Source gNB decides target
    PREPARATION     = "PREPARATION"      # Source → Target: HO Request
    EXECUTION       = "EXECUTION"        # UE detaches source, syncs target
    COMPLETION      = "COMPLETION"       # Path Switch + old context released
    FAILED          = "FAILED"


# ── Handover event ────────────────────────────────────────────────────────────

@dataclass
class HandoverEvent:
    """
    Describes one handover triggered for a UE.

    Fields
    ------
    ue_id          : UE identifier
    ho_type        : XN_BASED or N2_BASED
    trigger        : measurement event type (A3/A5/B1/ADMIN)
    source_gnb     : serving gNB at time of trigger
    target_gnb     : target gNB selected for handover
    t_trigger_s    : simulation time when event was triggered
    rsrp_source_db : source gNB RSRP at time of trigger
    rsrp_target_db : target gNB RSRP at time of trigger
    phase          : current handover phase
    preparation_ms : simulated preparation time
    execution_ms   : simulated execution time (radio interruption)
    completion_ms  : simulated completion time (path switch)
    total_ms       : total end-to-end handover time
    success        : whether handover completed successfully
    """
    ue_id:            str
    ho_type:          HandoverType
    trigger:          HandoverTrigger
    source_gnb:       GNBNode
    target_gnb:       GNBNode
    t_trigger_s:      float               = 0.0
    rsrp_source_db:   float               = -100.0
    rsrp_target_db:   float               = -90.0
    phase:            HandoverPhase       = HandoverPhase.MEAS_TRIGGERED
    preparation_ms:   float               = 0.0
    execution_ms:     float               = 0.0
    completion_ms:    float               = 0.0
    total_ms:         float               = 0.0
    success:          bool                = False

    def __str__(self) -> str:
        return (
            "HO[%s] UE=%s %s->%s trigger=%s rsrp=%+.0f->%+.0f dBm "
            "prep=%.0fms exec=%.0fms total=%.0fms %s" % (
                self.ho_type.value,
                self.ue_id,
                self.source_gnb.label,
                self.target_gnb.label,
                self.trigger.value,
                self.rsrp_source_db,
                self.rsrp_target_db,
                self.preparation_ms,
                self.execution_ms,
                self.total_ms,
                "OK" if self.success else "FAIL",
            )
        )

    def to_dict(self) -> dict:
        return {
            "ue_id":          self.ue_id,
            "ho_type":        self.ho_type.value,
            "trigger":        self.trigger.value,
            "source_gnb_id":  self.source_gnb.gnb_id,
            "source_gnb":     self.source_gnb.label,
            "target_gnb_id":  self.target_gnb.gnb_id,
            "target_gnb":     self.target_gnb.label,
            "t_trigger_s":    round(self.t_trigger_s, 3),
            "rsrp_source_db": round(self.rsrp_source_db, 1),
            "rsrp_target_db": round(self.rsrp_target_db, 1),
            "rsrp_gain_db":   round(self.rsrp_target_db - self.rsrp_source_db, 1),
            "preparation_ms": round(self.preparation_ms, 1),
            "execution_ms":   round(self.execution_ms, 1),
            "completion_ms":  round(self.completion_ms, 1),
            "total_ms":       round(self.total_ms, 1),
            "phase":          self.phase.value,
            "success":        self.success,
        }


# ── Per-UE measurement state ──────────────────────────────────────────────────

@dataclass
class _UEMeasState:
    """Tracks time-to-trigger state for one UE."""
    ue_id:          str
    serving_gnb_id: int
    # A3 state
    a3_candidate_id: Optional[int] = None   # gNB that beats the source
    a3_entry_t_s:    float         = 0.0    # when A3 condition first satisfied
    # A5 state
    a5_candidate_id: Optional[int] = None
    a5_entry_t_s:    float         = 0.0
    # Handover history
    last_ho_t_s:     float         = -999.0  # prevent ping-pong


# ── Timing models ─────────────────────────────────────────────────────────────

import random as _rng

def _ho_timing(ho_type: HandoverType,
               phase: str) -> float:
    """
    Gaussian-modelled handover procedure timing (milliseconds).

    Source: 3GPP TR 38.913, TS 38.300, published measurements.

    Phase         Xn-based           N2-based
    ------------- -----------------  --------------------
    preparation   15ms (σ=3)         40ms (σ=8)
    execution     7ms  (σ=2)         10ms (σ=3)
    completion    8ms  (σ=2)         25ms (σ=5)
    """
    _table = {
        HandoverType.XN_BASED: {
            "preparation": (15.0, 3.0, 8.0),
            "execution":   (7.0,  2.0, 3.0),
            "completion":  (8.0,  2.0, 4.0),
        },
        HandoverType.N2_BASED: {
            "preparation": (40.0, 8.0, 20.0),
            "execution":   (10.0, 3.0, 5.0),
            "completion":  (25.0, 5.0, 12.0),
        },
    }
    mean, sigma, min_ms = _table[ho_type][phase]
    return max(min_ms, _rng.gauss(mean, sigma))


# ── HandoverCoordinator ───────────────────────────────────────────────────────

class HandoverCoordinator:
    """
    Orchestrates measurement-triggered handovers across a GNBTopology.

    Call update() for each UE at each mobility step.  The coordinator
    evaluates A3/A5 conditions and — when TTT elapses — fires a handover,
    updates the UE's serving cell, and returns a HandoverEvent.

    Parameters
    ----------
    topology        : the GNBTopology (gNBs + Xn peers)
    a3_hysteresis_db: A3 hysteresis (default 2 dB, 3GPP TS 38.331)
    a3_offset_db    : A3 event offset (default 3 dB)
    a5_thresh1_db   : A5 source-below threshold (default -110 dBm)
    a5_thresh2_db   : A5 target-above threshold (default -100 dBm)
    ttt_s           : Time-To-Trigger (default 0.16 s = 160 ms per TS 38.331)
    ho_min_gap_s    : minimum time between consecutive HOs (ping-pong guard, default 2s)
    simulate_timing : if True, sleep for modelled HO latency (default False for load tests)
    """

    COMPONENT = "HandoverCoordinator"

    def __init__(self,
                 topology:         GNBTopology,
                 a3_hysteresis_db: float = 2.0,
                 a3_offset_db:     float = 3.0,
                 a5_thresh1_db:    float = -110.0,
                 a5_thresh2_db:    float = -100.0,
                 ttt_s:            float = 0.16,
                 ho_min_gap_s:     float = 2.0,
                 simulate_timing:  bool  = False) -> None:
        self.topology         = topology
        self.a3_hysteresis_db = a3_hysteresis_db
        self.a3_offset_db     = a3_offset_db
        self.a5_thresh1_db    = a5_thresh1_db
        self.a5_thresh2_db    = a5_thresh2_db
        self.ttt_s            = ttt_s
        self.ho_min_gap_s     = ho_min_gap_s
        self.simulate_timing  = simulate_timing

        self._ue_states: Dict[str, _UEMeasState] = {}
        self._ho_history: List[HandoverEvent]    = []

    # ── Main update loop ──────────────────────────────────────────────────────

    def update(self,
               ue_id:          str,
               pos:            Tuple[float, float],
               serving_gnb_id: int,
               t_s:            float = 0.0) -> Optional[HandoverEvent]:
        """
        Feed current UE position and serving cell.

        Returns a HandoverEvent if a handover was triggered, else None.
        The caller should update its serving_gnb_id to ho.target_gnb.gnb_id
        on receiving a non-None result.
        """
        ms = self._ue_states.setdefault(
            ue_id,
            _UEMeasState(ue_id=ue_id, serving_gnb_id=serving_gnb_id)
        )
        # Update serving cell if it already changed externally
        ms.serving_gnb_id = serving_gnb_id

        source = self.topology.get(serving_gnb_id)
        if source is None:
            return None

        # Measure all cells
        measurements = self.topology.measure_all(pos)
        rsrp_source  = measurements.get(serving_gnb_id, -140.0)

        # ── A3 check ──────────────────────────────────────────────────────────
        ho = self._check_a3(ms, measurements, rsrp_source, source, pos, t_s)
        if ho:
            return ho

        # ── A5 check ──────────────────────────────────────────────────────────
        ho = self._check_a5(ms, measurements, rsrp_source, source, pos, t_s)
        return ho

    # ── A3 event ──────────────────────────────────────────────────────────────

    def _check_a3(self,
                  ms:           _UEMeasState,
                  measurements: Dict[int, float],
                  rsrp_source:  float,
                  source:       GNBNode,
                  pos:          Tuple[float, float],
                  t_s:          float) -> Optional[HandoverEvent]:
        """
        A3: neighbour RSRP > serving RSRP + hysteresis + offset for TTT.
        Only considers Xn neighbours for Xn-based; falls to N2 for others.
        """
        threshold = rsrp_source + self.a3_hysteresis_db + self.a3_offset_db

        # Find best non-serving cell
        best_id  = None
        best_rsrp = -140.0
        for gid, rsrp in measurements.items():
            if gid != ms.serving_gnb_id and rsrp > best_rsrp:
                best_rsrp = rsrp
                best_id   = gid

        if best_id is None or best_rsrp <= threshold:
            # A3 condition not met — clear TTT state
            ms.a3_candidate_id = None
            return None

        # Candidate is beating source — start/continue TTT
        if ms.a3_candidate_id != best_id:
            ms.a3_candidate_id = best_id
            ms.a3_entry_t_s    = t_s

        if (t_s - ms.a3_entry_t_s) < self.ttt_s:
            return None   # TTT not elapsed yet

        # Ping-pong guard
        if (t_s - ms.last_ho_t_s) < self.ho_min_gap_s:
            return None

        target = self.topology.get(best_id)
        if target is None:
            return None

        # Xn-based if target is a peer, else N2-based
        ho_type = (HandoverType.XN_BASED
                   if best_id in source.xn_peers
                   else HandoverType.N2_BASED)

        return self._execute_handover(
            ms            = ms,
            source        = source,
            target        = target,
            ho_type       = ho_type,
            trigger       = HandoverTrigger.A3,
            rsrp_source   = rsrp_source,
            rsrp_target   = best_rsrp,
            t_s           = t_s,
        )

    # ── A5 event ──────────────────────────────────────────────────────────────

    def _check_a5(self,
                  ms:           _UEMeasState,
                  measurements: Dict[int, float],
                  rsrp_source:  float,
                  source:       GNBNode,
                  pos:          Tuple[float, float],
                  t_s:          float) -> Optional[HandoverEvent]:
        """
        A5: source RSRP < threshold1 AND best-neighbour RSRP > threshold2.
        Catches edge-of-coverage scenarios that A3 misses.
        """
        if rsrp_source >= self.a5_thresh1_db:
            ms.a5_candidate_id = None
            return None

        # Source is below thresh1 — find best candidate above thresh2
        best_id   = None
        best_rsrp = -140.0
        for gid, rsrp in measurements.items():
            if gid != ms.serving_gnb_id and rsrp > self.a5_thresh2_db and rsrp > best_rsrp:
                best_rsrp = rsrp
                best_id   = gid

        if best_id is None:
            ms.a5_candidate_id = None
            return None

        if ms.a5_candidate_id != best_id:
            ms.a5_candidate_id = best_id
            ms.a5_entry_t_s    = t_s

        if (t_s - ms.a5_entry_t_s) < self.ttt_s:
            return None

        if (t_s - ms.last_ho_t_s) < self.ho_min_gap_s:
            return None

        target = self.topology.get(best_id)
        if target is None:
            return None

        ho_type = (HandoverType.XN_BASED
                   if best_id in source.xn_peers
                   else HandoverType.N2_BASED)

        return self._execute_handover(
            ms            = ms,
            source        = source,
            target        = target,
            ho_type       = ho_type,
            trigger       = HandoverTrigger.A5,
            rsrp_source   = rsrp_source,
            rsrp_target   = best_rsrp,
            t_s           = t_s,
        )

    # ── Execute handover ──────────────────────────────────────────────────────

    def _execute_handover(self,
                           ms:          _UEMeasState,
                           source:      GNBNode,
                           target:      GNBNode,
                           ho_type:     HandoverType,
                           trigger:     HandoverTrigger,
                           rsrp_source: float,
                           rsrp_target: float,
                           t_s:         float) -> HandoverEvent:
        """Model the full handover procedure and return a HandoverEvent."""
        ho = HandoverEvent(
            ue_id          = ms.ue_id,
            ho_type        = ho_type,
            trigger        = trigger,
            source_gnb     = source,
            target_gnb     = target,
            t_trigger_s    = t_s,
            rsrp_source_db = rsrp_source,
            rsrp_target_db = rsrp_target,
            phase          = HandoverPhase.PREPARATION,
        )

        log("INFO", self.COMPONENT,
            "[%s] %s HO %s -> %s (trigger=%s rsrp=%.0f->%.0f dB)" % (
                ms.ue_id, ho_type.value,
                source.label, target.label,
                trigger.value, rsrp_source, rsrp_target))

        # ── Preparation phase ─────────────────────────────────────────────────
        ho.preparation_ms = _ho_timing(ho_type, "preparation")
        if self.simulate_timing:
            time.sleep(ho.preparation_ms / 1000.0)
        ho.phase = HandoverPhase.EXECUTION

        # ── Execution phase (radio interruption) ──────────────────────────────
        ho.execution_ms = _ho_timing(ho_type, "execution")
        if self.simulate_timing:
            time.sleep(ho.execution_ms / 1000.0)
        ho.phase = HandoverPhase.COMPLETION

        # ── Completion phase (Path Switch + old resource release) ─────────────
        ho.completion_ms = _ho_timing(ho_type, "completion")
        if self.simulate_timing:
            time.sleep(ho.completion_ms / 1000.0)

        ho.total_ms = ho.preparation_ms + ho.execution_ms + ho.completion_ms
        ho.success  = True
        ho.phase    = HandoverPhase.COMPLETION

        log("INFO", self.COMPONENT,
            "[%s] HO complete -> %s  total=%.0fms (prep=%.0f + exec=%.0f + comp=%.0f)" % (
                ms.ue_id, target.label,
                ho.total_ms, ho.preparation_ms,
                ho.execution_ms, ho.completion_ms))

        # Update state
        ms.serving_gnb_id  = target.gnb_id
        ms.a3_candidate_id = None
        ms.a5_candidate_id = None
        ms.last_ho_t_s     = t_s

        self._ho_history.append(ho)
        return ho

    # ── Admin / forced handover ───────────────────────────────────────────────

    def force_handover(self,
                       ue_id:          str,
                       serving_gnb_id: int,
                       target_gnb_id:  int,
                       t_s:            float = 0.0) -> Optional[HandoverEvent]:
        """
        Administratively force a handover (load balancing, testing).
        Bypasses A3/A5 TTT logic.
        """
        source = self.topology.get(serving_gnb_id)
        target = self.topology.get(target_gnb_id)
        if source is None or target is None:
            log("WARNING", self.COMPONENT,
                "force_handover: unknown gNB (src=%d tgt=%d)" % (
                    serving_gnb_id, target_gnb_id))
            return None

        ms = self._ue_states.setdefault(
            ue_id, _UEMeasState(ue_id=ue_id, serving_gnb_id=serving_gnb_id))

        ho_type = (HandoverType.XN_BASED
                   if target_gnb_id in source.xn_peers
                   else HandoverType.N2_BASED)

        return self._execute_handover(
            ms          = ms,
            source      = source,
            target      = target,
            ho_type     = ho_type,
            trigger     = HandoverTrigger.ADMIN,
            rsrp_source = -100.0,
            rsrp_target = -90.0,
            t_s         = t_s,
        )

    # ── Accessors ─────────────────────────────────────────────────────────────

    @property
    def handover_history(self) -> List[HandoverEvent]:
        return list(self._ho_history)

    def serving_gnb_id(self, ue_id: str) -> Optional[int]:
        ms = self._ue_states.get(ue_id)
        return ms.serving_gnb_id if ms else None

    def stats(self) -> dict:
        total = len(self._ho_history)
        xn    = sum(1 for h in self._ho_history if h.ho_type == HandoverType.XN_BASED)
        n2    = total - xn
        avg_ms = (sum(h.total_ms for h in self._ho_history) / total) if total else 0.0
        return {
            "total_handovers":  total,
            "xn_based":         xn,
            "n2_based":         n2,
            "avg_total_ms":     round(avg_ms, 1),
            "by_trigger": {
                t.value: sum(1 for h in self._ho_history if h.trigger == t)
                for t in HandoverTrigger
            },
        }
