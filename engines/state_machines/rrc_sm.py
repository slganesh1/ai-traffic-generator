"""
RRC (Radio Resource Control) State Machine — 3GPP TS 38.331 (5G NR)

Simulates the radio-layer session lifecycle that wraps all NAS and user-plane
signaling.  No real ASN.1 encoding is performed — timing is modelled with
Gaussian distributions derived from 3GPP TR 38.913 latency budgets and
published 5G NR measurement studies.

Protocol flow (initial attach)
─────────────
UE                                gNB / ng-eNB
 |-- RACH Preamble (Msg1) ------->|   } RACH: ~5-15 ms
 |<- Random Access Response ------|
 |-- RRC Setup Request (Msg3) --->|   RRC Setup: ~10-25 ms total
 |<- RRC Setup (Msg4: SRB1) -----|
 |-- RRC Setup Complete --------->|
 |   [NAS + PDU Session]
 |-- RRC Reconfiguration Complete>|   DRB: ~15-40 ms
 |   [User-plane: GTP-U/RTP]
 |<- RRC Release ------------------|   Release: ~5-15 ms

Handover flow (Xn-based)
────────────────────────
 |   [Measurement Report] -------->|   source gNB triggers A3
 |<- [RRC Reconfiguration (HO)] ---|   MEAS_REPORT -> HO_PREPARING
 |   detach source, sync target    |   HO_EXECUTING (~7 ms interruption)
 |-- RRC Reconfiguration Complete >|   target gNB -> HO_COMPLETE
 |   [Path Switch via AMF]         |

RRC_INACTIVE (5G NR, TS 38.331 §5.3.13)
────────────────────────────────────────
 DRB_ACTIVE -> go_inactive() -> RRC_INACTIVE (context preserved at gNB)
 RRC_INACTIVE -> resume()    -> RRC_CONNECTED  (~3-7 ms RRC Resume)

State diagram
─────────────
  IDLE
    | setup()
    v
  RRC_CONNECTING -> RRC_CONNECTED -> DRB_SETTING_UP -> DRB_ACTIVE
                                                           |
                                         go_inactive() <---+
                                                |
                                          RRC_INACTIVE
                                                |
                                            resume()
                                                |
                                         RRC_CONNECTED
                         (also:)
  DRB_ACTIVE -> MEAS_REPORT -> HO_PREPARING -> HO_EXECUTING -> HO_COMPLETE
                                                                    |
                                                     -> DRB_ACTIVE (new cell)

Timing reference
────────────────
  Stage               Mean    sigma    Min   Source
  RACH                 8ms     2ms     3ms   3GPP TS 38.321 s5.1
  RRC Setup           17ms     4ms     8ms   3GPP TR 38.913 Table A.4-2
  DRB setup           25ms     6ms    10ms   3GPP TR 38.913 sA.4
  RRC Release          8ms     2ms     3ms   3GPP TS 38.331 s5.3.8
  Meas Report          5ms     1ms     2ms   3GPP TS 38.331 s5.5.5
  HO Preparation      15ms     3ms     8ms   3GPP TR 38.913 Table A.4-2
  HO Execution         7ms     2ms     3ms   3GPP TR 38.913 (Xn-based)
  HO Completion        8ms     2ms     4ms   3GPP TR 38.913
  RRC Resume           5ms     1ms     2ms   3GPP TS 38.331 s5.3.13
  Inactive suspend     3ms     1ms     1ms   3GPP TS 38.331 s5.3.13
"""

import random
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from orchestrator.logger import log
from .base import log_transition


# ── State enum ────────────────────────────────────────────────────────────────

class RRCState(Enum):
    # Basic connection lifecycle
    IDLE           = "IDLE"
    RRC_CONNECTING = "RRC_CONNECTING"
    RRC_CONNECTED  = "RRC_CONNECTED"
    DRB_SETTING_UP = "DRB_SETTING_UP"
    DRB_ACTIVE     = "DRB_ACTIVE"
    # RRC_INACTIVE (5G NR power-saving state, TS 38.331 s5.3.13)
    RRC_INACTIVE   = "RRC_INACTIVE"
    RRC_RESUMING   = "RRC_RESUMING"
    # Handover sub-states
    MEAS_REPORT    = "MEAS_REPORT"    # UE sending measurement report to source gNB
    HO_PREPARING   = "HO_PREPARING"  # Source gNB prepares target (HO Request)
    HO_EXECUTING   = "HO_EXECUTING"  # UE detaches source, random access on target
    HO_COMPLETE    = "HO_COMPLETE"   # UE connected to target; Path Switch pending
    # Terminal
    RRC_RELEASING  = "RRC_RELEASING"
    COMPLETED      = "COMPLETED"
    ERROR          = "ERROR"


# ── KPI dataclass ─────────────────────────────────────────────────────────────

@dataclass
class HandoverKPI:
    """KPI for one handover event."""
    source_gnb_id:  int   = 0
    target_gnb_id:  int   = 0
    ho_type:        str   = "XN_BASED"
    trigger:        str   = "A3"
    meas_report_ms: float = 0.0
    preparation_ms: float = 0.0
    execution_ms:   float = 0.0
    completion_ms:  float = 0.0
    total_ms:       float = 0.0
    rsrp_source_db: float = 0.0
    rsrp_target_db: float = 0.0
    success:        bool  = True

    def as_dict(self) -> dict:
        return {
            "source_gnb_id":  self.source_gnb_id,
            "target_gnb_id":  self.target_gnb_id,
            "ho_type":        self.ho_type,
            "trigger":        self.trigger,
            "meas_report_ms": round(self.meas_report_ms, 1),
            "preparation_ms": round(self.preparation_ms, 1),
            "execution_ms":   round(self.execution_ms, 1),
            "completion_ms":  round(self.completion_ms, 1),
            "total_ms":       round(self.total_ms, 1),
            "rsrp_source_db": round(self.rsrp_source_db, 1),
            "rsrp_target_db": round(self.rsrp_target_db, 1),
            "success":        self.success,
        }


@dataclass
class RRCSessionKPI:
    rrc_setup_ms:      float = 0.0   # IDLE -> RRC_CONNECTED (RACH + SRB1)
    drb_setup_ms:      float = 0.0   # RRC_CONNECTED -> DRB_ACTIVE
    rrc_release_ms:    float = 0.0   # -> COMPLETED
    total_ms:          float = 0.0   # wall-clock across full radio session
    # Handover stats
    handover_count:    int   = 0
    handovers:         List[HandoverKPI] = field(default_factory=list)
    # RRC_INACTIVE stats
    inactive_count:    int   = 0
    inactive_total_ms: float = 0.0
    # Current serving cell
    serving_gnb_id:    int   = 0

    def as_dict(self) -> dict:
        return {
            "rrc_setup_ms":      round(self.rrc_setup_ms, 2),
            "drb_setup_ms":      round(self.drb_setup_ms, 2),
            "rrc_release_ms":    round(self.rrc_release_ms, 2),
            "rrc_total_ms":      round(self.total_ms, 2),
            "handover_count":    self.handover_count,
            "inactive_count":    self.inactive_count,
            "inactive_total_ms": round(self.inactive_total_ms, 2),
            "serving_gnb_id":    self.serving_gnb_id,
            "handovers":         [h.as_dict() for h in self.handovers],
        }


# ── Timing helpers ────────────────────────────────────────────────────────────

def _gauss_ms(mean_ms: float, sigma_ms: float, min_ms: float = 1.0) -> float:
    """
    Draw a Gaussian-distributed delay (ms) and sleep for it.
    Returns the actual delay in ms.
    Clamped to min_ms to avoid negative or zero sleeps.
    """
    delay_ms = max(min_ms, random.gauss(mean_ms, sigma_ms))
    time.sleep(delay_ms / 1000.0)
    return delay_ms


# ── Timing parameters per phase ───────────────────────────────────────────────

# (mean_ms, sigma_ms, min_ms)
_TIMING = {
    # RACH Preamble + Random Access Response  (3GPP TS 38.321 s5.1)
    "rach":         (8.0,  2.0,  3.0),
    # RRC Setup message + SRB1 configuration  (3GPP TR 38.913 Table A.4-2)
    "srb1":         (9.0,  3.0,  3.0),
    # DRB establishment (RRC Reconfiguration + PDCP/RLC setup)
    "drb":          (25.0, 6.0, 10.0),
    # RRC Release  (3GPP TS 38.331 s5.3.8)
    "release":      (8.0,  2.0,  3.0),
    # Measurement Report transmission + processing (3GPP TS 38.331 s5.5.5)
    "meas_report":  (5.0,  1.0,  2.0),
    # Xn-based handover preparation (HO Request + Admit + Response)
    "ho_prep_xn":   (15.0, 3.0,  8.0),
    # N2-based handover preparation (via AMF, higher latency)
    "ho_prep_n2":   (40.0, 8.0, 20.0),
    # Handover execution: UE detaches source + RACH on target
    "ho_exec":      (7.0,  2.0,  3.0),
    # Handover completion: Path Switch + old resource release
    "ho_complete":  (8.0,  2.0,  4.0),
    # RRC_INACTIVE suspend (gNB stores context, UE enters light sleep)
    "inactive_susp":(3.0,  1.0,  1.0),
    # RRC Resume (I-RNTI based resume, no full RACH needed)
    "rrc_resume":   (5.0,  1.0,  2.0),
}


# ── RRC State Machine ─────────────────────────────────────────────────────────

class RRCStateMachine:
    """
    5G NR RRC connection lifecycle simulator with handover and RRC_INACTIVE.

    Usage (basic):
        rrc = RRCStateMachine(ue_id="UE-0001", serving_gnb_id=1)
        rrc.setup()
        rrc.setup_drb()
        rrc.release()

    Usage (with handover):
        rrc.handover(target_gnb_id=2, ho_type="XN_BASED", trigger="A3",
                     rsrp_source=-85.0, rsrp_target=-75.0)

    Usage (RRC_INACTIVE):
        rrc.go_inactive()    # UE enters power-saving inactive state
        rrc.resume()         # UE resumes RRC connection

    Parameters
    ----------
    ue_id          : label for log lines
    ue_category    : UE capability label (e.g. "NR_CAT1", "URLLC", "eMBB")
    timing_scale   : multiplier on all delays (1.0=normal, 2.0=congested)
    serving_gnb_id : initial serving gNB ID (tracked in KPI)
    """

    COMPONENT = "RRC"

    def __init__(self,
                 ue_id:          str   = "ue0",
                 ue_category:    str   = "NR_CAT1",
                 timing_scale:   float = 1.0,
                 serving_gnb_id: int   = 0):
        self.ue_id          = ue_id
        self.ue_category    = ue_category
        self.timing_scale   = max(0.01, timing_scale)
        self._serving_gnb   = serving_gnb_id

        self.state = RRCState.IDLE
        self.kpi   = RRCSessionKPI(serving_gnb_id=serving_gnb_id)
        self._t0   = 0.0

    # ── Public methods ─────────────────────────────────────────────────────────

    def setup(self) -> float:
        """
        Simulate RACH + RRC Setup → RRC_CONNECTED.

        Returns rrc_setup_ms (IDLE → RRC_CONNECTED).
        Call this before starting NAS signaling.
        """
        if self._t0 == 0.0:
            self._t0 = time.monotonic()

        t = time.monotonic()

        # ── RACH: Preamble → RAR ──────────────────────────────────────────────
        self._set_state(RRCState.RRC_CONNECTING,
                        f"RACH preamble tx  UE-cat={self.ue_category}")
        rach_ms  = self._sleep("rach")

        # ── RRC Setup → SRB1 config → RRC Setup Complete ──────────────────────
        srb1_ms  = self._sleep("srb1")

        self.kpi.rrc_setup_ms = (time.monotonic() - t) * 1000
        self._set_state(RRCState.RRC_CONNECTED,
                        f"SRB1 active  setup={self.kpi.rrc_setup_ms:.1f}ms"
                        f"  (RACH={rach_ms:.1f}ms + SRB1={srb1_ms:.1f}ms)")
        return self.kpi.rrc_setup_ms

    def setup_drb(self) -> float:
        """
        Simulate DRB establishment → DRB_ACTIVE.

        Returns drb_setup_ms (RRC_CONNECTED → DRB_ACTIVE).
        Call this after PDU Session Established (GTP-U TEID is known).
        Must be called after setup().
        """
        if self.state not in (RRCState.RRC_CONNECTED, RRCState.DRB_SETTING_UP):
            log("WARNING", self.COMPONENT,
                f"[{self.ue_id}] setup_drb() called in unexpected state {self.state.value}")

        t = time.monotonic()
        self._set_state(RRCState.DRB_SETTING_UP, "RRC Reconfiguration (DRB)")
        self._sleep("drb")

        self.kpi.drb_setup_ms = (time.monotonic() - t) * 1000
        self._set_state(RRCState.DRB_ACTIVE,
                        f"DRB active  drb_setup={self.kpi.drb_setup_ms:.1f}ms")
        return self.kpi.drb_setup_ms

    def release(self) -> float:
        """
        Simulate RRC Release → COMPLETED (radio back to IDLE).

        Returns rrc_release_ms.
        Call this after all data/signaling is complete.
        """
        t = time.monotonic()
        self._set_state(RRCState.RRC_RELEASING, "RRC Release")
        self._sleep("release")

        self.kpi.rrc_release_ms = (time.monotonic() - t) * 1000
        self.kpi.total_ms       = (time.monotonic() - self._t0) * 1000
        self._set_state(RRCState.COMPLETED,
                        f"release={self.kpi.rrc_release_ms:.1f}ms"
                        f"  total={self.kpi.total_ms:.1f}ms")
        return self.kpi.rrc_release_ms

    def run_full_session(self, data_duration_s: float = 0.0) -> RRCSessionKPI:
        """
        Run the complete RRC session lifecycle:
          setup() -> setup_drb() -> [hold data_duration_s] -> release()
        """
        self.setup()
        self.setup_drb()
        if data_duration_s > 0:
            time.sleep(data_duration_s)
        self.release()
        return self.kpi

    # ── Handover ───────────────────────────────────────────────────────────────

    def handover(self,
                 target_gnb_id:  int   = 0,
                 ho_type:        str   = "XN_BASED",
                 trigger:        str   = "A3",
                 rsrp_source_db: float = -90.0,
                 rsrp_target_db: float = -80.0) -> HandoverKPI:
        """
        Simulate one complete handover procedure.

        Transitions:
          DRB_ACTIVE -> MEAS_REPORT -> HO_PREPARING -> HO_EXECUTING
          -> HO_COMPLETE -> DRB_ACTIVE (new cell)

        Parameters
        ----------
        target_gnb_id  : gNB ID of the target cell
        ho_type        : "XN_BASED" (direct) or "N2_BASED" (via AMF)
        trigger        : "A3", "A5", "B1", or "ADMIN"
        rsrp_source_db : source cell RSRP at time of measurement report
        rsrp_target_db : target cell RSRP at time of measurement report

        Returns HandoverKPI with per-phase timing.
        """
        ho_kpi = HandoverKPI(
            source_gnb_id  = self._serving_gnb,
            target_gnb_id  = target_gnb_id,
            ho_type        = ho_type,
            trigger        = trigger,
            rsrp_source_db = rsrp_source_db,
            rsrp_target_db = rsrp_target_db,
        )

        # ── Measurement Report ─────────────────────────────────────────────
        self._set_state(RRCState.MEAS_REPORT,
                        "trigger=%s src=%+.0f tgt=%+.0f dBm -> gNB-%d" % (
                            trigger, rsrp_source_db, rsrp_target_db, target_gnb_id))
        ho_kpi.meas_report_ms = self._sleep("meas_report")

        # ── HO Preparation ─────────────────────────────────────────────────
        self._set_state(RRCState.HO_PREPARING,
                        "%s: HO Request -> gNB-%d" % (ho_type, target_gnb_id))
        prep_key = "ho_prep_xn" if ho_type == "XN_BASED" else "ho_prep_n2"
        ho_kpi.preparation_ms = self._sleep(prep_key)

        # ── HO Execution (radio interruption) ──────────────────────────────
        self._set_state(RRCState.HO_EXECUTING,
                        "UE detaching source, RACH on gNB-%d" % target_gnb_id)
        ho_kpi.execution_ms = self._sleep("ho_exec")

        # ── HO Completion (Path Switch) ────────────────────────────────────
        self._set_state(RRCState.HO_COMPLETE,
                        "connected gNB-%d; Path Switch pending" % target_gnb_id)
        ho_kpi.completion_ms = self._sleep("ho_complete")

        ho_kpi.total_ms = (ho_kpi.meas_report_ms + ho_kpi.preparation_ms +
                           ho_kpi.execution_ms   + ho_kpi.completion_ms)
        ho_kpi.success  = True

        # Update serving cell
        old_gnb = self._serving_gnb
        self._serving_gnb        = target_gnb_id
        self.kpi.serving_gnb_id  = target_gnb_id
        self.kpi.handover_count += 1
        self.kpi.handovers.append(ho_kpi)

        self._set_state(RRCState.DRB_ACTIVE,
                        "HO complete gNB-%d -> gNB-%d  total=%.0fms" % (
                            old_gnb, target_gnb_id, ho_kpi.total_ms))

        log("INFO", self.COMPONENT,
            "[%s] Handover gNB-%d -> gNB-%d  %s  %.0fms  "
            "(meas=%.0f prep=%.0f exec=%.0f comp=%.0f)" % (
                self.ue_id, old_gnb, target_gnb_id, ho_type,
                ho_kpi.total_ms, ho_kpi.meas_report_ms,
                ho_kpi.preparation_ms, ho_kpi.execution_ms,
                ho_kpi.completion_ms))
        return ho_kpi

    # ── RRC_INACTIVE ───────────────────────────────────────────────────────────

    def go_inactive(self) -> float:
        """
        Transition DRB_ACTIVE -> RRC_INACTIVE.

        The gNB stores the UE context (AS security, bearers, I-RNTI).
        The UE releases the radio connection and enters a low-power state.
        The context is preserved for fast resume without full re-registration.

        Returns the suspension latency in ms.
        (3GPP TS 38.331 s5.3.13 RRC_INACTIVE)
        """
        if self.state not in (RRCState.DRB_ACTIVE, RRCState.RRC_CONNECTED):
            log("WARNING", self.COMPONENT,
                "[%s] go_inactive() in unexpected state %s" % (
                    self.ue_id, self.state.value))

        self._set_state(RRCState.RRC_INACTIVE,
                        "gNB stores context; UE enters light sleep (I-RNTI assigned)")
        self.kpi.inactive_count += 1
        susp_ms = self._sleep("inactive_susp")
        log("DEBUG", self.COMPONENT,
            "[%s] RRC_INACTIVE (susp=%.1fms, gnb=%d)" % (
                self.ue_id, susp_ms, self._serving_gnb))
        return susp_ms

    def resume(self) -> float:
        """
        Transition RRC_INACTIVE -> RRC_CONNECTED.

        UE sends RRC Resume Request (using stored I-RNTI).
        gNB retrieves context and resumes bearers.
        Much faster than full re-attach (~5ms vs ~17ms for fresh setup).

        Returns the resume latency in ms.
        """
        t = time.monotonic()
        self._set_state(RRCState.RRC_RESUMING,
                        "RRC Resume Request (I-RNTI)")
        resume_ms = self._sleep("rrc_resume")
        self._set_state(RRCState.RRC_CONNECTED,
                        "RRC Resumed  %.1fms" % resume_ms)
        elapsed_ms = (time.monotonic() - t) * 1000
        self.kpi.inactive_total_ms += elapsed_ms
        log("DEBUG", self.COMPONENT,
            "[%s] RRC Resumed in %.1fms" % (self.ue_id, resume_ms))
        return resume_ms

    # ── Internal ───────────────────────────────────────────────────────────────

    def _set_state(self, new: RRCState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _sleep(self, phase: str) -> float:
        """Sleep for a Gaussian-distributed delay, scaled by timing_scale."""
        mean, sigma, min_ms = _TIMING[phase]
        return _gauss_ms(mean   * self.timing_scale,
                         sigma  * self.timing_scale,
                         min_ms * self.timing_scale)
