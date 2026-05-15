"""
KPI Collector — Production-Grade Observability

Implements the three KPIs production tools (Spirent/Ixia/Xena) report:

  MOS   — Mean Opinion Score (ITU-T P.800 / G.107 E-model)
            Computed from codec, packet loss, jitter, one-way delay.
            Scale: 1.0 (unusable) → 4.5 (excellent)

  CST   — Call Setup Time (ms)
            SIP: elapsed from INVITE send → 200 OK receive
            GTP: elapsed from Create Session Request → Create Session Response

  Drop  — Call Drop Rate (%)
            Calls that reached ESTABLISHED but terminated abnormally
            (no BYE 200 OK received / timeout / error after answer)

Additional derived KPIs:
  SSR   — Setup Success Rate  = established / attempted  (%)
  CCR   — Call Completion Rate = completed / attempted    (%)
  PDR   — Packet Delivery Ratio for RTP streams           (%)

References:
  ITU-T G.107   E-model computational model
  ITU-T P.800   MOS definition
  3GPP TS 22.101 §25  VoLTE KPI targets:
                       CST < 2000ms, Drop < 2%, MOS ≥ 3.5
  RFC 3550      RTP statistics (jitter, loss)
"""

import statistics
import threading
import time
from dataclasses import dataclass, field
from typing import Optional


# ── ITU-T G.107 E-model MOS Calculator ────────────────────────────────────────

# Base equipment impairment (Ie) per codec at target bitrate, 0% loss
# Source: ITU-T G.113 Table 1
_IE: dict[str, float] = {
    "G711_PCMU":   0.0,   # G.711 reference
    "G711_PCMA":   0.0,
    "AMR-NB":      5.0,   # AMR-NB 12.2 kbps (mode 7)
    "AMR-WB":      2.0,   # AMR-WB 12.65 kbps (mode 2) — HD Voice
    "G729":       11.0,
    "G723":       15.0,
}

# Packet loss robustness factor (Bpl) — higher = more robust to loss
# Source: ITU-T G.113 Table 1
_BPL: dict[str, float] = {
    "G711_PCMU":   4.3,   # No PLC
    "G711_PCMA":   4.3,
    "AMR-NB":     17.0,   # PLC + CNG
    "AMR-WB":     11.0,
    "G729":       19.0,
    "G723":       16.1,
}


def e_model(
    delay_ms:  float = 100.0,
    loss_pct:  float = 0.0,
    jitter_ms: float = 0.0,
    codec:     str   = "AMR-NB",
) -> tuple[float, float]:
    """
    ITU-T G.107 E-model: compute R-factor and MOS.

    Returns (R_factor, MOS) where:
      R_factor: 0–100 (>80 = excellent, 60–80 = acceptable, <50 = poor)
      MOS:      1.0–4.5

    Inputs:
      delay_ms  — one-way mouth-to-ear delay (ms).  VoLTE target: < 150ms.
      loss_pct  — packet loss rate (0–100).          VoLTE target: < 2%.
      jitter_ms — average interarrival jitter (ms).  VoLTE target: < 50ms.
      codec     — codec string matching _IE/_BPL keys.
    """
    R0 = 93.2          # Signal-to-noise + quantization baseline

    # ── Id: delay impairment ──────────────────────────────────────────────────
    # Effective delay includes jitter buffer compensation (≈ 2× jitter)
    Ta = max(0.0, delay_ms + jitter_ms * 1.5)
    if Ta <= 100.0:
        Id = 0.0
    else:
        X  = max(0.0, Ta - 177.3)
        Id = 0.024 * Ta + 0.11 * X

    # ── Ie_eff: equipment impairment (codec + packet loss) ────────────────────
    Ie  = _IE.get(codec,  5.0)
    Bpl = _BPL.get(codec, 17.0)
    if loss_pct <= 0:
        Ie_eff = Ie
    else:
        # G.107 §B.3 packet loss model
        Ie_eff = Ie + (95.0 - Ie) * loss_pct / (loss_pct + Bpl)

    # ── A: advantage factor (mobile/VoLTE = 10) ───────────────────────────────
    A = 10.0

    R = R0 - Id - Ie_eff + A
    R = max(0.0, min(100.0, R))

    # ── MOS from R-factor (ITU-T G.107 §B.4) ──────────────────────────────────
    if R <= 0:
        mos = 1.0
    elif R >= 100:
        mos = 4.5
    else:
        mos = 1.0 + 0.035 * R + R * (R - 60.0) * (100.0 - R) * 7e-6

    mos = max(1.0, min(4.5, round(mos, 2)))
    return round(R, 1), mos


def mos_label(mos: float) -> str:
    """Human-readable MOS quality label per ITU-T P.800 Table."""
    if   mos >= 4.3: return "Excellent"
    elif mos >= 4.0: return "Good"
    elif mos >= 3.6: return "Fair"
    elif mos >= 3.1: return "Poor"
    else:            return "Bad"


# ── Call record ───────────────────────────────────────────────────────────────

@dataclass
class CallRecord:
    ue_id:          str
    protocol:       str              # SIP | GTP | NAS5G
    t_start:        float            # monotonic: call/session attempt started
    t_established:  Optional[float] = None   # 200 OK / CSR Accept received
    t_end:          Optional[float] = None   # BYE 200 / Delete Session / error
    outcome:        str = "in_progress"      # completed | failed | dropped | timeout
    dropped:        bool = False             # established → abnormal end
    # RTP quality (set by rtp_engine, looked up by ue_id)
    rtp_loss_pct:   float = 0.0
    rtp_jitter_ms:  float = 0.0
    rtp_codec:      str   = "AMR-NB"
    delay_est_ms:   float = 80.0    # estimated one-way delay (default LTE ~80ms)
    # Computed on finalise
    setup_ms:       Optional[float] = None
    duration_s:     Optional[float] = None
    mos:            Optional[float] = None
    r_factor:       Optional[float] = None

    def finalise(self):
        """Compute derived fields once the record is complete."""
        if self.t_established and self.t_start:
            self.setup_ms = round((self.t_established - self.t_start) * 1000, 1)
        if self.t_established and self.t_end:
            self.duration_s = round(self.t_end - self.t_established, 2)
        self.r_factor, self.mos = e_model(
            delay_ms  = self.delay_est_ms,
            loss_pct  = self.rtp_loss_pct,
            jitter_ms = self.rtp_jitter_ms,
            codec     = self.rtp_codec,
        )


# ── KPI Collector ─────────────────────────────────────────────────────────────

class KPICollector:
    """
    Thread-safe KPI collector.  Use the module-level `kpi` singleton.

    State machines call record_* methods at key transitions.
    `get_kpis()` returns a snapshot suitable for WebSocket push / REST.
    """

    def __init__(self):
        self._active:    dict[str, CallRecord] = {}
        self._completed: list[CallRecord]      = []
        self._lock = threading.Lock()

    # ── Writers (called from state machines / rtp_engine) ─────────────────────

    def call_started(self, ue_id: str, protocol: str = "SIP",
                     delay_est_ms: float = 80.0) -> None:
        """Record start of a call/session attempt."""
        with self._lock:
            self._active[ue_id] = CallRecord(
                ue_id         = ue_id,
                protocol      = protocol,
                t_start       = time.monotonic(),
                delay_est_ms  = delay_est_ms,
            )

    def call_established(self, ue_id: str) -> None:
        """Record moment the call was answered (200 OK / CSR Accept)."""
        with self._lock:
            if ue_id in self._active:
                self._active[ue_id].t_established = time.monotonic()

    def call_ended(self, ue_id: str, outcome: str = "completed") -> None:
        """
        Finalise call record.
        outcome: "completed" | "failed" | "dropped" | "timeout"
        A "dropped" call is one that reached ESTABLISHED then terminated abnormally.
        """
        with self._lock:
            rec = self._active.pop(ue_id, None)
            if rec is None:
                return
            rec.t_end   = time.monotonic()
            rec.outcome = outcome
            rec.dropped = (outcome == "dropped")
            rec.finalise()
            self._completed.append(rec)
            # Cap history at 10 000 records
            if len(self._completed) > 10_000:
                self._completed = self._completed[-10_000:]

    def rtp_quality(self, ue_id: str,
                    loss_pct:  float,
                    jitter_ms: float,
                    codec:     str = "AMR-NB") -> None:
        """
        Update RTP quality stats for a call.
        Called by rtp_engine at stream completion.
        """
        with self._lock:
            rec = self._active.get(ue_id)
            if rec:
                rec.rtp_loss_pct  = loss_pct
                rec.rtp_jitter_ms = jitter_ms
                rec.rtp_codec     = codec

    # ── Readers ───────────────────────────────────────────────────────────────

    def get_kpis(self) -> dict:
        """
        Compute and return aggregate KPI snapshot.

        Returned dict:
          mos_avg, mos_min, mos_p10        — MOS statistics
          cst_avg_ms, cst_p50_ms, cst_p95_ms — call setup time percentiles
          drop_rate_pct                    — % calls dropped after answer
          ssr_pct                          — setup success rate
          ccr_pct                          — call completion rate
          calls_attempted, calls_completed, calls_dropped, calls_failed
          active_calls                     — count currently in progress
          mos_label                        — quality label for avg MOS
          kpi_status                       — "PASS"|"WARN"|"FAIL" per 3GPP targets
        """
        with self._lock:
            completed = list(self._completed)
            active    = len(self._active)

        if not completed:
            return _empty_kpis(active)

        attempted  = len(completed)
        n_estab    = sum(1 for r in completed if r.t_established is not None)
        n_complete = sum(1 for r in completed if r.outcome == "completed")
        n_dropped  = sum(1 for r in completed if r.dropped)
        n_failed   = sum(1 for r in completed if r.outcome == "failed")

        # MOS — only from records with established calls (have RTP data)
        mos_vals = [r.mos for r in completed
                    if r.mos is not None and r.t_established is not None]

        # CST — setup time for successfully established calls
        cst_vals = [r.setup_ms for r in completed
                    if r.setup_ms is not None]

        # Rates
        ssr  = (n_estab   / attempted * 100) if attempted > 0 else 0.0
        ccr  = (n_complete / attempted * 100) if attempted > 0 else 0.0
        drop = (n_dropped  / n_estab  * 100) if n_estab  > 0 else 0.0

        mos_avg = round(statistics.mean(mos_vals), 2)     if mos_vals else None
        mos_min = round(min(mos_vals), 2)                 if mos_vals else None
        mos_p10 = round(_percentile(mos_vals, 10), 2)     if mos_vals else None

        cst_avg = round(statistics.mean(cst_vals), 1)     if cst_vals else None
        cst_p50 = round(_percentile(cst_vals, 50), 1)     if cst_vals else None
        cst_p95 = round(_percentile(cst_vals, 95), 1)     if cst_vals else None

        # 3GPP TS 22.101 §25 pass/fail thresholds
        status = _kpi_status(mos_avg, cst_p95, drop)

        return {
            # MOS
            "mos_avg":      mos_avg,
            "mos_min":      mos_min,
            "mos_p10":      mos_p10,
            "mos_label":    mos_label(mos_avg) if mos_avg else "N/A",
            # CST
            "cst_avg_ms":   cst_avg,
            "cst_p50_ms":   cst_p50,
            "cst_p95_ms":   cst_p95,
            # Rates
            "drop_rate_pct": round(drop, 2),
            "ssr_pct":       round(ssr, 2),
            "ccr_pct":       round(ccr, 2),
            # Counters
            "calls_attempted":  attempted,
            "calls_established": n_estab,
            "calls_completed":  n_complete,
            "calls_dropped":    n_dropped,
            "calls_failed":     n_failed,
            "active_calls":     active,
            # Status
            "kpi_status":    status,
        }

    def reset(self) -> None:
        with self._lock:
            self._active.clear()
            self._completed.clear()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _percentile(data: list[float], p: int) -> float:
    if not data:
        return 0.0
    s = sorted(data)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def _empty_kpis(active: int) -> dict:
    return {
        "mos_avg": None, "mos_min": None, "mos_p10": None,
        "mos_label": "N/A",
        "cst_avg_ms": None, "cst_p50_ms": None, "cst_p95_ms": None,
        "drop_rate_pct": 0.0, "ssr_pct": 0.0, "ccr_pct": 0.0,
        "calls_attempted": 0, "calls_established": 0,
        "calls_completed": 0, "calls_dropped": 0, "calls_failed": 0,
        "active_calls": active,
        "kpi_status": "N/A",
    }


def _kpi_status(mos_avg: Optional[float],
                cst_p95: Optional[float],
                drop:    float) -> str:
    """
    3GPP TS 22.101 §25 VoLTE KPI targets:
      MOS  ≥ 3.5  (FAIL < 3.1)
      CST  < 2000ms  (FAIL > 5000ms)
      Drop < 2%      (FAIL > 5%)
    """
    fail = (
        (mos_avg  is not None and mos_avg  < 3.1) or
        (cst_p95  is not None and cst_p95  > 5000) or
        drop > 5.0
    )
    warn = (
        (mos_avg  is not None and mos_avg  < 3.5) or
        (cst_p95  is not None and cst_p95  > 2000) or
        drop > 2.0
    )
    if fail: return "FAIL"
    if warn: return "WARN"
    return "PASS"


# ── Module singleton ───────────────────────────────────────────────────────────

kpi = KPICollector()
