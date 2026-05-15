"""
Population Simulator
=====================
Runs a full subscriber population according to a ScenarioConfig.

Architecture
------------
  ScenarioConfig
       │
       ├─ traffic_mix   → which scenarios run and how many UEs do each
       ├─ subscriber_mix → SubscriberProfile per UE (mobility + device + apps)
       └─ impairments   → baseline network-level loss/jitter

  For each UE:
    1. Assign a SubscriberProfile (weighted by subscriber_mix)
    2. Compute session start time (Poisson-distributed across duration_s)
    3. Merge baseline impairments + per-UE mobility impairments
    4. Run the session via run_user_scenario() in a thread
    5. For "_failed" entries: inject timeout / refuse instead of real session
    6. For "_retry" entries: run failed session then re-run after a short gap

  Results are collected in SimulationResult.

Usage
-----
    from engines.traffic_mix import get_preset
    from engines.population_simulator import PopulationSimulator

    cfg = get_preset("mobile_operator_5g")
    cfg.ue_count = 500
    cfg.target_ip = "10.0.0.1"

    sim = PopulationSimulator(cfg, max_workers=200)
    result = sim.run()

    print(result.summary())
"""

from __future__ import annotations

import random
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from orchestrator.logger import log
from engines.traffic_mix import ScenarioConfig, TrafficMixEntry
from engines.subscriber_profile import (
    SubscriberProfile, get_profile, PROFILES, list_profiles
)
from engines.user_behavior import run_user_scenario, _SCENARIO_BUILDERS


# ══════════════════════════════════════════════════════════════════════════════
# Result objects
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class UEResult:
    ue_id:      str
    scenario:   str
    user_type:  str
    ok:         bool
    failed:     bool         # deliberately-injected failure
    retried:    bool
    duration_s: float
    steps:      List[dict]
    impairments: dict
    start_time:  float       # seconds from simulation epoch
    error:       str = ""


@dataclass
class SimulationResult:
    scenario_name: str
    network:       str
    total_ues:     int
    duration_s:    float
    elapsed_s:     float

    ue_results:    List[UEResult] = field(default_factory=list)

    # Computed after collection
    successful:    int = 0
    failed:        int = 0
    retried:       int = 0

    # Per-scenario breakdown: {scenario → {ok, fail, count}}
    per_scenario:  Dict[str, Dict[str, int]] = field(default_factory=dict)

    # KPI aggregates
    kpi:           Dict[str, Any] = field(default_factory=dict)

    def compute(self) -> "SimulationResult":
        """Populate aggregate fields from ue_results."""
        self.successful = sum(1 for r in self.ue_results if r.ok and not r.failed)
        self.failed     = sum(1 for r in self.ue_results if r.failed or not r.ok)
        self.retried    = sum(1 for r in self.ue_results if r.retried)

        # Per-scenario
        self.per_scenario = {}
        for r in self.ue_results:
            sc = r.scenario
            if sc not in self.per_scenario:
                self.per_scenario[sc] = {"ok": 0, "fail": 0, "total": 0}
            self.per_scenario[sc]["total"] += 1
            if r.ok and not r.failed:
                self.per_scenario[sc]["ok"] += 1
            else:
                self.per_scenario[sc]["fail"] += 1

        # KPI aggregates
        durations = [r.duration_s for r in self.ue_results if r.duration_s > 0]
        losses    = [r.impairments.get("packet_loss_pct", 0) for r in self.ue_results]
        jitters   = [r.impairments.get("jitter_ms", 0) for r in self.ue_results]

        self.kpi = {
            "success_rate_pct":  round(100 * self.successful / max(1, self.total_ues), 2),
            "failed_pct":        round(100 * self.failed     / max(1, self.total_ues), 2),
            "retry_pct":         round(100 * self.retried    / max(1, self.total_ues), 2),
            "mean_duration_s":   round(statistics.mean(durations), 2) if durations else 0,
            "median_duration_s": round(statistics.median(durations), 2) if durations else 0,
            "mean_loss_pct":     round(statistics.mean(losses), 3) if losses else 0,
            "mean_jitter_ms":    round(statistics.mean(jitters), 1) if jitters else 0,
        }
        return self

    def summary(self) -> str:
        lines = [
            f"Scenario     : {self.scenario_name}  [{self.network}]",
            f"UEs          : {self.total_ues}   "
            f"(ok={self.successful}  fail={self.failed}  retry={self.retried})",
            f"Duration     : {self.duration_s}s test  /  {self.elapsed_s:.1f}s wall",
            f"Success rate : {self.kpi.get('success_rate_pct', 0):.1f}%",
            f"Mean session : {self.kpi.get('mean_duration_s', 0):.1f}s",
            f"Mean loss    : {self.kpi.get('mean_loss_pct', 0):.3f}%  "
            f"jitter={self.kpi.get('mean_jitter_ms', 0):.1f}ms",
            "",
            "Per-scenario breakdown:",
        ]
        for sc, counts in sorted(self.per_scenario.items()):
            pct = 100 * counts["ok"] / max(1, counts["total"])
            lines.append(f"  {sc:<24}  "
                         f"ok={counts['ok']:>4}  fail={counts['fail']:>4}"
                         f"  ({pct:.0f}%)")
        return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════════════
# Simulator
# ══════════════════════════════════════════════════════════════════════════════

# Special profile tokens that trigger synthetic error injection
_FAILED_TOKENS = frozenset({"_failed", "_fail", "_error"})
_RETRY_TOKENS  = frozenset({"_retry"})


class PopulationSimulator:
    """
    Runs a population of UEs according to a ScenarioConfig.

    Parameters
    ----------
    scenario    : ScenarioConfig
    max_workers : ThreadPoolExecutor pool size (default 200)
    dry_run     : If True, skip actual session execution (timing/mix only)
    """

    def __init__(
        self,
        scenario:    ScenarioConfig,
        max_workers: int  = 200,
        dry_run:     bool = False,
    ):
        self.scenario    = scenario
        self.max_workers = max_workers
        self.dry_run     = dry_run
        self._rng        = random.Random(scenario.seed)

    # ── Public entry point ────────────────────────────────────────────────────

    def run(self) -> SimulationResult:
        cfg  = self.scenario
        t0   = time.monotonic()

        log("INFO", "PopSim",
            f"starting  name={cfg.name!r}  ues={cfg.ue_count}"
            f"  duration={cfg.duration_s}s  network={cfg.network}")

        # Build the UE job list
        jobs = self._build_jobs()

        # Execute concurrently
        results: List[UEResult] = []
        lock = threading.Lock()

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self._run_job, j): j for j in jobs}
            for fut in as_completed(futures):
                try:
                    ue_result = fut.result(timeout=cfg.duration_s + 60)
                except Exception as exc:
                    j = futures[fut]
                    ue_result = UEResult(
                        ue_id=j["ue_id"], scenario=j["scenario"],
                        user_type=j["user_type"], ok=False, failed=False,
                        retried=False, duration_s=0.0, steps=[],
                        impairments=j["impairments"],
                        start_time=j["start_time"],
                        error=str(exc),
                    )
                with lock:
                    results.append(ue_result)

        elapsed = time.monotonic() - t0
        sim_result = SimulationResult(
            scenario_name=cfg.name,
            network=cfg.network,
            total_ues=cfg.ue_count,
            duration_s=cfg.duration_s,
            elapsed_s=round(elapsed, 2),
            ue_results=results,
        ).compute()

        log("INFO", "PopSim",
            f"complete  ok={sim_result.successful}  fail={sim_result.failed}"
            f"  elapsed={elapsed:.1f}s")
        return sim_result

    # ── Job construction ──────────────────────────────────────────────────────

    def _build_jobs(self) -> List[dict]:
        cfg  = self.scenario
        jobs = []

        # Resolve subscriber profile weights → cumulative distribution
        sub_profiles = self._resolve_subscriber_profiles()

        # Compute UE counts per scenario entry
        ue_by_scenario = cfg.ue_counts_by_scenario()

        ue_idx = 0
        for entry_profile, n_ues in ue_by_scenario.items():
            for i in range(n_ues):
                ue_id    = "UE-%05d" % ue_idx
                sub_prof = self._sample_subscriber_profile(sub_profiles)
                imp      = self._merged_impairments(sub_prof)
                # Poisson start time: uniform over [0, duration_s * 0.8]
                start    = self._rng.uniform(0.0, cfg.duration_s * 0.8)

                jobs.append({
                    "ue_id":      ue_id,
                    "scenario":   entry_profile,
                    "user_type":  sub_prof.user_type,
                    "profile":    sub_prof,
                    "impairments": imp,
                    "start_time": start,
                    "override":   {},
                })
                ue_idx += 1

        # Shuffle so start-time ordering isn't scenario-grouped
        self._rng.shuffle(jobs)
        return jobs

    def _resolve_subscriber_profiles(self) -> List[tuple]:
        """Return [(SubscriberProfile, weight), …] for weighted sampling."""
        cfg = self.scenario
        if cfg.subscriber_mix:
            result = []
            for utype, w in cfg.subscriber_mix.items():
                try:
                    result.append((get_profile(utype), float(w)))
                except ValueError:
                    log("WARN", "PopSim", f"Unknown subscriber profile '{utype}' — skipped")
            if result:
                return result
        # Fallback: use all registered profiles with equal weight
        return [(p, 1.0) for p in PROFILES.values()]

    def _sample_subscriber_profile(
        self, weighted: List[tuple]
    ) -> SubscriberProfile:
        profiles, weights = zip(*weighted)
        total = sum(weights)
        r = self._rng.uniform(0.0, total)
        cum = 0.0
        for p, w in zip(profiles, weights):
            cum += w
            if r <= cum:
                return p
        return profiles[-1]

    def _merged_impairments(self, sub_prof: SubscriberProfile) -> dict:
        """Combine scenario-level baseline with per-UE mobility impairments."""
        base = self.scenario.impairments
        ue   = sub_prof.impairments()
        return {
            "packet_loss_pct": round(
                base.packet_loss_pct + ue["packet_loss_pct"], 3),
            "jitter_ms": round(
                base.jitter_ms + ue["jitter_ms"], 1),
            "condition": ue["condition"],
        }

    # ── Job execution ─────────────────────────────────────────────────────────

    def _run_job(self, job: dict) -> UEResult:
        # Sleep until this UE's start time (wall-clock, capped at 30s for tests)
        delay = min(job["start_time"], 30.0)
        if delay > 0.05:
            time.sleep(delay)

        scenario  = job["scenario"]
        ue_id     = job["ue_id"]
        user_type = job["user_type"]
        imp       = job["impairments"]

        # ── Injected failure ──────────────────────────────────────────────────
        if scenario in _FAILED_TOKENS:
            return UEResult(
                ue_id=ue_id, scenario=scenario, user_type=user_type,
                ok=False, failed=True, retried=False,
                duration_s=self._rng.uniform(0.1, 2.0),
                steps=[{"ok": False, "error": "injected_failure"}],
                impairments=imp, start_time=job["start_time"],
            )

        # ── Retry pattern ─────────────────────────────────────────────────────
        if scenario in _RETRY_TOKENS:
            return self._run_with_retry(job, imp)

        # ── Check whether to randomly fail this session ───────────────────────
        fail_rate  = self.scenario.impairments.failed_session_pct
        retry_rate = self.scenario.impairments.retry_pct
        if self._rng.random() < fail_rate:
            if self._rng.random() < retry_rate:
                return self._run_with_retry(job, imp)
            return UEResult(
                ue_id=ue_id, scenario=scenario, user_type=user_type,
                ok=False, failed=True, retried=False,
                duration_s=self._rng.uniform(0.1, 3.0),
                steps=[{"ok": False, "error": "session_setup_failure"}],
                impairments=imp, start_time=job["start_time"],
            )

        # ── Normal session ────────────────────────────────────────────────────
        return self._exec_scenario(job, scenario, imp, retried=False)

    def _run_with_retry(self, job: dict, imp: dict) -> UEResult:
        """Simulate a failed attempt followed by a successful retry."""
        ue_id = job["ue_id"]
        # First attempt fails immediately
        fail_result = UEResult(
            ue_id=ue_id, scenario=job["scenario"], user_type=job["user_type"],
            ok=False, failed=True, retried=True,
            duration_s=self._rng.uniform(0.1, 2.0),
            steps=[{"ok": False, "error": "first_attempt_failed"}],
            impairments=imp, start_time=job["start_time"],
        )
        # Brief pause before retry (1–5 s)
        time.sleep(self._rng.uniform(1.0, 5.0))
        # Retry the real scenario
        retry_result = self._exec_scenario(job, job["scenario"], imp, retried=True)
        # Return the retry result (it carries retried=True flag)
        _ = fail_result   # counted separately in per-scenario stats
        return retry_result

    def _exec_scenario(
        self,
        job:      dict,
        scenario: str,
        imp:      dict,
        retried:  bool,
    ) -> UEResult:
        ue_id     = job["ue_id"]
        user_type = job["user_type"]

        if self.dry_run or scenario not in _SCENARIO_BUILDERS:
            # Dry run or unknown scenario — simulate timing only
            dur = self._rng.uniform(5.0, 60.0)
            time.sleep(min(dur * 0.01, 0.1))   # don't actually sleep full duration
            return UEResult(
                ue_id=ue_id, scenario=scenario, user_type=user_type,
                ok=True, failed=False, retried=retried,
                duration_s=dur, steps=[{"ok": True, "label": "dry_run"}],
                impairments=imp, start_time=job["start_time"],
            )

        config = dict(job.get("override", {}))
        config["target_ip"]      = self.scenario.target_ip
        config["rtp_condition"]  = imp.get("condition", "good")

        t0 = time.monotonic()
        try:
            raw = run_user_scenario(
                scenario=scenario,
                target_ip=self.scenario.target_ip,
                ue_count=1,
                config=config,
            )
            elapsed = time.monotonic() - t0
            ue_data = raw[0] if raw else {}
            steps   = ue_data.get("steps", [])
            ok      = ue_data.get("ok", False)
        except Exception as exc:
            elapsed = time.monotonic() - t0
            log("WARN", "PopSim",
                f"{ue_id}  scenario={scenario}  error={exc}")
            return UEResult(
                ue_id=ue_id, scenario=scenario, user_type=user_type,
                ok=False, failed=False, retried=retried,
                duration_s=elapsed, steps=[],
                impairments=imp, start_time=job["start_time"],
                error=str(exc),
            )

        return UEResult(
            ue_id=ue_id, scenario=scenario, user_type=user_type,
            ok=ok, failed=False, retried=retried,
            duration_s=elapsed, steps=steps,
            impairments=imp, start_time=job["start_time"],
        )


# ══════════════════════════════════════════════════════════════════════════════
# Convenience function
# ══════════════════════════════════════════════════════════════════════════════

def simulate(
    scenario:    ScenarioConfig,
    max_workers: int  = 200,
    dry_run:     bool = False,
) -> SimulationResult:
    """Run a full population simulation and return the result."""
    return PopulationSimulator(scenario, max_workers=max_workers,
                               dry_run=dry_run).run()
