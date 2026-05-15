"""
AI Scenario Planner
====================
Converts natural-language test descriptions into structured ScenarioConfig
objects, then drives a validation–feedback loop to improve quality.

Architecture
------------

  User NL description
       │
       ▼
  ScenarioPlanner.plan()
       │  ┌─ system prompt: schema + examples + available scenarios/profiles
       │  └─ user prompt:   the NL description
       │
       ▼
  AI provider (Claude / GPT / Ollama)
       │
       ▼
  JSON extraction + ScenarioConfig.from_dict()
       │
       ├── plan()          → ScenarioConfig
       │
       └── plan_and_validate()
                │
                ├─ run dry-run (10 UEs, 30 s) → SimulationResult
                ├─ check KPI thresholds
                ├─ if poor → build feedback prompt with scores
                │             → AI revises config
                │             → repeat up to max_iterations
                └─ return (ScenarioConfig, [iteration_logs])

Usage
-----
    from ai_engine.scenario_planner import ScenarioPlanner

    planner = ScenarioPlanner(provider="claude")   # or "chatgpt" / "ollama"

    # Simple: NL → config
    cfg = planner.plan(
        "Generate realistic 5G SA traffic for 1000 UEs with VoLTE, "
        "YouTube, gaming, and handovers."
    )
    print(cfg.to_json())

    # With validation feedback loop
    cfg, logs = planner.plan_and_validate(
        "1000 enterprise users: Teams calls, web browsing, API traffic",
        max_iterations=3,
    )
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from ai_engine.factory import get_ai
from engines.traffic_mix import ScenarioConfig, ImpairmentConfig, TrafficMixEntry
from engines.subscriber_profile import list_profiles as list_sub_profiles
from engines.user_behavior import SCENARIOS
from orchestrator.logger import log


# ══════════════════════════════════════════════════════════════════════════════
# Prompt templates
# ══════════════════════════════════════════════════════════════════════════════

_SYSTEM_PROMPT = """You are a network traffic test scenario designer for a 5G/4G traffic generator.
Your job is to convert natural-language test descriptions into valid JSON scenario configurations.

Output ONLY a valid JSON object. No markdown, no explanation, no code fences.

## ScenarioConfig JSON schema

{
  "name":        "<short_identifier>",
  "description": "<one-sentence description>",
  "network":     "<4g_lte|5g_nsa|5g_sa|wifi|fixed>",
  "ue_count":    <integer>,
  "duration_s":  <float, seconds>,
  "target_ip":   "<IP address, default 127.0.0.1>",
  "seed":        <null or integer>,
  "mobility":    "<stationary|pedestrian|urban_car|highway|urban_macro|variable>",
  "traffic_mix": [
    { "profile": "<scenario_name>", "weight": <float 0-1> },
    ...
  ],
  "impairments": {
    "packet_loss_pct":    <float, 0.0–5.0>,
    "jitter_ms":          <float, 0.0–100.0>,
    "handover_fail_pct":  <float, 0.0–10.0>,
    "failed_session_pct": <float, 0.0–0.20>,
    "retry_pct":          <float, 0.0–0.10>
  },
  "subscriber_mix": {
    "<subscriber_profile>": <fraction 0.0–1.0>,
    ...
  }
}

## Available traffic_mix profiles (scenario names)
{scenarios}

## Available subscriber_mix profiles
{sub_profiles}

## Pre-built preset references
mobile_operator_5g, residential_broadband, enterprise_wan, iot_massive,
gaming_esports, 5g_sa_peak_stress, volte_focus

## Rules
- traffic_mix weights are relative (they need not sum to 1.0)
- subscriber_mix values should sum to approximately 1.0
- Use "_failed" as a profile name to inject deliberate session failures
- For IoT: use high ue_count (100–10000), short duration_s (30–300)
- For VoLTE: use failed_session_pct=0.05, retry_pct=0.05
- For gaming: use stationary mobility, low jitter
- For 5G with handovers: set handover_fail_pct=1.0–2.0
- Match the subscriber_mix to the traffic_mix (e.g. if heavy video → heavy_video_mobile)
"""

_REVISION_PREFIX = """The previous scenario config produced poor validation results.
Revise it to fix the issues below, then output the corrected JSON only.

Issues found:
{issues}

Previous config:
{prev_json}

Description:
{description}
"""


# ══════════════════════════════════════════════════════════════════════════════
# Planner
# ══════════════════════════════════════════════════════════════════════════════

class ScenarioPlanner:
    """
    Converts natural-language descriptions into ScenarioConfig objects,
    optionally running a validation–feedback loop.

    Parameters
    ----------
    provider : "claude" | "chatgpt" | "ollama"
    """

    def __init__(self, provider: str = "claude"):
        self.provider_name = provider
        self._ai = None     # lazy init so import doesn't hard-fail if no API key

    @property
    def ai(self):
        if self._ai is None:
            self._ai = get_ai(self.provider_name)
        return self._ai

    # ── Main interface ────────────────────────────────────────────────────────

    def plan(self, description: str) -> ScenarioConfig:
        """
        Convert a natural-language description to a ScenarioConfig.

        Raises
        ------
        ValueError  if the AI response cannot be parsed as valid JSON.
        """
        prompt = self._plan_prompt(description)
        system = self._system_prompt()

        log("INFO", "ScenarioPlanner",
            f"Requesting scenario from {self.provider_name!r}: "
            f"{description[:80]!r}…")

        raw = self._generate(prompt, system=system, max_tokens=2048)
        cfg = self._parse_config(raw)

        log("INFO", "ScenarioPlanner",
            f"Parsed config: name={cfg.name!r}  ues={cfg.ue_count}"
            f"  scenarios={len(cfg.traffic_mix)}")
        return cfg

    def plan_and_validate(
        self,
        description:    str,
        max_iterations: int  = 3,
        smoke_ues:      int  = 10,
        smoke_duration: float = 30.0,
    ) -> Tuple[ScenarioConfig, List[dict]]:
        """
        Plan → dry-run smoke test → AI feedback loop.

        Returns (final_config, iteration_logs).
        Each log entry: {"iteration": n, "config": dict, "issues": list, "scores": dict}
        """
        logs: List[dict] = []
        cfg = self.plan(description)

        for iteration in range(1, max_iterations + 1):
            scores, issues = self._validate_config(cfg, smoke_ues, smoke_duration)

            log("INFO", "ScenarioPlanner",
                f"Iteration {iteration}: success={scores.get('success_rate_pct', 0):.1f}%"
                f"  issues={len(issues)}")

            logs.append({
                "iteration": iteration,
                "config":    cfg.to_dict(),
                "scores":    scores,
                "issues":    issues,
            })

            if not issues:
                log("INFO", "ScenarioPlanner", "Validation passed — done")
                break

            if iteration == max_iterations:
                log("WARN", "ScenarioPlanner",
                    f"Max iterations reached with {len(issues)} issues remaining")
                break

            # Ask AI to revise
            cfg = self._revise(cfg, issues, description)

        return cfg, logs

    def from_preset(self, preset_name: str, **overrides) -> ScenarioConfig:
        """Load a named preset and apply any keyword overrides."""
        from engines.traffic_mix import get_preset
        cfg = get_preset(preset_name)
        for k, v in overrides.items():
            if hasattr(cfg, k):
                setattr(cfg, k, v)
        return cfg

    # ── Prompt builders ───────────────────────────────────────────────────────

    def _system_prompt(self) -> str:
        scenarios    = "\n".join(f"  - {s}" for s in sorted(set(SCENARIOS)))
        sub_profiles = "\n".join(f"  - {p}" for p in list_sub_profiles())
        return _SYSTEM_PROMPT.format(
            scenarios=scenarios,
            sub_profiles=sub_profiles,
        )

    def _plan_prompt(self, description: str) -> str:
        return f"Design a traffic scenario for:\n\n{description}"

    def _revision_prompt(
        self,
        cfg:         ScenarioConfig,
        issues:      List[str],
        description: str,
    ) -> str:
        return _REVISION_PREFIX.format(
            issues="\n".join(f"  - {i}" for i in issues),
            prev_json=cfg.to_json(indent=2),
            description=description,
        )

    # ── AI call ───────────────────────────────────────────────────────────────

    def _generate(self, prompt: str, system: str = "",
                  max_tokens: int = 2048) -> str:
        # ClaudeProvider accepts system + max_tokens; others fall back to prompt-only
        try:
            return self.ai.generate(prompt, max_tokens=max_tokens, system=system)
        except TypeError:
            # Provider doesn't accept extra kwargs — fold system into prompt
            full = (f"[SYSTEM]\n{system}\n\n[USER]\n{prompt}"
                    if system else prompt)
            return self.ai.generate(full)

    # ── Config parsing ────────────────────────────────────────────────────────

    def _parse_config(self, raw: str) -> ScenarioConfig:
        """Extract and parse the first JSON object from the AI response."""
        text = raw.strip()

        # Strip markdown code fences if present
        text = re.sub(r"^```[a-z]*\n?", "", text, flags=re.MULTILINE)
        text = re.sub(r"```$", "", text, flags=re.MULTILINE)
        text = text.strip()

        # Find the outermost JSON object
        start = text.find("{")
        end   = text.rfind("}") + 1
        if start == -1 or end == 0:
            raise ValueError(
                f"No JSON object found in AI response:\n{raw[:300]}")

        try:
            d = json.loads(text[start:end])
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Invalid JSON in AI response: {exc}\n{text[start:start+200]}"
            )

        cfg = self._fill_defaults(d)
        return ScenarioConfig.from_dict(cfg)

    def _fill_defaults(self, d: dict) -> dict:
        """Apply sensible defaults to a partially-specified config dict."""
        d.setdefault("name",        "ai_generated")
        d.setdefault("description", "")
        d.setdefault("network",     "5g_sa")
        d.setdefault("ue_count",    100)
        d.setdefault("duration_s",  300)
        d.setdefault("target_ip",   "127.0.0.1")
        d.setdefault("seed",        None)
        d.setdefault("mobility",    "urban_macro")
        d.setdefault("subscriber_mix", {})

        if "impairments" not in d:
            d["impairments"] = {}
        imp = d["impairments"]
        imp.setdefault("packet_loss_pct",    0.0)
        imp.setdefault("jitter_ms",          0.0)
        imp.setdefault("handover_fail_pct",  0.0)
        imp.setdefault("failed_session_pct", 0.05)
        imp.setdefault("retry_pct",          0.03)

        if "traffic_mix" not in d or not d["traffic_mix"]:
            d["traffic_mix"] = [{"profile": "web_browse", "weight": 1.0}]

        # Normalise entries: ensure each has "profile" + "weight"
        valid_scenarios = set(SCENARIOS)
        valid_scenarios.update({"_failed", "_retry"})
        cleaned = []
        for e in d["traffic_mix"]:
            if isinstance(e, dict):
                profile = e.get("profile", "web_browse")
                weight  = float(e.get("weight", 1.0))
                if profile not in valid_scenarios:
                    # Try fuzzy match
                    profile = self._fuzzy_scenario(profile, valid_scenarios)
                cleaned.append({"profile": profile, "weight": weight})
        d["traffic_mix"] = cleaned or [{"profile": "web_browse", "weight": 1.0}]

        return d

    @staticmethod
    def _fuzzy_scenario(name: str, valid: set) -> str:
        """Map an unrecognised scenario name to the closest valid one."""
        name_lower = name.lower()
        # Exact substring match
        for v in valid:
            if name_lower in v or v in name_lower:
                return v
        # Keyword heuristics
        mapping = {
            "volte": "volte_call", "voice": "volte_call", "sip": "volte_call",
            "youtube": "youtube", "video": "youtube", "stream": "youtube",
            "netflix": "netflix",
            "whatsapp": "whatsapp_call", "wa": "whatsapp_call",
            "zoom": "zoom_call", "meet": "zoom_call",
            "teams": "teams_call",
            "web": "web_browse", "http": "web_browse", "browse": "web_browse",
            "iot": "iot_sensor", "sensor": "iot_sensor", "mqtt": "iot_sensor",
            "game": "gaming_fps", "gaming": "gaming_fps", "fps": "gaming_fps",
            "moba": "gaming_moba",
            "grpc": "grpc_api", "api": "grpc_api",
            "spotify": "spotify", "music": "spotify",
            "download": "file_download",
        }
        for kw, scenario in mapping.items():
            if kw in name_lower:
                return scenario
        log("WARN", "ScenarioPlanner",
            f"Could not map scenario '{name}' — defaulting to web_browse")
        return "web_browse"

    # ── Validation ────────────────────────────────────────────────────────────

    def _validate_config(
        self,
        cfg:          ScenarioConfig,
        smoke_ues:    int,
        smoke_dur:    float,
    ) -> Tuple[Dict[str, Any], List[str]]:
        """
        Run a quick dry-run smoke test and check config sanity.
        Returns (scores_dict, issues_list).
        """
        issues: List[str] = []

        # ── Static checks ─────────────────────────────────────────────────────
        if cfg.ue_count <= 0:
            issues.append("ue_count must be > 0")
        if cfg.duration_s < 10:
            issues.append("duration_s is very short (< 10s) — traffic may not stabilise")
        if not cfg.traffic_mix:
            issues.append("traffic_mix is empty — no scenarios will run")

        total_weight = sum(e.weight for e in cfg.traffic_mix)
        if total_weight <= 0:
            issues.append("traffic_mix weights sum to 0")

        # Check scenario names are valid
        valid = set(SCENARIOS) | {"_failed", "_retry"}
        for entry in cfg.traffic_mix:
            if entry.profile not in valid:
                issues.append(f"Unknown scenario '{entry.profile}' in traffic_mix")

        # Check subscriber_mix sums to ~1
        if cfg.subscriber_mix:
            sub_total = sum(cfg.subscriber_mix.values())
            if not (0.8 <= sub_total <= 1.2):
                issues.append(
                    f"subscriber_mix values sum to {sub_total:.2f} (should be ~1.0)")

        # ── Dry-run smoke test ────────────────────────────────────────────────
        scores: Dict[str, Any] = {}
        if not issues:
            try:
                from engines.population_simulator import PopulationSimulator
                smoke_cfg = ScenarioConfig.from_dict(cfg.to_dict())
                smoke_cfg.ue_count  = smoke_ues
                smoke_cfg.duration_s = smoke_dur
                smoke_cfg.seed = 42

                sim    = PopulationSimulator(smoke_cfg, max_workers=smoke_ues,
                                             dry_run=True)
                result = sim.run()
                scores = result.kpi

                if result.kpi.get("success_rate_pct", 100) < 50:
                    issues.append(
                        f"Smoke-test success rate is only "
                        f"{result.kpi['success_rate_pct']:.1f}% (expected ≥ 50%)"
                    )
            except Exception as exc:
                issues.append(f"Dry-run failed: {exc}")

        return scores, issues

    # ── Revision ─────────────────────────────────────────────────────────────

    def _revise(
        self,
        cfg:         ScenarioConfig,
        issues:      List[str],
        description: str,
    ) -> ScenarioConfig:
        """Ask the AI to fix the listed issues and return a revised config."""
        prompt = self._revision_prompt(cfg, issues, description)
        system = self._system_prompt()
        raw    = self._generate(prompt, system=system, max_tokens=2048)
        try:
            revised = self._parse_config(raw)
            log("INFO", "ScenarioPlanner",
                f"Revised config: name={revised.name!r}  ues={revised.ue_count}")
            return revised
        except ValueError as exc:
            log("WARN", "ScenarioPlanner", f"Could not parse revision: {exc}")
            return cfg  # keep previous config


# ══════════════════════════════════════════════════════════════════════════════
# Convenience function
# ══════════════════════════════════════════════════════════════════════════════

def plan_scenario(
    description: str,
    provider:    str = "claude",
    validate:    bool = False,
    **preset_overrides,
) -> ScenarioConfig:
    """
    One-liner wrapper around ScenarioPlanner.

        cfg = plan_scenario(
            "1000 5G users: VoLTE, YouTube, gaming, handovers",
            provider="claude",
        )
    """
    planner = ScenarioPlanner(provider=provider)
    if validate:
        cfg, _ = planner.plan_and_validate(description)
    else:
        cfg = planner.plan(description)
    for k, v in preset_overrides.items():
        if hasattr(cfg, k):
            setattr(cfg, k, v)
    return cfg
