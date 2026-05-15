"""
Unified Realism Validation Runner
==================================

Orchestrates all three deep-validation layers and produces a single
combined RealismReport:

  Layer 1 - WiresharkValidator  : per-protocol tshark field extraction
              TCP reassembly, SIP completeness, RTP jitter, HTTP/DNS/TLS/QUIC
  Layer 2 - ZeekValidator       : Zeek offline analysis (conn/http/dns/ssl logs)
              flow success rate, service detection, JA3 fingerprints, anomalies
  Layer 3 - StatsCompare        : statistical realism vs reference baselines
              KS test, Wasserstein distance, Z-scores on pkt-size / IAT / proto-mix

Usage
-----
    from engines.validation.realism_validator import RealismValidator

    rv  = RealismValidator()
    rpt = rv.validate("capture.pcap", reference="auto")
    print(rpt.summary())
    rpt.save_json("realism.json")

CLI
---
    python -m engines.validation.realism_validator --pcap capture.pcap
    python -m engines.validation.realism_validator --pcap capture.pcap --reference voip_opus
    python -m engines.validation.realism_validator --self-test
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# ── Dataclasses ───────────────────────────────────────────────────────────────

@dataclass
class LayerResult:
    """Result from one validation layer."""
    name:        str
    available:   bool
    passed:      int   = 0
    total:       int   = 0
    score:       float = 0.0   # 0.0 - 1.0
    summary:     str   = ""
    checks:      List[dict] = field(default_factory=list)
    error:       str   = ""

    @property
    def pass_rate(self) -> float:
        return self.passed / self.total if self.total else 0.0


@dataclass
class RealismReport:
    """
    Combined output of all three validation layers.

    overall_score : weighted average of layer scores (0.0 - 1.0)
    overall_pass  : True if overall_score >= pass_threshold (default 0.60)
    """
    pcap_path:      str   = ""
    reference:      str   = ""
    generated_at:   str   = ""
    layers:         List[LayerResult] = field(default_factory=list)
    overall_score:  float = 0.0
    overall_pass:   bool  = False
    pass_threshold: float = 0.60
    notes:          List[str] = field(default_factory=list)

    # ── Summary text ──────────────────────────────────────────────────────────

    def summary(self) -> str:
        verdict = "PASS" if self.overall_pass else "FAIL"
        lines = [
            "",
            "=" * 72,
            " Realism Validation Report  [%s]  score=%.2f" % (verdict,
                                                               self.overall_score),
            "=" * 72,
            "  File      : %s" % os.path.basename(self.pcap_path),
            "  Reference : %s" % self.reference,
            "  Generated : %s" % self.generated_at,
            "-" * 72,
        ]
        for lr in self.layers:
            if not lr.available:
                status = "[SKIP]"
                detail = lr.error or "tool not installed"
            elif lr.total == 0:
                status = "[SKIP]"
                detail = "no checks ran"
            else:
                ok = lr.pass_rate >= 0.5
                status = "[PASS]" if ok else "[FAIL]"
                detail = "%d/%d checks  score=%.2f" % (lr.passed, lr.total,
                                                        lr.score)
            lines.append("  %-20s %-8s  %s" % (lr.name, status, detail))
            if lr.summary:
                for sub in lr.summary.splitlines()[:6]:
                    lines.append("    " + sub)

        lines.append("-" * 72)
        lines.append("  OVERALL: %s  (threshold %.0f%%)" % (
            verdict, self.pass_threshold * 100))
        if self.notes:
            lines.append("")
            for n in self.notes[:8]:
                lines.append("  " + n)
        lines.append("=" * 72)
        return "\n".join(lines)

    # ── Serialisation ─────────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "overall_pass":    self.overall_pass,
            "overall_score":   round(self.overall_score, 4),
            "pass_threshold":  self.pass_threshold,
            "pcap_path":       self.pcap_path,
            "reference":       self.reference,
            "generated_at":    self.generated_at,
            "layers": [
                {
                    "name":      lr.name,
                    "available": lr.available,
                    "passed":    lr.passed,
                    "total":     lr.total,
                    "score":     round(lr.score, 4),
                    "summary":   lr.summary,
                    "checks":    lr.checks,
                    "error":     lr.error,
                }
                for lr in self.layers
            ],
            "notes": self.notes,
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
        print("[RealismValidator] Report saved: %s" % path)


# ── RealismValidator ──────────────────────────────────────────────────────────

class RealismValidator:
    """
    Orchestrates WiresharkValidator + ZeekValidator + StatsCompare.

    Parameters
    ----------
    run_wireshark : run deep tshark protocol checks (default True)
    run_zeek      : run Zeek offline analysis (default True, gracefully skips)
    run_stats     : run statistical comparison (default True)
    pass_threshold: overall_score >= this => overall_pass (default 0.60)
    weights       : (wireshark_weight, zeek_weight, stats_weight) — must sum to 1
    """

    _DEFAULT_WEIGHTS = (0.45, 0.30, 0.25)

    def __init__(self,
                 run_wireshark:  bool         = True,
                 run_zeek:       bool         = True,
                 run_stats:      bool         = True,
                 pass_threshold: float        = 0.60,
                 weights:        tuple        = _DEFAULT_WEIGHTS) -> None:
        self.run_wireshark  = run_wireshark
        self.run_zeek       = run_zeek
        self.run_stats      = run_stats
        self.pass_threshold = pass_threshold
        self.weights        = weights

    # ── Main entry point ──────────────────────────────────────────────────────

    def validate(self,
                 pcap_path: str,
                 reference: str = "auto") -> RealismReport:
        """
        Run all enabled validation layers against pcap_path.

        Parameters
        ----------
        pcap_path : path to the .pcap / .pcapng file
        reference : baseline name for StatsCompare ("auto" = nearest match)

        Returns
        -------
        RealismReport
        """
        report = RealismReport(
            pcap_path      = pcap_path,
            reference      = reference,
            generated_at   = time.strftime("%Y-%m-%dT%H:%M:%S"),
            pass_threshold = self.pass_threshold,
        )

        if not os.path.isfile(pcap_path):
            report.notes.append("ERROR: PCAP file not found: %s" % pcap_path)
            return report

        layers: List[LayerResult] = []

        # ── Layer 1: WiresharkValidator ───────────────────────────────────────
        if self.run_wireshark:
            layers.append(self._run_wireshark(pcap_path))

        # ── Layer 2: ZeekValidator ────────────────────────────────────────────
        if self.run_zeek:
            layers.append(self._run_zeek(pcap_path))

        # ── Layer 3: StatsCompare ─────────────────────────────────────────────
        if self.run_stats:
            lr = self._run_stats(pcap_path, reference)
            layers.append(lr)
            # Update reference with auto-detected value
            if reference == "auto" and lr.checks:
                for c in lr.checks:
                    if c.get("name") == "closest_baseline":
                        report.reference = c.get("value", "auto")

        report.layers = layers

        # ── Weighted overall score ────────────────────────────────────────────
        active = [(lr, w) for lr, w in zip(layers, self.weights) if lr.available and lr.total > 0]
        if active:
            total_w = sum(w for _, w in active)
            report.overall_score = sum(lr.score * w for lr, w in active) / total_w
        else:
            report.overall_score = 0.0

        report.overall_pass = report.overall_score >= self.pass_threshold

        # ── Collect important notes ───────────────────────────────────────────
        for lr in layers:
            if lr.error:
                report.notes.append("[%s] %s" % (lr.name, lr.error))

        return report

    # ── Layer runners ─────────────────────────────────────────────────────────

    def _run_wireshark(self, pcap_path: str) -> LayerResult:
        lr = LayerResult(name="WiresharkValidator", available=False)
        try:
            from engines.validation.wireshark_validator import (
                WiresharkValidator, tshark_available
            )
            if not tshark_available():
                lr.error = "tshark not found (install Wireshark)"
                return lr

            lr.available = True
            v   = WiresharkValidator()
            rpt = v.validate(pcap_path)

            # Flatten ProtocolCheck list into layer result
            all_checks = []
            passed = 0
            score_sum = 0.0
            for pc in rpt.checks:
                all_checks.append({
                    "name":     "%s/%s" % (pc.protocol, pc.check),
                    "passed":   pc.passed,
                    "score":    round(pc.score, 4),
                    "detail":   pc.detail,
                    "metrics":  pc.metrics,
                })
                if pc.passed:
                    passed += 1
                score_sum += pc.score

            lr.passed  = passed
            lr.total   = len(rpt.checks)
            lr.score   = (score_sum / lr.total) if lr.total else 0.0
            lr.checks  = all_checks
            lr.summary = rpt.summary() if hasattr(rpt, "summary") else ""

        except Exception as exc:
            lr.available = False
            lr.error = "WiresharkValidator error: %s" % exc

        return lr

    def _run_zeek(self, pcap_path: str) -> LayerResult:
        lr = LayerResult(name="ZeekValidator", available=False)
        try:
            from engines.validation.zeek_validator import ZeekValidator

            v   = ZeekValidator()
            rpt = v.validate(pcap_path)

            lr.available = rpt.available
            if not rpt.available:
                lr.error = rpt.error or "Zeek not installed"
                return lr

            passed = 0
            score_sum = 0.0
            all_checks = []
            for chk in rpt.checks:
                all_checks.append({
                    "name":    chk.get("name", ""),
                    "passed":  chk.get("passed", False),
                    "score":   round(chk.get("score", 0.0), 4),
                    "detail":  chk.get("detail", ""),
                    "metrics": chk.get("metrics", {}),
                })
                if chk.get("passed"):
                    passed += 1
                score_sum += chk.get("score", 0.0)

            lr.passed  = passed
            lr.total   = len(rpt.checks)
            lr.score   = (score_sum / lr.total) if lr.total else 0.0
            lr.checks  = all_checks
            lr.summary = rpt.summary() if hasattr(rpt, "summary") else ""

        except Exception as exc:
            lr.available = False
            lr.error = "ZeekValidator error: %s" % exc

        return lr

    def _run_stats(self, pcap_path: str, reference: str) -> LayerResult:
        lr = LayerResult(name="StatsCompare", available=True)
        try:
            from engines.validation.stats_compare import StatsCompare

            sc  = StatsCompare()
            rpt = sc.compare(pcap_path, reference=reference)

            passed     = 0
            score_sum  = 0.0
            all_checks = []

            # Record detected baseline
            all_checks.append({
                "name":  "closest_baseline",
                "value": rpt.reference_name,
            })

            for mc in rpt.comparisons:
                passed_flag = mc.passed
                # score: 1.0 if passed, else partial based on z_score proximity
                score = 1.0 if passed_flag else max(0.0, 1.0 - mc.z_score / 5.0)
                all_checks.append({
                    "name":      mc.name,
                    "passed":    passed_flag,
                    "score":     round(score, 4),
                    "generated": mc.generated,
                    "reference": mc.reference,
                    "z_score":   round(mc.z_score, 4),
                    "ks_stat":   round(mc.ks_stat, 4),
                    "detail":    mc.detail,
                })
                if passed_flag:
                    passed += 1
                score_sum += score

            n = len(rpt.comparisons)
            lr.passed  = passed
            lr.total   = n
            lr.score   = (score_sum / n) if n else 0.0
            lr.checks  = all_checks
            lr.summary = rpt.summary() if hasattr(rpt, "summary") else ""

        except Exception as exc:
            lr.available = False
            lr.error = "StatsCompare error: %s" % exc

        return lr


# ── Convenience function ──────────────────────────────────────────────────────

def validate_realism(pcap_path: str,
                     reference:  str  = "auto",
                     **kwargs) -> RealismReport:
    """
    One-call convenience wrapper.

        from engines.validation.realism_validator import validate_realism

        rpt = validate_realism("capture.pcap", reference="voip_opus")
        print(rpt.summary())
    """
    rv = RealismValidator(**kwargs)
    return rv.validate(pcap_path, reference=reference)


# ── CLI ───────────────────────────────────────────────────────────────────────

def _main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Unified Realism Validator\n\n"
            "Runs WiresharkValidator + ZeekValidator + StatsCompare against\n"
            "a PCAP and produces a combined realism score.\n\n"
            "Examples:\n"
            "  python -m engines.validation.realism_validator --pcap capture.pcap\n"
            "  python -m engines.validation.realism_validator --pcap capture.pcap "
            "--reference voip_opus\n"
            "  python -m engines.validation.realism_validator --self-test\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--pcap",        default="",
                        help="PCAP file to validate")
    parser.add_argument("--reference",   default="auto",
                        help="Reference baseline (auto / voip_g711 / web_browse / "
                             "video_stream / ...)")
    parser.add_argument("--report",      default="",
                        help="Save JSON report to this path")
    parser.add_argument("--threshold",   type=float, default=0.60,
                        help="Pass threshold 0.0-1.0 (default 0.60)")
    parser.add_argument("--no-wireshark",action="store_true",
                        help="Skip WiresharkValidator layer")
    parser.add_argument("--no-zeek",     action="store_true",
                        help="Skip ZeekValidator layer")
    parser.add_argument("--no-stats",    action="store_true",
                        help="Skip StatsCompare layer")
    parser.add_argument("--self-test",   action="store_true",
                        help="Run against pipeline self-test PCAP")
    args = parser.parse_args()

    if args.self_test:
        # Generate a synthetic PCAP via the pipeline self-test, then validate it
        print("[RealismValidator] Generating self-test PCAP...")
        from engines.validation.pipeline import run_self_test
        val_report = run_self_test(output_dir="validation_runs")
        pcap_path  = val_report.pcap_path
        if not pcap_path or not os.path.isfile(pcap_path):
            print("ERROR: self-test PCAP not found.")
            sys.exit(1)
        print("[RealismValidator] Self-test PCAP: %s" % pcap_path)
    elif args.pcap:
        pcap_path = args.pcap
    else:
        parser.print_help()
        sys.exit(1)

    rv  = RealismValidator(
        run_wireshark  = not args.no_wireshark,
        run_zeek       = not args.no_zeek,
        run_stats      = not args.no_stats,
        pass_threshold = args.threshold,
    )
    rpt = rv.validate(pcap_path, reference=args.reference)
    print(rpt.summary())

    if args.report:
        rpt.save_json(args.report)

    sys.exit(0 if rpt.overall_pass else 1)


if __name__ == "__main__":
    _main()
