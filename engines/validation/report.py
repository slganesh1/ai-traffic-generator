"""
Validation Report — aggregates tshark and Suricata results into a single
structured report with a clear pass/fail verdict per check category.

Check categories
----------------
  PROTOCOL_CORRECTNESS  All frames decoded without errors
  CHECKSUM_VALIDITY     IP/TCP/UDP checksums all valid
  REASSEMBLY            TCP streams fully reassembled, no lost segments
  IDS_CLEAN             No high-severity IDS alerts
  PROTOCOL_ANOMALY      No protocol anomaly events
  FRAME_COUNT           At least one packet captured
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ── Check result ──────────────────────────────────────────────────────────────

class CheckStatus(Enum):
    PASS    = "PASS"
    FAIL    = "FAIL"
    SKIP    = "SKIP"    # tool not available
    ERROR   = "ERROR"   # tool crashed


@dataclass
class CheckResult:
    name:     str
    status:   CheckStatus
    detail:   str         = ""
    value:    Any         = None    # numeric value where applicable


# ── ValidationReport ──────────────────────────────────────────────────────────

@dataclass
class ValidationReport:
    """
    Full PCAP validation report.

    Fields
    ------
    pcap_path      : the PCAP file that was analysed
    protocol       : traffic protocol that generated the capture
    generated_at   : ISO timestamp
    checks         : ordered list of CheckResult objects
    tshark_raw     : raw TsharkResult.to_dict() (if run)
    suricata_raw   : raw SuricataResult.to_dict() (if run)
    realism_report : RealismReport from the deep-validation layer (if run)
    overall_pass   : True only if all non-SKIP checks are PASS
    """
    pcap_path:       str              = ""
    protocol:        str              = ""
    generated_at:    str              = ""
    checks:          List[CheckResult]= field(default_factory=list)
    tshark_raw:      Dict             = field(default_factory=dict)
    suricata_raw:    Dict             = field(default_factory=dict)
    realism_report:  Any              = None   # RealismReport | None
    overall_pass:    bool             = False
    total_packets:   int              = 0
    duration_s:      float            = 0.0
    notes:           List[str]        = field(default_factory=list)

    # ── Build from analyzer results ───────────────────────────────────────────

    @classmethod
    def build(cls,
              pcap_path:      str,
              protocol:       str,
              tshark_result   = None,
              suricata_result = None,
              realism_report  = None,
              packet_count:   int   = 0,
              duration_s:     float = 0.0,
              ) -> "ValidationReport":

        report = cls(
            pcap_path     = pcap_path,
            protocol      = protocol,
            generated_at  = time.strftime("%Y-%m-%dT%H:%M:%S"),
            total_packets = packet_count,
            duration_s    = round(duration_s, 3),
            realism_report= realism_report,
        )

        # ── tshark checks ──────────────────────────────────────────────────────
        if tshark_result is None:
            report.checks.append(CheckResult(
                name   = "FRAME_COUNT",
                status = CheckStatus.SKIP,
                detail = "tshark not available",
            ))
        elif tshark_result.error and not tshark_result.total_frames:
            for name in ("FRAME_COUNT", "PROTOCOL_CORRECTNESS",
                         "CHECKSUM_VALIDITY", "REASSEMBLY"):
                report.checks.append(CheckResult(
                    name   = name,
                    status = CheckStatus.ERROR,
                    detail = tshark_result.error,
                ))
        else:
            tr = tshark_result
            report.tshark_raw = tr.to_dict()
            if tr.total_frames > packet_count:
                packet_count = tr.total_frames
            report.total_packets = packet_count

            # FRAME_COUNT
            report.checks.append(CheckResult(
                name   = "FRAME_COUNT",
                status = CheckStatus.PASS if tr.total_frames > 0 else CheckStatus.FAIL,
                detail = "%d frames  %d bytes" % (tr.total_frames, tr.total_bytes),
                value  = tr.total_frames,
            ))

            # PROTOCOL_CORRECTNESS
            mal = tr.malformed_packets + tr.decode_errors
            report.checks.append(CheckResult(
                name   = "PROTOCOL_CORRECTNESS",
                status = CheckStatus.PASS if tr.protocols_ok else CheckStatus.FAIL,
                detail = ("OK — %s detected" % ", ".join(tr.detected_protocols[:5]))
                          if tr.protocols_ok
                          else "%d malformed  %d decode errors" % (
                              tr.malformed_packets, tr.decode_errors),
                value  = mal,
            ))

            # CHECKSUM_VALIDITY
            total_csum_err = (tr.ip_checksum_errors +
                              tr.tcp_checksum_errors +
                              tr.udp_checksum_errors)
            report.checks.append(CheckResult(
                name   = "CHECKSUM_VALIDITY",
                status = CheckStatus.PASS if tr.checksum_ok else CheckStatus.FAIL,
                detail = ("all checksums valid"
                          if tr.checksum_ok
                          else "IP:%d  TCP:%d  UDP:%d errors" % (
                              tr.ip_checksum_errors,
                              tr.tcp_checksum_errors,
                              tr.udp_checksum_errors)),
                value  = total_csum_err,
            ))

            # TCP REASSEMBLY
            report.checks.append(CheckResult(
                name   = "REASSEMBLY",
                status = CheckStatus.PASS if tr.reassembly_ok else CheckStatus.FAIL,
                detail = ("%d TCP streams  %d retransmissions  "
                          "%d OOO  %d lost" % (
                              tr.tcp_streams,
                              tr.tcp_retransmissions,
                              tr.tcp_out_of_order,
                              tr.tcp_lost_segments)),
                value  = tr.tcp_retransmissions + tr.tcp_lost_segments,
            ))

            # Expert info as notes
            for e in tr.expert_errors[:5]:
                report.notes.append("[tshark ERROR] %s" % e.message)
            for w in tr.expert_warnings[:5]:
                report.notes.append("[tshark WARN]  %s" % w.message)

        # ── Suricata checks ────────────────────────────────────────────────────
        if suricata_result is None:
            for name in ("IDS_CLEAN", "PROTOCOL_ANOMALY"):
                report.checks.append(CheckResult(
                    name   = name,
                    status = CheckStatus.SKIP,
                    detail = "suricata not available",
                ))
        elif suricata_result.error and not suricata_result.total_alerts:
            for name in ("IDS_CLEAN", "PROTOCOL_ANOMALY"):
                report.checks.append(CheckResult(
                    name   = name,
                    status = CheckStatus.ERROR if "not found" not in suricata_result.error
                             else CheckStatus.SKIP,
                    detail = suricata_result.error,
                ))
        else:
            sr = suricata_result
            report.suricata_raw = sr.to_dict()

            # IDS_CLEAN
            report.checks.append(CheckResult(
                name   = "IDS_CLEAN",
                status = CheckStatus.PASS if sr.high_severity_alerts == 0
                         else CheckStatus.FAIL,
                detail = ("no high-severity alerts  (%d total alerts)" % sr.total_alerts
                          if sr.high_severity_alerts == 0
                          else "%d high-sev alerts  %d total" % (
                              sr.high_severity_alerts, sr.total_alerts)),
                value  = sr.high_severity_alerts,
            ))

            # PROTOCOL_ANOMALY
            report.checks.append(CheckResult(
                name   = "PROTOCOL_ANOMALY",
                status = CheckStatus.PASS if sr.protocol_anomaly_alerts == 0
                         else CheckStatus.FAIL,
                detail = ("no protocol anomalies  (%d flows detected)" % sr.total_flows
                          if sr.protocol_anomaly_alerts == 0
                          else "%d protocol anomaly alerts" % sr.protocol_anomaly_alerts),
                value  = sr.protocol_anomaly_alerts,
            ))

            for a in sr.alerts[:3]:
                report.notes.append("[suricata] S%d %s" % (a.severity, a.signature))

        # ── Realism checks ─────────────────────────────────────────────────────
        if realism_report is not None:
            if realism_report.overall_pass:
                report.checks.append(CheckResult(
                    name   = "REALISM",
                    status = CheckStatus.PASS,
                    detail = "score=%.2f  ref=%s  layers=%d" % (
                        realism_report.overall_score,
                        realism_report.reference,
                        len([lr for lr in realism_report.layers if lr.available]),
                    ),
                    value  = round(realism_report.overall_score, 4),
                ))
            else:
                report.checks.append(CheckResult(
                    name   = "REALISM",
                    status = CheckStatus.FAIL,
                    detail = "score=%.2f < threshold=%.2f  ref=%s" % (
                        realism_report.overall_score,
                        realism_report.pass_threshold,
                        realism_report.reference,
                    ),
                    value  = round(realism_report.overall_score, 4),
                ))
            # Surface per-layer details as notes
            for lr in realism_report.layers:
                if lr.available and lr.total > 0:
                    report.notes.append(
                        "[realism:%s] %d/%d checks  score=%.2f" % (
                            lr.name, lr.passed, lr.total, lr.score)
                    )

        # ── Overall verdict ────────────────────────────────────────────────────
        non_skip = [c for c in report.checks
                    if c.status not in (CheckStatus.SKIP, CheckStatus.ERROR)]
        report.overall_pass = bool(non_skip) and all(
            c.status == CheckStatus.PASS for c in non_skip
        )
        return report

    # ── Formatting ────────────────────────────────────────────────────────────

    def ascii_table(self) -> str:
        verdict = "PASS" if self.overall_pass else "FAIL"
        lines = [
            "",
            "=" * 70,
            " PCAP Validation Report  [%s]" % verdict,
            "=" * 70,
            "  File     : %s" % os.path.basename(self.pcap_path),
            "  Protocol : %s" % self.protocol,
            "  Packets  : %d" % self.total_packets,
            "  Duration : %.3fs" % self.duration_s,
            "  Generated: %s" % self.generated_at,
            "-" * 70,
            "  %-26s %-8s  %s" % ("CHECK", "STATUS", "DETAIL"),
            "-" * 70,
        ]
        for c in self.checks:
            sym = {"PASS": "[PASS]", "FAIL": "[FAIL]",
                   "SKIP": "[SKIP]", "ERROR": "[ERR ]"}.get(c.status.value, "[ ?? ]")
            lines.append("  %-26s %-8s  %s" % (c.name, sym, c.detail))
        lines.append("-" * 70)
        lines.append("  OVERALL: %s" % verdict)
        if self.notes:
            lines.append("")
            lines.append("  Notes:")
            for n in self.notes[:10]:
                lines.append("    " + n)
        lines.append("=" * 70)
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "overall_pass":   self.overall_pass,
            "pcap_path":      self.pcap_path,
            "protocol":       self.protocol,
            "generated_at":   self.generated_at,
            "total_packets":  self.total_packets,
            "duration_s":     self.duration_s,
            "checks": [
                {
                    "name":   c.name,
                    "status": c.status.value,
                    "detail": c.detail,
                    "value":  c.value,
                }
                for c in self.checks
            ],
            "notes":          self.notes,
            "tshark":         self.tshark_raw,
            "suricata":       self.suricata_raw,
            "realism":        self.realism_report.to_dict()
                              if self.realism_report is not None else None,
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
