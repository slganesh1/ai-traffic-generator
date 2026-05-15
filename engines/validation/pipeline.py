"""
PCAP Validation Pipeline

Orchestrates the full quality-testing flow:
  1. Generate traffic via stateful_engine (with PCAP capture)
  2. Save captured packets as a valid .pcap file
  3. Run tshark analysis  (protocol correctness, checksums, reassembly)
  4. Run Suricata analysis (IDS alerts, protocol anomalies)
  5. Produce a ValidationReport with per-check pass/fail verdicts

Usage
-----
    from engines.validation.pipeline import ValidationPipeline

    pipeline = ValidationPipeline(output_dir="validation_runs/")
    report   = pipeline.run({
        "protocol":  "http",
        "target_ip": "93.184.216.34",
        "port":      80,
        "num_ues":   3,
    })
    print(report.ascii_table())
    report.save_json("report.json")

CLI
---
    python -m engines.validation.pipeline \\
        --protocol http --target-ip 127.0.0.1 --port 8080 \\
        --num-ues 5 --output-dir ./runs

    python -m engines.validation.pipeline \\
        --pcap existing_capture.pcap          # skip generation, just analyse
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional

from orchestrator.logger import log
from engines.validation.pcap_writer    import PCAPCaptureSession
from engines.validation.tshark_analyzer import TsharkAnalyzer, tshark_available
from engines.validation.suricata_analyzer import SuricataAnalyzer, suricata_available
from engines.validation.report          import ValidationReport
from engines.validation.realism_validator import RealismValidator, RealismReport


# ── Helpers ───────────────────────────────────────────────────────────────────

def _banner(msg: str) -> None:
    log("INFO", "ValidationPipeline", msg)
    print("[Pipeline] " + msg)


# ── ValidationPipeline ────────────────────────────────────────────────────────

class ValidationPipeline:
    """
    End-to-end PCAP generation + validation.

    Parameters
    ----------
    output_dir     : directory for PCAP and report files (created if missing)
    src_ip         : source IP for synthesised frames (default 192.168.1.100)
    run_tshark     : enable tshark analysis (default True)
    run_suricata   : enable Suricata analysis (default True if available)
    tshark_path    : explicit tshark binary (auto-detected if None)
    suricata_path  : explicit suricata binary (auto-detected if None)
    keep_pcap      : keep PCAP file after analysis (default True)
    """

    def __init__(self,
                 output_dir:     str          = ".",
                 src_ip:         str          = "192.168.1.100",
                 run_tshark:     bool         = True,
                 run_suricata:   bool         = True,
                 run_realism:    bool         = True,
                 tshark_path:    Optional[str]= None,
                 suricata_path:  Optional[str]= None,
                 keep_pcap:      bool         = True,
                 realism_reference: str       = "auto",
                 realism_threshold: float     = 0.60) -> None:
        self.output_dir         = output_dir
        self.src_ip             = src_ip
        self.run_tshark         = run_tshark
        self.run_suricata       = run_suricata
        self.run_realism        = run_realism
        self._tshark_path       = tshark_path
        self._suricata_path     = suricata_path
        self.keep_pcap          = keep_pcap
        self.realism_reference  = realism_reference
        self.realism_threshold  = realism_threshold

        os.makedirs(output_dir, exist_ok=True)

    # ── Main entry points ──────────────────────────────────────────────────────

    def run(self, config: dict, pcap_name: str = "") -> ValidationReport:
        """
        Full pipeline: generate traffic -> write PCAP -> analyse.

        Parameters
        ----------
        config    : stateful_engine config dict (same as run_stateful())
        pcap_name : output PCAP filename (auto-generated if empty)

        Returns
        -------
        ValidationReport with per-check pass/fail
        """
        protocol = config.get("protocol", "unknown").upper()
        if not pcap_name:
            ts       = time.strftime("%Y%m%d_%H%M%S")
            pcap_name= "%s_%s.pcap" % (protocol.lower(), ts)
        pcap_path = os.path.join(self.output_dir, pcap_name)

        # ── Step 1: Generate traffic + capture to PCAP ─────────────────────────
        _banner("Step 1/3  Generating %s traffic -> %s" % (protocol, pcap_path))
        t0 = time.monotonic()
        packet_count = self._generate_and_capture(config, pcap_path)
        gen_duration = time.monotonic() - t0
        _banner("  Captured %d packets in %.2fs" % (packet_count, gen_duration))

        return self.analyse(pcap_path, protocol=protocol,
                            packet_count=packet_count,
                            gen_duration_s=gen_duration)

    def analyse(self,
                pcap_path:      str,
                protocol:       str   = "",
                packet_count:   int   = 0,
                gen_duration_s: float = 0.0) -> ValidationReport:
        """
        Analyse an existing PCAP file (skip traffic generation).

        Parameters
        ----------
        pcap_path      : path to the .pcap file to analyse
        protocol       : label for the report (e.g. "HTTP")
        packet_count   : number of packets (from writer, may be 0 if unknown)
        gen_duration_s : how long generation took (0 if not generated here)
        """
        tshark_result   = None
        suricata_result = None
        realism_report  = None

        # ── Step 2: tshark analysis ────────────────────────────────────────────
        if self.run_tshark:
            ts_analyzer = TsharkAnalyzer(tshark_path=self._tshark_path)
            if ts_analyzer.available():
                _banner("Step 2/3  Running tshark analysis...")
                t0 = time.monotonic()
                tshark_result = ts_analyzer.analyze(pcap_path)
                elapsed = time.monotonic() - t0
                status  = "PASS" if tshark_result.all_pass() else "FAIL"
                _banner("  tshark [%s] in %.2fs  "
                        "frames=%d  csum_err=%d  malformed=%d  "
                        "tcp_streams=%d" % (
                    status, elapsed,
                    tshark_result.total_frames,
                    tshark_result.ip_checksum_errors +
                    tshark_result.tcp_checksum_errors +
                    tshark_result.udp_checksum_errors,
                    tshark_result.malformed_packets,
                    tshark_result.tcp_streams,
                ))
            else:
                _banner("Step 2/3  tshark not found - skipping (install Wireshark)")

        # ── Step 3: Suricata analysis (or PyAnalyzer fallback) ────────────────
        if self.run_suricata:
            sur_analyzer = SuricataAnalyzer(suricata_path=self._suricata_path)
            if sur_analyzer.available():
                _banner("Step 3/3  Running Suricata analysis...")
                t0 = time.monotonic()
                suricata_result = sur_analyzer.analyze(pcap_path)
                elapsed = time.monotonic() - t0
                status  = "PASS" if suricata_result.all_pass() else "FAIL"
                _banner("  Suricata [%s] in %.2fs  "
                        "alerts=%d  high_sev=%d  anomalies=%d  "
                        "flows=%d  protos=%s" % (
                    status, elapsed,
                    suricata_result.total_alerts,
                    suricata_result.high_severity_alerts,
                    suricata_result.protocol_anomaly_alerts,
                    suricata_result.total_flows,
                    ",".join(sorted(suricata_result.detected_protocols)[:4]),
                ))
            else:
                _banner("Step 3/3  Suricata not found - using PyAnalyzer (pure-Python fallback)")
                from engines.validation.py_analyzer import PyAnalyzer
                py_analyzer = PyAnalyzer()
                t0 = time.monotonic()
                suricata_result = py_analyzer.analyze(pcap_path)
                elapsed = time.monotonic() - t0
                status  = "PASS" if suricata_result.all_pass() else "FAIL"
                _banner("  PyAnalyzer [%s] in %.2fs  "
                        "alerts=%d  high_sev=%d  anomalies=%d  "
                        "flows=%d  protos=%s" % (
                    status, elapsed,
                    suricata_result.total_alerts,
                    suricata_result.high_severity_alerts,
                    suricata_result.protocol_anomaly_alerts,
                    suricata_result.total_flows,
                    ",".join(sorted(suricata_result.detected_protocols)[:4]),
                ))

        # ── Step 4: Realism validation (Wireshark deep + Zeek + StatsCompare) ──
        if self.run_realism:
            _banner("Step 4/4  Running realism validation (Wireshark deep + Zeek + Stats)...")
            t0 = time.monotonic()
            try:
                rv = RealismValidator(pass_threshold=self.realism_threshold)
                realism_report = rv.validate(pcap_path,
                                             reference=self.realism_reference)
                elapsed = time.monotonic() - t0
                status  = "PASS" if realism_report.overall_pass else "FAIL"
                _banner("  Realism [%s] in %.2fs  score=%.2f  ref=%s  "
                        "layers=%d" % (
                    status, elapsed,
                    realism_report.overall_score,
                    realism_report.reference,
                    len([lr for lr in realism_report.layers if lr.available]),
                ))
            except Exception as exc:
                elapsed = time.monotonic() - t0
                _banner("  Realism layer error (non-fatal): %s" % exc)

        # ── Build report ───────────────────────────────────────────────────────
        report = ValidationReport.build(
            pcap_path       = pcap_path,
            protocol        = protocol,
            tshark_result   = tshark_result,
            suricata_result = suricata_result,
            packet_count    = packet_count,
            duration_s      = gen_duration_s,
            realism_report  = realism_report,
        )
        return report

    # ── Traffic generation ────────────────────────────────────────────────────

    def _generate_and_capture(self, config: dict, pcap_path: str) -> int:
        """Run stateful_engine inside a PCAPCaptureSession. Returns packet count."""
        from engines.stateful_engine import run_stateful

        with PCAPCaptureSession(pcap_path, src_ip=self.src_ip) as sess:
            try:
                run_stateful(config)
            except Exception as exc:
                log("WARNING", "ValidationPipeline",
                    "Traffic generation error (PCAP may be partial): %s" % exc)
        return sess.packet_count

    # ── Batch validation ──────────────────────────────────────────────────────

    def run_batch(self, configs: List[dict]) -> List[ValidationReport]:
        """
        Run the full pipeline for multiple protocol configs.
        Returns a list of ValidationReport, one per config.
        """
        reports = []
        for i, cfg in enumerate(configs):
            proto = cfg.get("protocol", "unknown").upper()
            _banner("Batch %d/%d  protocol=%s" % (i + 1, len(configs), proto))
            rpt = self.run(cfg)
            reports.append(rpt)
            verdict = "PASS" if rpt.overall_pass else "FAIL"
            _banner("  Result: %s" % verdict)
        return reports

    def save_summary(self, reports: List[ValidationReport], path: str) -> None:
        """Write a JSON summary of multiple reports."""
        summary = {
            "total":    len(reports),
            "passed":   sum(1 for r in reports if r.overall_pass),
            "failed":   sum(1 for r in reports if not r.overall_pass),
            "reports":  [r.to_dict() for r in reports],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
        _banner("Summary saved: %s" % path)


# ── Standalone PCAP self-test (no real server needed) ─────────────────────────

def run_self_test(output_dir: str = ".") -> ValidationReport:
    """
    Generate a synthetic PCAP without any real network connections.

    Uses the PCAPWriter directly (no state machine needed) to write a
    known-good HTTP-like exchange. The resulting PCAP should pass all
    tshark checks with zero errors.

    Useful for:
      - Verifying tshark/Suricata are installed correctly
      - Checking that the PCAPWriter produces valid frames
      - CI/CD smoke tests that don't need a live target
    """
    from engines.validation.pcap_writer import PCAPWriter

    os.makedirs(output_dir, exist_ok=True)
    ts  = time.strftime("%Y%m%d_%H%M%S")
    pcap_path = os.path.join(output_dir, "self_test_%s.pcap" % ts)

    _banner("Self-test: writing synthetic PCAP -> %s" % pcap_path)

    writer = PCAPWriter(pcap_path, src_ip="10.0.0.1")

    # HTTP GET request
    http_get = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: 10.0.0.2\r\n"
        b"User-Agent: AI-TrafficGen/1.0\r\n"
        b"Accept: text/html\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
    )
    writer.write_capture("HTTP", "10.0.0.2", 80, http_get)

    # HTTP 200 response (simulate server->client direction)
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Length: 100\r\n"
        b"\r\n"
        b"<html><body>Hello World</body></html>"
        b" " * 63
    )
    writer.write_capture("HTTP", "10.0.0.2", 80, http_resp)

    # DNS UDP query
    dns_query = bytes([
        0x12, 0x34, 0x01, 0x00,   # Transaction ID, Flags (query)
        0x00, 0x01, 0x00, 0x00,   # 1 question, 0 answers
        0x00, 0x00, 0x00, 0x00,   # 0 authority, 0 additional
        0x03, 0x77, 0x77, 0x77,   # "www"
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,  # "example"
        0x03, 0x63, 0x6f, 0x6d, 0x00,  # "com"
        0x00, 0x01, 0x00, 0x01,   # Type=A, Class=IN
    ])
    writer.write_capture("DNS", "8.8.8.8", 53, dns_query)

    # RTP audio packet (G.711, 160 bytes payload)
    rtp_header = bytes([
        0x80, 0x00, 0x00, 0x01,   # V=2, P=0, X=0, CC=0, M=0, PT=0(PCMU)
        0x00, 0x00, 0x00, 0xa0,   # Timestamp = 160
        0x00, 0x00, 0x00, 0x01,   # SSRC
    ]) + bytes(160)               # G.711 silence
    writer.write_capture("RTP", "10.0.0.3", 5004, rtp_header)

    n = writer.flush()
    _banner("  Wrote %d packets" % n)

    # Analyse
    pipeline = ValidationPipeline(output_dir=output_dir)
    return pipeline.analyse(
        pcap_path     = pcap_path,
        protocol      = "SELF_TEST",
        packet_count  = n,
    )


# ── Tool availability check ───────────────────────────────────────────────────

def check_tools() -> dict:
    """Return a dict showing which validation tools are available."""
    from engines.validation.tshark_analyzer   import tshark_version
    from engines.validation.suricata_analyzer import suricata_version
    from engines.validation.py_analyzer       import PyAnalyzer
    from engines.validation.wireshark_validator import tshark_available as wv_tshark
    from engines.validation.zeek_validator      import _find_zeek
    sur_avail  = suricata_available()
    zeek_path  = _find_zeek()
    return {
        "tshark":      {
            "available": tshark_available(),
            "version":   tshark_version(),
        },
        "suricata":    {
            "available": sur_avail,
            "version":   suricata_version(),
        },
        "py_analyzer": {
            "available": True,
            "version":   "built-in (pure-Python fallback%s)" % (
                         " - active" if not sur_avail else ""),
        },
        "wireshark_validator": {
            "available": wv_tshark(),
            "version":   "deep protocol checks (uses tshark)",
        },
        "zeek_validator": {
            "available": zeek_path is not None,
            "version":   zeek_path or "not found (apt/brew install zeek)",
        },
        "stats_compare": {
            "available": True,
            "version":   "built-in (pure-Python, no scipy needed)",
        },
    }


# ── CLI ───────────────────────────────────────────────────────────────────────

def _main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "PCAP Validation Pipeline\n\n"
            "Generate traffic, save as PCAP, analyse with tshark + Suricata.\n\n"
            "Examples:\n"
            "  Check tools:   python -m engines.validation.pipeline --check-tools\n"
            "  Self-test:     python -m engines.validation.pipeline --self-test\n"
            "  Generate+check: python -m engines.validation.pipeline \\\n"
            "                    --protocol http --target-ip 93.184.216.34\n"
            "  Analyse only:  python -m engines.validation.pipeline \\\n"
            "                    --pcap capture.pcap\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--protocol",   default="http",
                        help="Protocol to generate (http/tls/rtp/grpc/...)")
    parser.add_argument("--target-ip",  default="",
                        help="Target server IP address")
    parser.add_argument("--port",       type=int, default=0,
                        help="Target port (protocol default if 0)")
    parser.add_argument("--num-ues",    type=int, default=1,
                        help="Number of UEs / sessions (default 1)")
    parser.add_argument("--output-dir", default="validation_runs",
                        help="Output directory for PCAP and reports (default: validation_runs)")
    parser.add_argument("--pcap",       default="",
                        help="Analyse an existing PCAP (skip generation)")
    parser.add_argument("--report",     default="",
                        help="Save JSON report to this path")
    parser.add_argument("--src-ip",     default="192.168.1.100",
                        help="Source IP in synthesised frames (default 192.168.1.100)")
    parser.add_argument("--no-tshark",  action="store_true",
                        help="Disable tshark analysis")
    parser.add_argument("--no-suricata",action="store_true",
                        help="Disable Suricata analysis")
    parser.add_argument("--no-realism", action="store_true",
                        help="Disable realism validation layer")
    parser.add_argument("--realism-reference", default="auto",
                        help="Realism baseline (auto/voip_g711/web_browse/... default: auto)")
    parser.add_argument("--realism-threshold", type=float, default=0.60,
                        help="Realism pass threshold 0.0-1.0 (default 0.60)")
    parser.add_argument("--self-test",  action="store_true",
                        help="Run built-in self-test (no live target needed)")
    parser.add_argument("--check-tools",action="store_true",
                        help="Check which validation tools are installed and exit")
    args = parser.parse_args()

    # ── Check tools ────────────────────────────────────────────────────────────
    if args.check_tools:
        tools = check_tools()
        print("\nValidation tool status:")
        for name, info in tools.items():
            status = "OK      " if info["available"] else "MISSING "
            print("  %-12s %s  %s" % (name, status, info["version"]))
        print()
        print("Install instructions:")
        print("  tshark   : https://www.wireshark.org/download.html")
        print("  suricata : https://suricata.io/download/")
        print("  (py_analyzer is always available as a built-in fallback)")
        # Only fail if tshark is missing (suricata has py_analyzer fallback)
        sys.exit(0 if tools["tshark"]["available"] else 1)

    # ── Self-test ──────────────────────────────────────────────────────────────
    if args.self_test:
        report = run_self_test(output_dir=args.output_dir)
        print(report.ascii_table())
        if args.report:
            report.save_json(args.report)
        sys.exit(0 if report.overall_pass else 1)

    pipeline = ValidationPipeline(
        output_dir         = args.output_dir,
        src_ip             = args.src_ip,
        run_tshark         = not args.no_tshark,
        run_suricata       = not args.no_suricata,
        run_realism        = not args.no_realism,
        realism_reference  = args.realism_reference,
        realism_threshold  = args.realism_threshold,
    )

    # ── Analyse only mode ──────────────────────────────────────────────────────
    if args.pcap:
        report = pipeline.analyse(
            pcap_path = args.pcap,
            protocol  = args.protocol.upper(),
        )
        print(report.ascii_table())
        if args.report:
            report.save_json(args.report)
        sys.exit(0 if report.overall_pass else 1)

    # ── Generate + analyse ─────────────────────────────────────────────────────
    if not args.target_ip:
        print("Error: --target-ip is required for traffic generation.")
        print("Use --self-test to run without a live target.")
        sys.exit(1)

    # Build config for stateful_engine
    config: dict = {
        "protocol":  args.protocol.lower(),
        "target_ip": args.target_ip,
        "num_ues":   args.num_ues,
    }
    if args.port:
        config["port"] = args.port

    report = pipeline.run(config)
    print(report.ascii_table())

    if args.report:
        report.save_json(args.report)
        _banner("JSON report saved: %s" % args.report)

    sys.exit(0 if report.overall_pass else 1)


if __name__ == "__main__":
    _main()
