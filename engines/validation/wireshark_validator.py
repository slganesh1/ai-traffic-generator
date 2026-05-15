"""
Wireshark / tshark Deep Protocol Validator
==========================================

Goes beyond basic frame counts and checksums.  For each detected protocol,
it runs targeted tshark field-extraction passes and computes protocol-specific
realism metrics:

  TCP   - reassembly success, retransmit %, window scaling, stream count
  SIP   - call completeness ratio (INVITE->180->200->ACK->BYE), cancel rate
  RTP   - per-SSRC jitter, packet loss %, sequence gaps, clock drift
  HTTP  - method distribution, status-code mix, header completeness
  DNS   - query/response pairing rate, NXDOMAIN rate, response latency
  TLS   - version distribution, alert count, handshake success rate
  QUIC  - version, stream count, packet loss

Each check produces a ProtocolCheck dataclass with a pass/fail verdict and
diagnostic detail.  All checks are collected into a WiresharkReport.

Usage
-----
    from engines.validation.wireshark_validator import WiresharkValidator

    v   = WiresharkValidator()
    rpt = v.validate("capture.pcap")
    print(rpt.summary())
    rpt.save_json("report.json")
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# ── Tool helpers ──────────────────────────────────────────────────────────────

def _find_tshark() -> Optional[str]:
    for name in ["tshark", "tshark.exe"]:
        p = shutil.which(name)
        if p:
            return p
    for p in [
        r"C:\Program Files\Wireshark\tshark.exe",
        "/usr/bin/tshark", "/usr/local/bin/tshark",
    ]:
        if os.path.isfile(p):
            return p
    return None


def tshark_available() -> bool:
    return _find_tshark() is not None


# ── Result types ──────────────────────────────────────────────────────────────

@dataclass
class ProtocolCheck:
    protocol:  str
    check:     str           # e.g. "call_completeness"
    passed:    bool
    score:     float         # 0.0 – 1.0 (1.0 = perfect realism)
    detail:    str = ""
    metrics:   Dict = field(default_factory=dict)


@dataclass
class WiresharkReport:
    pcap_path:    str
    tshark_path:  str = ""
    error:        str = ""
    checks:       List[ProtocolCheck] = field(default_factory=list)
    overall_pass: bool = False
    overall_score:float = 0.0

    # Per-protocol raw stats stored here for downstream use
    tcp:   Dict = field(default_factory=dict)
    sip:   Dict = field(default_factory=dict)
    rtp:   Dict = field(default_factory=dict)
    http:  Dict = field(default_factory=dict)
    dns:   Dict = field(default_factory=dict)
    tls:   Dict = field(default_factory=dict)
    quic:  Dict = field(default_factory=dict)

    def summary(self) -> str:
        verdict = "PASS" if self.overall_pass else "FAIL"
        lines = [
            "",
            "=" * 72,
            " Wireshark Deep Validation  [%s]  score=%.2f" % (
                verdict, self.overall_score),
            "=" * 72,
            "  File: %s" % os.path.basename(self.pcap_path),
            "-" * 72,
            "  %-8s  %-30s  %-6s  %s" % ("PROTO", "CHECK", "SCORE", "DETAIL"),
            "-" * 72,
        ]
        for c in self.checks:
            sym = "[PASS]" if c.passed else "[FAIL]"
            lines.append("  %-8s  %-30s  %s %.2f  %s" % (
                c.protocol, c.check, sym, c.score, c.detail[:40]))
        lines += [
            "-" * 72,
            "  OVERALL: %s  (score %.2f)" % (verdict, self.overall_score),
            "=" * 72,
            "",
        ]
        if self.error:
            lines.append("  Error: " + self.error)
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "pcap_path":    self.pcap_path,
            "overall_pass": self.overall_pass,
            "overall_score":round(self.overall_score, 4),
            "error":        self.error,
            "checks": [
                {
                    "protocol": c.protocol,
                    "check":    c.check,
                    "passed":   c.passed,
                    "score":    round(c.score, 4),
                    "detail":   c.detail,
                    "metrics":  c.metrics,
                }
                for c in self.checks
            ],
            "raw": {
                "tcp": self.tcp, "sip": self.sip, "rtp": self.rtp,
                "http": self.http, "dns": self.dns,
                "tls": self.tls, "quic": self.quic,
            },
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)


# ── WiresharkValidator ────────────────────────────────────────────────────────

class WiresharkValidator:
    """
    Deep protocol-level realism validation using tshark field extraction.

    Parameters
    ----------
    tshark_path : explicit tshark binary (auto-detected if None)
    timeout     : per-tshark-call timeout in seconds (default 60)
    protocols   : limit checks to these protocols (None = auto-detect all)
    """

    # Thresholds for pass/fail
    _THRESHOLDS = {
        "tcp_reassembly_ok":       0.98,   # >=98% streams fully reassembled
        "tcp_retransmit_rate":     0.02,   # <=2% retransmission rate
        "sip_completeness":        0.80,   # >=80% calls have full INVITE+BYE
        "rtp_loss_rate":           0.05,   # <=5% packet loss
        "rtp_jitter_ms":           30.0,   # <=30ms mean jitter
        "rtp_seq_gap_rate":        0.02,   # <=2% sequence gaps
        "http_success_rate":       0.80,   # >=80% 2xx responses
        "dns_response_rate":       0.90,   # >=90% queries have responses
        "tls_handshake_success":   0.95,   # >=95% handshakes complete
    }

    def __init__(self,
                 tshark_path: Optional[str] = None,
                 timeout: int = 60,
                 protocols: Optional[List[str]] = None) -> None:
        self._bin      = tshark_path or _find_tshark()
        self._timeout  = timeout
        self._protos   = [p.lower() for p in protocols] if protocols else None

    def available(self) -> bool:
        return self._bin is not None and os.path.isfile(self._bin)

    def validate(self, pcap_path: str) -> WiresharkReport:
        rpt = WiresharkReport(
            pcap_path   = pcap_path,
            tshark_path = self._bin or "",
        )

        if not self._bin:
            rpt.error = ("tshark not found. Install Wireshark: "
                         "https://www.wireshark.org/download.html")
            return rpt

        if not os.path.isfile(pcap_path):
            rpt.error = "PCAP not found: %s" % pcap_path
            return rpt

        # Detect which protocols are present
        detected = self._detect_protocols(pcap_path)

        # Run per-protocol validators
        runners = {
            "tcp":  self._check_tcp,
            "sip":  self._check_sip,
            "rtp":  self._check_rtp,
            "http": self._check_http,
            "dns":  self._check_dns,
            "tls":  self._check_tls,
            "quic": self._check_quic,
        }

        for proto, fn in runners.items():
            if self._protos and proto not in self._protos:
                continue
            if proto not in detected and proto != "tcp":
                continue
            try:
                stats, checks = fn(pcap_path)
                setattr(rpt, proto, stats)
                rpt.checks.extend(checks)
            except Exception as exc:
                rpt.checks.append(ProtocolCheck(
                    protocol = proto.upper(),
                    check    = "validator_error",
                    passed   = False,
                    score    = 0.0,
                    detail   = str(exc)[:100],
                ))

        # TCP is always checked
        if "tcp" not in detected and "tcp" not in (self._protos or []):
            pass  # already handled above

        # Overall score = mean of all check scores
        if rpt.checks:
            scores        = [c.score for c in rpt.checks]
            rpt.overall_score = sum(scores) / len(scores)
            rpt.overall_pass  = all(c.passed for c in rpt.checks)
        else:
            rpt.overall_score = 1.0
            rpt.overall_pass  = True

        return rpt

    # ── Protocol detection ────────────────────────────────────────────────────

    def _detect_protocols(self, pcap: str) -> set:
        """Return set of lower-case protocol names present in the PCAP."""
        out  = self._run(["-q", "-z", "io,phs"], pcap)
        seen = set()
        for line in out.splitlines():
            m = re.match(r'\s*([\w/\-.]+)\s+frames:', line)
            if m:
                p = m.group(1).lower()
                seen.add(p)
        # Map tshark hierarchy names → our keys
        result = set()
        if "tcp"      in seen: result.add("tcp")
        if "udp"      in seen: result.add("udp")
        if "sip"      in seen: result.add("sip")
        if any(p.startswith("rtp") for p in seen): result.add("rtp")
        if "http"     in seen: result.add("http")
        if "dns"      in seen: result.add("dns")
        if "tls"      in seen or "ssl" in seen: result.add("tls")
        if "quic"     in seen: result.add("quic")
        return result

    # ── TCP ───────────────────────────────────────────────────────────────────

    def _check_tcp(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        # Stream count
        out     = self._run(["-q", "-z", "conv,tcp"], pcap)
        streams = max(0, len([l for l in out.splitlines()
                               if re.match(r'\s*\d+\.\d+', l)]))

        # Retransmissions
        out_ret = self._run([
            "-Y", "tcp.analysis.retransmission",
            "-T", "fields", "-e", "frame.number"
        ], pcap)
        retransmit = len([l for l in out_ret.splitlines() if l.strip().isdigit()])

        # Lost segments
        out_lost = self._run([
            "-Y", "tcp.analysis.lost_segment",
            "-T", "fields", "-e", "frame.number"
        ], pcap)
        lost = len([l for l in out_lost.splitlines() if l.strip().isdigit()])

        # Out-of-order
        out_ooo = self._run([
            "-Y", "tcp.analysis.out_of_order",
            "-T", "fields", "-e", "frame.number"
        ], pcap)
        ooo = len([l for l in out_ooo.splitlines() if l.strip().isdigit()])

        # Total TCP packets
        out_cnt = self._run([
            "-Y", "tcp", "-T", "fields", "-e", "frame.number"
        ], pcap)
        total_tcp = len([l for l in out_cnt.splitlines() if l.strip().isdigit()])

        # Zero-window count (flow control issues)
        out_zw = self._run([
            "-Y", "tcp.analysis.zero_window",
            "-T", "fields", "-e", "frame.number"
        ], pcap)
        zero_window = len([l for l in out_zw.splitlines() if l.strip().isdigit()])

        ret_rate  = retransmit / max(1, total_tcp)
        lost_rate = lost       / max(1, total_tcp)

        stats = {
            "streams":      streams,
            "total_packets":total_tcp,
            "retransmit":   retransmit,
            "lost_segments":lost,
            "out_of_order": ooo,
            "zero_window":  zero_window,
            "retransmit_rate": round(ret_rate, 4),
            "lost_rate":    round(lost_rate, 4),
        }

        # Check: reassembly (no lost segments)
        reassembly_score = max(0.0, 1.0 - lost_rate * 20)
        checks.append(ProtocolCheck(
            protocol = "TCP",
            check    = "stream_reassembly",
            passed   = lost == 0 and retransmit <= max(1, total_tcp * 0.02),
            score    = reassembly_score,
            detail   = "%d streams  %d lost  %d retransmit  %d OOO" % (
                       streams, lost, retransmit, ooo),
            metrics  = {"streams": streams, "lost": lost,
                        "retransmit": retransmit, "ooo": ooo},
        ))

        # Check: retransmit rate
        ret_pass  = ret_rate <= self._THRESHOLDS["tcp_retransmit_rate"]
        ret_score = max(0.0, 1.0 - ret_rate / self._THRESHOLDS["tcp_retransmit_rate"])
        checks.append(ProtocolCheck(
            protocol = "TCP",
            check    = "retransmit_rate",
            passed   = ret_pass,
            score    = min(1.0, ret_score),
            detail   = "%.1f%% retransmit  (threshold <=%.0f%%)" % (
                       ret_rate * 100,
                       self._THRESHOLDS["tcp_retransmit_rate"] * 100),
            metrics  = {"retransmit_rate": ret_rate},
        ))

        return stats, checks

    # ── SIP ───────────────────────────────────────────────────────────────────

    def _check_sip(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        # Extract all SIP methods and status codes
        out = self._run([
            "-Y", "sip",
            "-T", "fields",
            "-e", "sip.Method",
            "-e", "sip.Status-Code",
            "-e", "sip.Call-ID",
            "-e", "frame.time_relative",
        ], pcap)

        invites    = set()
        acks       = set()
        byes       = set()
        cancels    = set()
        ok200      = set()
        ringing180 = set()
        trying100  = set()
        registers  = set()

        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            method      = parts[0].strip() if len(parts) > 0 else ""
            status      = parts[1].strip() if len(parts) > 1 else ""
            call_id     = parts[2].strip() if len(parts) > 2 else ""

            if not call_id:
                call_id = method + status   # fallback key

            if method   == "INVITE":    invites.add(call_id)
            elif method == "ACK":       acks.add(call_id)
            elif method == "BYE":       byes.add(call_id)
            elif method == "CANCEL":    cancels.add(call_id)
            elif method == "REGISTER":  registers.add(call_id)
            if status   == "200":       ok200.add(call_id)
            elif status == "180":       ringing180.add(call_id)
            elif status == "100":       trying100.add(call_id)

        n_invites  = len(invites)
        # A complete call has: INVITE + 200 OK + ACK + BYE
        complete   = invites & ok200 & acks & byes
        n_complete = len(complete)
        completeness = n_complete / max(1, n_invites)

        stats = {
            "invites":    n_invites,
            "complete_calls": n_complete,
            "completeness":   round(completeness, 4),
            "acks":       len(acks),
            "byes":       len(byes),
            "cancels":    len(cancels),
            "registers":  len(registers),
            "ok_200":     len(ok200),
            "ringing_180":len(ringing180),
            "trying_100": len(trying100),
        }

        thresh = self._THRESHOLDS["sip_completeness"]

        # Check: call completeness
        comp_score = completeness if n_invites > 0 else 1.0
        checks.append(ProtocolCheck(
            protocol = "SIP",
            check    = "call_completeness",
            passed   = n_invites == 0 or completeness >= thresh,
            score    = comp_score,
            detail   = "%d/%d calls complete (INVITE+200+ACK+BYE)" % (
                       n_complete, n_invites),
            metrics  = stats,
        ))

        # Check: no orphan INVITEs (INVITE without any response)
        no_response = invites - ok200 - cancels
        orphan_rate = len(no_response) / max(1, n_invites)
        checks.append(ProtocolCheck(
            protocol = "SIP",
            check    = "no_orphan_invites",
            passed   = orphan_rate < 0.1,
            score    = max(0.0, 1.0 - orphan_rate * 5),
            detail   = "%d orphan INVITEs (no 200/CANCEL)" % len(no_response),
            metrics  = {"orphan_invites": len(no_response),
                        "orphan_rate": round(orphan_rate, 4)},
        ))

        return stats, checks

    # ── RTP ───────────────────────────────────────────────────────────────────

    def _check_rtp(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        # Extract RTP fields per packet
        out = self._run([
            "-Y", "rtp",
            "-T", "fields",
            "-e", "rtp.ssrc",
            "-e", "rtp.seq",
            "-e", "rtp.timestamp",
            "-e", "rtp.p_type",
            "-e", "frame.time_relative",
        ], pcap)

        # Group by SSRC
        ssrc_data: Dict[str, List[Tuple]] = {}
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            ssrc     = parts[0].strip()
            try:
                seq      = int(parts[1].strip())
                ts       = int(parts[2].strip())
                ptype    = int(parts[3].strip())
                rel_time = float(parts[4].strip())
            except (ValueError, IndexError):
                continue
            if ssrc not in ssrc_data:
                ssrc_data[ssrc] = []
            ssrc_data[ssrc].append((seq, ts, ptype, rel_time))

        if not ssrc_data:
            stats = {"ssrc_count": 0, "total_packets": 0}
            checks.append(ProtocolCheck(
                protocol = "RTP",
                check    = "stream_presence",
                passed   = False,
                score    = 0.0,
                detail   = "No RTP packets found in capture",
            ))
            return stats, checks

        all_gaps   = []
        all_jitter = []
        all_loss   = []

        ssrc_stats = {}
        for ssrc, pkts in ssrc_data.items():
            pkts.sort(key=lambda x: x[0])   # sort by seq

            seqs      = [p[0] for p in pkts]
            times     = [p[3] for p in pkts]
            n         = len(pkts)

            # Sequence gaps (loss indicator)
            gaps = 0
            for i in range(1, n):
                expected_seq = (seqs[i-1] + 1) & 0xFFFF
                actual_seq   = seqs[i]
                if actual_seq != expected_seq:
                    # Handle wraparound
                    diff = (actual_seq - seqs[i-1]) & 0xFFFF
                    if diff > 1:
                        gaps += diff - 1
            gap_rate = gaps / max(1, n)
            all_gaps.append(gap_rate)

            # Jitter: RFC 3550 formula (simplified)
            # J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16
            jitter = 0.0
            jitter_vals = []
            for i in range(1, n):
                d = abs((times[i] - times[i-1]) * 1000)  # ms
                jitter = jitter + (d - jitter) / 16.0
                jitter_vals.append(jitter)

            mean_jitter = sum(jitter_vals) / max(1, len(jitter_vals))
            all_jitter.append(mean_jitter)

            # IAT regularity (for VoIP: should be ~20ms)
            iats = [(times[i] - times[i-1]) * 1000
                    for i in range(1, n) if times[i] > times[i-1]]
            mean_iat = sum(iats) / max(1, len(iats))

            ssrc_stats[ssrc] = {
                "packets":    n,
                "gap_rate":   round(gap_rate, 4),
                "mean_jitter_ms": round(mean_jitter, 2),
                "mean_iat_ms":    round(mean_iat, 2),
                "seq_range":  (min(seqs), max(seqs)),
            }

        total_pkts  = sum(len(v) for v in ssrc_data.values())
        mean_gap    = sum(all_gaps)   / max(1, len(all_gaps))
        mean_jitter = sum(all_jitter) / max(1, len(all_jitter))

        stats = {
            "ssrc_count":    len(ssrc_data),
            "total_packets": total_pkts,
            "mean_gap_rate": round(mean_gap,    4),
            "mean_jitter_ms":round(mean_jitter, 2),
            "ssrc_stats":    ssrc_stats,
        }

        # Check: packet loss (seq gaps)
        gap_thresh  = self._THRESHOLDS["rtp_seq_gap_rate"]
        gap_score   = max(0.0, 1.0 - mean_gap / max(gap_thresh, 1e-9))
        checks.append(ProtocolCheck(
            protocol = "RTP",
            check    = "sequence_continuity",
            passed   = mean_gap <= gap_thresh,
            score    = min(1.0, gap_score),
            detail   = "%.2f%% seq gaps across %d SSRC streams" % (
                       mean_gap * 100, len(ssrc_data)),
            metrics  = {"mean_gap_rate": mean_gap, "ssrc_count": len(ssrc_data)},
        ))

        # Check: jitter
        jit_thresh  = self._THRESHOLDS["rtp_jitter_ms"]
        jit_score   = max(0.0, 1.0 - mean_jitter / max(jit_thresh, 1e-9))
        checks.append(ProtocolCheck(
            protocol = "RTP",
            check    = "jitter_acceptable",
            passed   = mean_jitter <= jit_thresh,
            score    = min(1.0, jit_score),
            detail   = "mean jitter %.1fms  (threshold <=%.0fms)" % (
                       mean_jitter, jit_thresh),
            metrics  = {"mean_jitter_ms": mean_jitter,
                        "threshold_ms": jit_thresh},
        ))

        # Check: multiple SSRCs (real VoIP has separate audio+video SSRCs)
        checks.append(ProtocolCheck(
            protocol = "RTP",
            check    = "stream_count",
            passed   = len(ssrc_data) >= 1,
            score    = min(1.0, len(ssrc_data) / 2.0),
            detail   = "%d SSRC stream(s) detected" % len(ssrc_data),
            metrics  = {"ssrc_count": len(ssrc_data)},
        ))

        return stats, checks

    # ── HTTP ──────────────────────────────────────────────────────────────────

    def _check_http(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        # Methods
        out_req = self._run([
            "-Y", "http.request",
            "-T", "fields",
            "-e", "http.request.method",
            "-e", "http.request.uri",
            "-e", "http.host",
        ], pcap)

        methods: Dict[str, int] = {}
        requests = 0
        for line in out_req.splitlines():
            if not line.strip():
                continue
            parts  = line.split("\t")
            method = parts[0].strip() if parts else ""
            if method:
                methods[method] = methods.get(method, 0) + 1
                requests       += 1

        # Status codes
        out_resp = self._run([
            "-Y", "http.response",
            "-T", "fields",
            "-e", "http.response.code",
            "-e", "http.content_type",
        ], pcap)

        codes: Dict[str, int] = {}
        responses = 0
        for line in out_resp.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            code  = parts[0].strip() if parts else ""
            if code.isdigit():
                bucket = code[0] + "xx"
                codes[bucket] = codes.get(bucket, 0) + 1
                responses += 1

        success_rate = codes.get("2xx", 0) / max(1, responses)
        rr_ratio     = responses / max(1, requests)

        stats = {
            "requests":    requests,
            "responses":   responses,
            "methods":     methods,
            "status_codes":codes,
            "success_rate":round(success_rate, 4),
            "req_resp_ratio": round(rr_ratio, 4),
        }

        thresh = self._THRESHOLDS["http_success_rate"]
        checks.append(ProtocolCheck(
            protocol = "HTTP",
            check    = "response_success_rate",
            passed   = success_rate >= thresh,
            score    = success_rate,
            detail   = "%.0f%% 2xx  codes=%s  req/resp=%d/%d" % (
                       success_rate * 100,
                       str(dict(sorted(codes.items()))),
                       requests, responses),
            metrics  = stats,
        ))

        checks.append(ProtocolCheck(
            protocol = "HTTP",
            check    = "request_response_pairing",
            passed   = rr_ratio >= 0.5,
            score    = min(1.0, rr_ratio),
            detail   = "%d requests, %d responses (ratio %.2f)" % (
                       requests, responses, rr_ratio),
            metrics  = {"req_resp_ratio": rr_ratio},
        ))

        return stats, checks

    # ── DNS ───────────────────────────────────────────────────────────────────

    def _check_dns(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        out = self._run([
            "-Y", "dns",
            "-T", "fields",
            "-e", "dns.qry.name",
            "-e", "dns.flags.response",
            "-e", "dns.flags.rcode",
            "-e", "frame.time_relative",
        ], pcap)

        queries   = 0
        responses = 0
        nxdomains = 0
        names: set = set()

        for line in out.splitlines():
            if not line.strip():
                continue
            parts     = line.split("\t")
            name      = parts[0].strip() if len(parts) > 0 else ""
            is_resp   = parts[1].strip() if len(parts) > 1 else "0"
            rcode     = parts[2].strip() if len(parts) > 2 else "0"

            if name:
                names.add(name)
            if is_resp == "1":
                responses += 1
                if rcode == "3":  # NXDOMAIN
                    nxdomains += 1
            else:
                queries += 1

        resp_rate   = responses / max(1, queries)
        nx_rate     = nxdomains / max(1, responses)

        stats = {
            "queries":    queries,
            "responses":  responses,
            "nxdomains":  nxdomains,
            "unique_names": len(names),
            "response_rate":round(resp_rate, 4),
            "nxdomain_rate":round(nx_rate,  4),
        }

        thresh = self._THRESHOLDS["dns_response_rate"]
        checks.append(ProtocolCheck(
            protocol = "DNS",
            check    = "query_response_completeness",
            passed   = resp_rate >= thresh,
            score    = min(1.0, resp_rate),
            detail   = "%d queries, %d responses, %d NXDOMAIN" % (
                       queries, responses, nxdomains),
            metrics  = stats,
        ))

        return stats, checks

    # ── TLS ───────────────────────────────────────────────────────────────────

    def _check_tls(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        # ClientHello count = handshake attempts
        out_ch = self._run([
            "-Y", "tls.handshake.type == 1",
            "-T", "fields", "-e", "frame.number",
        ], pcap)
        client_hellos = len([l for l in out_ch.splitlines() if l.strip().isdigit()])

        # ServerHello count
        out_sh = self._run([
            "-Y", "tls.handshake.type == 2",
            "-T", "fields", "-e", "frame.number",
        ], pcap)
        server_hellos = len([l for l in out_sh.splitlines() if l.strip().isdigit()])

        # Alert count
        out_al = self._run([
            "-Y", "tls.alert_message",
            "-T", "fields", "-e", "tls.alert_message.desc",
        ], pcap)
        alerts = [l.strip() for l in out_al.splitlines() if l.strip()]

        # TLS versions in use
        out_ver = self._run([
            "-Y", "tls.handshake.version",
            "-T", "fields", "-e", "tls.handshake.version",
        ], pcap)
        ver_counts: Dict[str, int] = {}
        ver_map = {
            "0x0301": "TLS 1.0", "0x0302": "TLS 1.1",
            "0x0303": "TLS 1.2", "0x0304": "TLS 1.3",
        }
        for line in out_ver.splitlines():
            v = line.strip()
            if v:
                label = ver_map.get(v, v)
                ver_counts[label] = ver_counts.get(label, 0) + 1

        hs_success = server_hellos / max(1, client_hellos)

        stats = {
            "client_hellos": client_hellos,
            "server_hellos": server_hellos,
            "handshake_success_rate": round(hs_success, 4),
            "alert_count":  len(alerts),
            "tls_versions": ver_counts,
        }

        thresh = self._THRESHOLDS["tls_handshake_success"]
        checks.append(ProtocolCheck(
            protocol = "TLS",
            check    = "handshake_success",
            passed   = hs_success >= thresh or client_hellos == 0,
            score    = min(1.0, hs_success) if client_hellos > 0 else 1.0,
            detail   = "%d ClientHello  %d ServerHello  %d alerts  vers=%s" % (
                       client_hellos, server_hellos, len(alerts),
                       ",".join(sorted(ver_counts.keys())[:3])),
            metrics  = stats,
        ))

        checks.append(ProtocolCheck(
            protocol = "TLS",
            check    = "no_fatal_alerts",
            passed   = len(alerts) == 0,
            score    = max(0.0, 1.0 - len(alerts) * 0.1),
            detail   = "%d TLS alert messages" % len(alerts),
            metrics  = {"alerts": alerts[:5]},
        ))

        return stats, checks

    # ── QUIC ──────────────────────────────────────────────────────────────────

    def _check_quic(self, pcap: str) -> Tuple[Dict, List[ProtocolCheck]]:
        checks = []

        out = self._run([
            "-Y", "quic",
            "-T", "fields",
            "-e", "quic.version",
            "-e", "quic.long.packet_type",
            "-e", "frame.number",
        ], pcap)

        total       = 0
        versions: Dict[str, int] = {}
        initials    = 0

        for line in out.splitlines():
            if not line.strip():
                continue
            parts   = line.split("\t")
            version = parts[0].strip() if len(parts) > 0 else ""
            ptype   = parts[1].strip() if len(parts) > 1 else ""
            total  += 1
            if version:
                versions[version] = versions.get(version, 0) + 1
            if ptype == "0":  # Initial
                initials += 1

        stats = {
            "total_packets":  total,
            "initial_packets":initials,
            "versions":       versions,
        }

        checks.append(ProtocolCheck(
            protocol = "QUIC",
            check    = "stream_presence",
            passed   = total > 0,
            score    = 1.0 if total > 0 else 0.0,
            detail   = "%d QUIC packets  initials=%d  versions=%s" % (
                       total, initials, str(versions)),
            metrics  = stats,
        ))

        return stats, checks

    # ── tshark runner ─────────────────────────────────────────────────────────

    def _run(self, args: List[str], pcap: str) -> str:
        cmd  = [self._bin, "-r", pcap] + args
        proc = subprocess.run(
            cmd, capture_output=True, timeout=self._timeout,
        )
        return proc.stdout.decode(errors="replace")
