"""
Zeek (Bro) Network Analyzer Validator
======================================

Runs Zeek in offline PCAP-reading mode (-r) and parses the structured log
files it produces to extract:

  conn.log    - flow-level stats (duration, bytes, state, service)
  http.log    - HTTP method/URI/status, user-agent, response bytes
  dns.log     - DNS query/response, TTL, answer
  ssl.log     - TLS version, cipher, validation status, JA3/JA3S hashes
  weird.log   - protocol anomalies (unexpected packets, bad checksums, etc.)
  notice.log  - IDS-style notices (policy violations, scan detection, etc.)
  files.log   - file extraction events

Each parsed log feeds a set of realism checks.  Results are stored in a
ZeekReport, which is compatible with the existing ValidationReport flow.

Install Zeek
------------
  Linux:   apt install zeek  or  https://zeek.org/get-zeek/
  Mac:     brew install zeek
  Windows: https://zeek.org/get-zeek/ (WSL recommended)

Usage
-----
    from engines.validation.zeek_validator import ZeekValidator

    v   = ZeekValidator()
    rpt = v.validate("capture.pcap")
    print(rpt.summary())
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ── Tool discovery ─────────────────────────────────────────────────────────────

def _find_zeek() -> Optional[str]:
    for name in ["zeek", "bro", "zeek.exe"]:
        p = shutil.which(name)
        if p:
            return p
    for p in [
        "/usr/bin/zeek", "/usr/local/bin/zeek",
        "/opt/zeek/bin/zeek",
        r"C:\Program Files\Zeek\bin\zeek.exe",
    ]:
        if os.path.isfile(p):
            return p
    return None


def zeek_available() -> bool:
    return _find_zeek() is not None


def zeek_version() -> str:
    path = _find_zeek()
    if not path:
        return "not found"
    try:
        out = subprocess.check_output(
            [path, "--version"], stderr=subprocess.STDOUT, timeout=5,
        ).decode(errors="replace")
        for line in out.splitlines():
            if "version" in line.lower() or "zeek" in line.lower():
                return line.strip()
        return out.strip()[:80]
    except Exception:
        return "error"


# ── Log record dataclasses ────────────────────────────────────────────────────

@dataclass
class ConnRecord:
    ts:          float
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    proto:       str
    service:     str
    duration:    float    # seconds
    bytes_orig:  int
    bytes_resp:  int
    conn_state:  str      # SF, S1, REJ, RSTO, ...

@dataclass
class HttpRecord:
    ts:           float
    src_ip:       str
    dst_ip:       str
    method:       str
    host:         str
    uri:          str
    status_code:  int
    resp_bytes:   int
    user_agent:   str
    mime_type:    str

@dataclass
class DnsRecord:
    ts:           float
    src_ip:       str
    dst_ip:       str
    query:        str
    qtype:        str
    rcode:        str     # "NOERROR", "NXDOMAIN", etc.
    answers:      List[str]
    rtt:          float   # seconds

@dataclass
class SslRecord:
    ts:           float
    src_ip:       str
    dst_ip:       str
    version:      str     # "TLSv12", "TLSv13"
    cipher:       str
    subject:      str
    server_name:  str
    established:  bool
    ja3:          str
    ja3s:         str

@dataclass
class WeirdRecord:
    ts:     float
    name:   str           # anomaly type
    addl:   str           # additional info
    src_ip: str = ""
    dst_ip: str = ""

@dataclass
class NoticeRecord:
    ts:     float
    notice_type: str
    msg:    str
    src:    str = ""
    dst:    str = ""


# ── ZeekReport ────────────────────────────────────────────────────────────────

@dataclass
class ZeekReport:
    pcap_path:    str
    zeek_path:    str     = ""
    error:        str     = ""
    available:    bool    = False
    overall_pass: bool    = False
    overall_score:float   = 0.0

    # Parsed log data
    connections:  List[ConnRecord]   = field(default_factory=list)
    http_logs:    List[HttpRecord]   = field(default_factory=list)
    dns_logs:     List[DnsRecord]    = field(default_factory=list)
    ssl_logs:     List[SslRecord]    = field(default_factory=list)
    weirds:       List[WeirdRecord]  = field(default_factory=list)
    notices:      List[NoticeRecord] = field(default_factory=list)

    # Computed metrics
    metrics:      Dict[str, Any]     = field(default_factory=dict)

    # Per-check results
    checks: List[Dict] = field(default_factory=list)

    def _add_check(self, name: str, passed: bool, score: float,
                   detail: str, metrics: dict = None) -> None:
        self.checks.append({
            "check":   name,
            "passed":  passed,
            "score":   round(score, 4),
            "detail":  detail,
            "metrics": metrics or {},
        })

    def summary(self) -> str:
        if not self.available:
            return "\nZeek not available (%s)\n" % (
                self.error or "install Zeek for IDS-level validation")

        verdict = "PASS" if self.overall_pass else "FAIL"
        lines = [
            "",
            "=" * 72,
            " Zeek Network Validation  [%s]  score=%.2f" % (
                verdict, self.overall_score),
            "=" * 72,
            "  File:  %s" % os.path.basename(self.pcap_path),
            "  Flows: %d  HTTP: %d  DNS: %d  TLS: %d  Weirds: %d" % (
                len(self.connections), len(self.http_logs),
                len(self.dns_logs), len(self.ssl_logs),
                len(self.weirds)),
            "-" * 72,
        ]
        for c in self.checks:
            sym = "[PASS]" if c["passed"] else "[FAIL]"
            lines.append("  %s  %-35s  %.2f  %s" % (
                sym, c["check"], c["score"], c["detail"][:40]))
        lines += [
            "-" * 72,
            "  OVERALL: %s" % verdict,
            "=" * 72,
            "",
        ]
        if self.weirds:
            lines.append("  Anomalies (%d):" % len(self.weirds))
            seen = set()
            for w in self.weirds[:8]:
                if w.name not in seen:
                    lines.append("    [WEIRD] %s  %s" % (w.name, w.addl[:40]))
                    seen.add(w.name)
        if self.notices:
            lines.append("  Notices (%d):" % len(self.notices))
            for n in self.notices[:5]:
                lines.append("    [NOTICE] %s  %s" % (n.notice_type, n.msg[:40]))
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "pcap_path":    self.pcap_path,
            "available":    self.available,
            "overall_pass": self.overall_pass,
            "overall_score":round(self.overall_score, 4),
            "error":        self.error,
            "counts": {
                "connections": len(self.connections),
                "http":        len(self.http_logs),
                "dns":         len(self.dns_logs),
                "ssl":         len(self.ssl_logs),
                "weirds":      len(self.weirds),
                "notices":     len(self.notices),
            },
            "checks":  self.checks,
            "metrics": self.metrics,
            "weirds":  [{"ts": w.ts, "name": w.name, "addl": w.addl}
                        for w in self.weirds[:20]],
            "notices": [{"ts": n.ts, "type": n.notice_type, "msg": n.msg}
                        for n in self.notices[:10]],
        }

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)


# ── ZeekValidator ─────────────────────────────────────────────────────────────

class ZeekValidator:
    """
    Offline Zeek analysis of a PCAP file.

    Parameters
    ----------
    zeek_path : explicit Zeek binary path (auto-detected if None)
    timeout   : max seconds for Zeek to run (default 120)
    scripts   : extra Zeek scripts to load (default: protocol detection pack)
    """

    # Zeek conn_state meanings
    _CONN_STATES = {
        "SF":    "normal close",
        "S0":    "SYN only (no response)",
        "S1":    "established, no close",
        "S2":    "close attempt, no reply",
        "S3":    "partial close",
        "REJ":   "connection rejected",
        "RSTO":  "reset by originator",
        "RSTR":  "reset by responder",
        "RSTOS0":"reset mid-SYN",
        "RSTRH": "reset after SYN-ACK",
        "SH":    "SYN + FIN (half-open)",
        "SHR":   "SYN + FIN from responder",
        "OTH":   "no SYN",
    }

    def __init__(self,
                 zeek_path: Optional[str] = None,
                 timeout:   int           = 120,
                 scripts:   List[str]     = None) -> None:
        self._bin     = zeek_path or _find_zeek()
        self._timeout = timeout
        self._scripts = scripts or []

    def available(self) -> bool:
        return self._bin is not None and os.path.isfile(self._bin)

    def validate(self, pcap_path: str) -> ZeekReport:
        rpt = ZeekReport(
            pcap_path  = pcap_path,
            zeek_path  = self._bin or "",
            available  = self.available(),
        )

        if not self.available():
            rpt.error = ("Zeek not found. Install: https://zeek.org/get-zeek/  "
                         "(Linux: apt install zeek)  "
                         "Falling back to py_analyzer for anomaly detection.")
            return rpt

        if not os.path.isfile(pcap_path):
            rpt.error = "PCAP not found: %s" % pcap_path
            return rpt

        with tempfile.TemporaryDirectory(prefix="zeek_") as work_dir:
            ok = self._run_zeek(pcap_path, work_dir)
            if not ok:
                rpt.error = "Zeek exited with errors (check install/config)"
                # Still try to parse partial logs
            self._parse_logs(work_dir, rpt)

        self._compute_checks(rpt)
        return rpt

    # ── Zeek runner ───────────────────────────────────────────────────────────

    def _run_zeek(self, pcap_path: str, work_dir: str) -> bool:
        cmd = [
            self._bin,
            "-r",   pcap_path,
            "-C",                          # ignore checksum errors
            "LogAscii::use_json=T",        # JSON log format
        ]
        # Load standard protocol scripts
        cmd += [
            "policy/protocols/conn/known-hosts",
            "policy/protocols/conn/known-services",
        ]
        # User-specified extra scripts
        cmd += self._scripts

        try:
            proc = subprocess.run(
                cmd,
                capture_output = True,
                timeout        = self._timeout,
                cwd            = work_dir,
            )
            return proc.returncode == 0
        except subprocess.TimeoutExpired:
            return False
        except Exception:
            return False

    # ── Log parsers ───────────────────────────────────────────────────────────

    def _parse_logs(self, work_dir: str, rpt: ZeekReport) -> None:
        parsers = {
            "conn.log":    self._parse_conn,
            "http.log":    self._parse_http,
            "dns.log":     self._parse_dns,
            "ssl.log":     self._parse_ssl,
            "weird.log":   self._parse_weird,
            "notice.log":  self._parse_notice,
        }
        for fname, fn in parsers.items():
            path = os.path.join(work_dir, fname)
            if os.path.isfile(path):
                try:
                    fn(path, rpt)
                except Exception:
                    pass

    def _read_json_log(self, path: str):
        """Yield parsed JSON objects from a Zeek JSON log."""
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue

    def _parse_conn(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            rpt.connections.append(ConnRecord(
                ts          = float(obj.get("ts", 0)),
                src_ip      = obj.get("id.orig_h", ""),
                dst_ip      = obj.get("id.resp_h", ""),
                src_port    = int(obj.get("id.orig_p", 0)),
                dst_port    = int(obj.get("id.resp_p", 0)),
                proto       = obj.get("proto", ""),
                service     = obj.get("service", ""),
                duration    = float(obj.get("duration", 0) or 0),
                bytes_orig  = int(obj.get("orig_bytes", 0) or 0),
                bytes_resp  = int(obj.get("resp_bytes", 0) or 0),
                conn_state  = obj.get("conn_state", ""),
            ))

    def _parse_http(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            rpt.http_logs.append(HttpRecord(
                ts          = float(obj.get("ts", 0)),
                src_ip      = obj.get("id.orig_h", ""),
                dst_ip      = obj.get("id.resp_h", ""),
                method      = obj.get("method", ""),
                host        = obj.get("host", ""),
                uri         = obj.get("uri", ""),
                status_code = int(obj.get("status_code", 0) or 0),
                resp_bytes  = int(obj.get("response_body_len", 0) or 0),
                user_agent  = obj.get("user_agent", ""),
                mime_type   = obj.get("resp_mime_types", ""),
            ))

    def _parse_dns(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            answers = obj.get("answers", []) or []
            if isinstance(answers, str):
                answers = [answers]
            rpt.dns_logs.append(DnsRecord(
                ts      = float(obj.get("ts", 0)),
                src_ip  = obj.get("id.orig_h", ""),
                dst_ip  = obj.get("id.resp_h", ""),
                query   = obj.get("query", ""),
                qtype   = obj.get("qtype_name", ""),
                rcode   = obj.get("rcode_name", ""),
                answers = answers,
                rtt     = float(obj.get("rtt", 0) or 0),
            ))

    def _parse_ssl(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            rpt.ssl_logs.append(SslRecord(
                ts          = float(obj.get("ts", 0)),
                src_ip      = obj.get("id.orig_h", ""),
                dst_ip      = obj.get("id.resp_h", ""),
                version     = obj.get("version", ""),
                cipher      = obj.get("cipher", ""),
                subject     = obj.get("subject", ""),
                server_name = obj.get("server_name", ""),
                established = bool(obj.get("established", False)),
                ja3         = obj.get("ja3", ""),
                ja3s        = obj.get("ja3s", ""),
            ))

    def _parse_weird(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            rpt.weirds.append(WeirdRecord(
                ts     = float(obj.get("ts", 0)),
                name   = obj.get("name", ""),
                addl   = obj.get("addl", ""),
                src_ip = obj.get("id.orig_h", ""),
                dst_ip = obj.get("id.resp_h", ""),
            ))

    def _parse_notice(self, path: str, rpt: ZeekReport) -> None:
        for obj in self._read_json_log(path):
            rpt.notices.append(NoticeRecord(
                ts          = float(obj.get("ts", 0)),
                notice_type = obj.get("note", ""),
                msg         = obj.get("msg", ""),
                src         = obj.get("src", ""),
                dst         = obj.get("dst", ""),
            ))

    # ── Realism checks ────────────────────────────────────────────────────────

    def _compute_checks(self, rpt: ZeekReport) -> None:
        checks_scores = []

        # ── Connection-level checks ──────────────────────────────────────────
        if rpt.connections:
            # Successful connection rate (SF = normal close)
            sf_count  = sum(1 for c in rpt.connections
                            if c.conn_state == "SF")
            rej_count = sum(1 for c in rpt.connections
                            if c.conn_state in ("REJ", "S0"))
            total     = len(rpt.connections)
            sf_rate   = sf_count  / total
            rej_rate  = rej_count / total

            passed = sf_rate >= 0.5
            score  = min(1.0, sf_rate)
            rpt._add_check(
                "conn_success_rate",
                passed, score,
                "%d/%d SF (normal close)  %d rejected" % (
                    sf_count, total, rej_count),
                {"sf_rate": round(sf_rate, 4), "rej_rate": round(rej_rate, 4)},
            )
            checks_scores.append(score)

            # Service detection (realistic traffic uses known services)
            services = set(c.service for c in rpt.connections if c.service)
            rpt._add_check(
                "protocol_service_detection",
                len(services) >= 1,
                min(1.0, len(services) / 3.0),
                "services detected: %s" % ", ".join(sorted(services)[:6]),
                {"services": sorted(services)},
            )
            checks_scores.append(min(1.0, len(services) / 3.0))

            # Flow duration distribution
            durations = [c.duration for c in rpt.connections if c.duration > 0]
            if durations:
                mean_dur = sum(durations) / len(durations)
                zero_dur = sum(1 for d in durations if d < 0.001)
                zero_rate = zero_dur / len(durations)
                score = max(0.0, 1.0 - zero_rate)
                rpt._add_check(
                    "flow_duration_realism",
                    zero_rate < 0.5,
                    score,
                    "mean=%.2fs  %d zero-duration (%.0f%%)" % (
                        mean_dur, zero_dur, zero_rate * 100),
                    {"mean_duration_s": round(mean_dur, 3),
                     "zero_rate": round(zero_rate, 4)},
                )
                checks_scores.append(score)

        # ── HTTP checks ───────────────────────────────────────────────────────
        if rpt.http_logs:
            ok_count  = sum(1 for h in rpt.http_logs
                            if 200 <= h.status_code < 300)
            err_count = sum(1 for h in rpt.http_logs
                            if h.status_code >= 400)
            total     = len(rpt.http_logs)
            ok_rate   = ok_count / total

            rpt._add_check(
                "http_2xx_rate",
                ok_rate >= 0.7,
                ok_rate,
                "%d/%d 2xx  %d errors" % (ok_count, total, err_count),
                {"ok_rate": round(ok_rate, 4), "error_count": err_count},
            )
            checks_scores.append(ok_rate)

            # User-agent presence (realistic browsers always send UA)
            ua_count = sum(1 for h in rpt.http_logs if h.user_agent)
            ua_rate  = ua_count / total
            rpt._add_check(
                "http_user_agent_presence",
                ua_rate >= 0.8,
                ua_rate,
                "%.0f%% of requests have User-Agent header" % (ua_rate * 100),
                {"ua_rate": round(ua_rate, 4)},
            )
            checks_scores.append(ua_rate)

        # ── DNS checks ────────────────────────────────────────────────────────
        if rpt.dns_logs:
            noerror = sum(1 for d in rpt.dns_logs if d.rcode == "NOERROR")
            nx      = sum(1 for d in rpt.dns_logs if d.rcode == "NXDOMAIN")
            total   = len(rpt.dns_logs)
            nx_rate = nx / total

            rpt._add_check(
                "dns_nxdomain_rate",
                nx_rate < 0.3,
                max(0.0, 1.0 - nx_rate * 2),
                "%d NOERROR  %d NXDOMAIN (%.0f%%)" % (
                    noerror, nx, nx_rate * 100),
                {"nx_rate": round(nx_rate, 4)},
            )
            checks_scores.append(max(0.0, 1.0 - nx_rate * 2))

            # Answer presence
            answered = sum(1 for d in rpt.dns_logs if d.answers)
            ans_rate = answered / total
            rpt._add_check(
                "dns_answer_completeness",
                ans_rate >= 0.5,
                ans_rate,
                "%d/%d queries have answers" % (answered, total),
                {"answer_rate": round(ans_rate, 4)},
            )
            checks_scores.append(ans_rate)

        # ── TLS/SSL checks ────────────────────────────────────────────────────
        if rpt.ssl_logs:
            established = sum(1 for s in rpt.ssl_logs if s.established)
            total       = len(rpt.ssl_logs)
            est_rate    = established / total

            rpt._add_check(
                "tls_established_rate",
                est_rate >= 0.9,
                est_rate,
                "%d/%d TLS sessions established" % (established, total),
                {"established_rate": round(est_rate, 4)},
            )
            checks_scores.append(est_rate)

            # TLS version distribution (no TLS 1.0/1.1 in modern traffic)
            versions = {}
            for s in rpt.ssl_logs:
                v = s.version or "unknown"
                versions[v] = versions.get(v, 0) + 1
            old_tls = versions.get("TLSv10", 0) + versions.get("TLSv11", 0)
            old_rate = old_tls / total
            rpt._add_check(
                "tls_modern_version",
                old_rate < 0.1,
                max(0.0, 1.0 - old_rate * 5),
                "versions: %s  old_tls=%.0f%%" % (
                    str(dict(sorted(versions.items()))), old_rate * 100),
                {"versions": versions, "old_tls_rate": round(old_rate, 4)},
            )
            checks_scores.append(max(0.0, 1.0 - old_rate * 5))

            # JA3 presence
            ja3_present = sum(1 for s in rpt.ssl_logs if s.ja3)
            rpt._add_check(
                "ja3_fingerprint_present",
                ja3_present > 0,
                1.0 if ja3_present > 0 else 0.0,
                "%d/%d sessions have JA3 fingerprint" % (ja3_present, total),
                {"ja3_count": ja3_present},
            )
            checks_scores.append(1.0 if ja3_present > 0 else 0.0)

        # ── Anomaly checks ────────────────────────────────────────────────────
        if rpt.weirds:
            # Bucket weird types
            weird_types: Dict[str, int] = {}
            for w in rpt.weirds:
                weird_types[w.name] = weird_types.get(w.name, 0) + 1

            # High-impact weirds
            high_impact = {"bad_tcp_checksum", "truncated_header",
                           "malformed_ssh_version",
                           "weird_NUL_in_line", "excess_RPC_call"}
            bad_count  = sum(v for k, v in weird_types.items()
                             if k in high_impact)
            total_w    = len(rpt.weirds)
            bad_rate   = bad_count / max(1, total_w)

            score = max(0.0, 1.0 - bad_rate)
            rpt._add_check(
                "protocol_anomaly_rate",
                bad_rate < 0.1,
                score,
                "%d weird events  %d high-impact (%s)" % (
                    total_w, bad_count,
                    ",".join(list(weird_types.keys())[:3])),
                {"weird_types": weird_types, "bad_rate": round(bad_rate, 4)},
            )
            checks_scores.append(score)
        else:
            rpt._add_check(
                "protocol_anomaly_rate",
                True, 1.0,
                "No protocol anomalies detected",
            )
            checks_scores.append(1.0)

        # ── Overall ───────────────────────────────────────────────────────────
        rpt.metrics = {
            "total_connections": len(rpt.connections),
            "total_http":        len(rpt.http_logs),
            "total_dns":         len(rpt.dns_logs),
            "total_ssl":         len(rpt.ssl_logs),
            "total_weirds":      len(rpt.weirds),
            "total_notices":     len(rpt.notices),
        }

        if checks_scores:
            rpt.overall_score = sum(checks_scores) / len(checks_scores)
            rpt.overall_pass  = all(c["passed"] for c in rpt.checks)
        else:
            rpt.overall_score = 1.0
            rpt.overall_pass  = True
