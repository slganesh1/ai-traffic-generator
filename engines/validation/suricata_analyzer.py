"""
Suricata IDS/IPS Analyzer

Runs Suricata in offline mode against a PCAP file and parses the
eve.json (Extensible Event) log to extract:

  - Protocol anomaly alerts (category: Protocol Command Decode)
  - Checksum error events
  - Detected application protocol flows (HTTP, TLS, DNS, SSH, ...)
  - Alert severity distribution
  - Total flow count per protocol

Suricata must be installed:
  Linux:   apt install suricata
  Mac:     brew install suricata
  Windows: https://suricata.io/download/

Usage
-----
    from engines.validation.suricata_analyzer import SuricataAnalyzer

    analyzer = SuricataAnalyzer()
    result   = analyzer.analyze("capture.pcap")
    print(result.summary())
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


# ── Tool discovery ─────────────────────────────────────────────────────────────

def _find_suricata() -> Optional[str]:
    for name in ["suricata", "suricata.exe"]:
        path = shutil.which(name)
        if path:
            return path
    # Common install paths
    for p in [
        "/usr/bin/suricata",
        "/usr/local/bin/suricata",
        r"C:\Program Files\Suricata\suricata.exe",
    ]:
        if os.path.isfile(p):
            return p
    return None


def suricata_available() -> bool:
    return _find_suricata() is not None


def suricata_version() -> str:
    path = _find_suricata()
    if not path:
        return "not found"
    try:
        out = subprocess.check_output(
            [path, "--build-info"], stderr=subprocess.STDOUT, timeout=5
        ).decode(errors="replace")
        for line in out.splitlines():
            if "Suricata version" in line or line.startswith("Suricata"):
                return line.strip()
        return out.splitlines()[0] if out else "unknown"
    except Exception:
        return "error"


# ── Event and result dataclasses ───────────────────────────────────────────────

@dataclass
class SuricataAlert:
    timestamp:   str
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    proto:       str
    signature:   str
    category:    str
    severity:    int    # 1=high, 2=medium, 3=low
    action:      str    # "allowed" / "blocked"
    gid:         int = 0
    sid:         int = 0
    rev:         int = 0


@dataclass
class SuricataFlow:
    proto:       str
    app_proto:   str
    src_ip:      str
    dst_ip:      str
    src_port:    int
    dst_port:    int
    pkts_toserver:   int = 0
    pkts_toclient:   int = 0
    bytes_toserver:  int = 0
    bytes_toclient:  int = 0


@dataclass
class SuricataResult:
    ok:                       bool = True
    suricata_path:            str  = ""
    error:                    str  = ""

    # Alert counts
    total_alerts:             int  = 0
    high_severity_alerts:     int  = 0
    medium_severity_alerts:   int  = 0
    low_severity_alerts:      int  = 0
    protocol_anomaly_alerts:  int  = 0
    checksum_error_alerts:    int  = 0

    # Protocol detection
    detected_protocols:       List[str]           = field(default_factory=list)
    protocol_flow_counts:     Dict[str, int]       = field(default_factory=dict)

    # Flows
    total_flows:              int  = 0

    # Detailed items
    alerts:                   List[SuricataAlert] = field(default_factory=list)
    flows:                    List[SuricataFlow]  = field(default_factory=list)

    # Raw stats from stats.log
    decoder_packets:          int  = 0
    decoder_bytes:            int  = 0
    decoder_ipv4:             int  = 0
    decoder_tcp:              int  = 0
    decoder_udp:              int  = 0

    def all_pass(self) -> bool:
        """
        Pass if:
          - No high-severity alerts
          - No protocol anomaly alerts
          - No checksum error alerts
        """
        return (
            self.high_severity_alerts == 0 and
            self.protocol_anomaly_alerts == 0 and
            self.checksum_error_alerts == 0
        )

    def summary(self) -> str:
        status = "PASS" if self.all_pass() else "FAIL"
        lines = [
            "SuricataResult [%s]" % status,
            "  Total alerts         : %d" % self.total_alerts,
            "  High severity        : %d" % self.high_severity_alerts,
            "  Protocol anomalies   : %d" % self.protocol_anomaly_alerts,
            "  Checksum errors      : %d" % self.checksum_error_alerts,
            "  Total flows          : %d" % self.total_flows,
            "  Decoder IPv4 pkts    : %d" % self.decoder_ipv4,
            "  Detected protocols   : %s" % ", ".join(sorted(self.detected_protocols)),
        ]
        if self.alerts:
            lines.append("  Top alerts:")
            seen = set()
            for a in self.alerts[:10]:
                key = a.signature
                if key not in seen:
                    lines.append("    [S%d] %s  (%s)" % (
                        a.severity, a.signature, a.category))
                    seen.add(key)
        if self.error:
            lines.append("  Error: " + self.error)
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "ok":                     self.all_pass(),
            "total_alerts":           self.total_alerts,
            "high_severity_alerts":   self.high_severity_alerts,
            "medium_severity_alerts": self.medium_severity_alerts,
            "low_severity_alerts":    self.low_severity_alerts,
            "protocol_anomaly_alerts":self.protocol_anomaly_alerts,
            "checksum_error_alerts":  self.checksum_error_alerts,
            "detected_protocols":     sorted(self.detected_protocols),
            "protocol_flow_counts":   self.protocol_flow_counts,
            "total_flows":            self.total_flows,
            "decoder_packets":        self.decoder_packets,
            "decoder_bytes":          self.decoder_bytes,
            "alerts": [
                {
                    "severity":  a.severity,
                    "signature": a.signature,
                    "category":  a.category,
                    "src":       "%s:%d" % (a.src_ip, a.src_port),
                    "dst":       "%s:%d" % (a.dst_ip, a.dst_port),
                    "proto":     a.proto,
                }
                for a in self.alerts[:50]  # cap to avoid huge dicts
            ],
            "error": self.error,
        }


# ── SuricataAnalyzer ──────────────────────────────────────────────────────────

_PROTOCOL_ANOMALY_CATEGORIES = {
    "Protocol Command Decode",
    "Generic Protocol Command Decode",
    "Decode of an RPC Query",
    "Bad-Unknown",
    "Attempted Information Leak",
}

_CHECKSUM_SIGNATURES = {
    "SURICATA STREAM bad", "checksum", "bad checksum",
}


class SuricataAnalyzer:
    """
    Runs Suricata in offline (-r) mode against a PCAP.

    Parameters
    ----------
    suricata_path : explicit path to suricata binary (auto-detected if None)
    rules_dir     : Suricata rules directory (auto-detected if None)
    timeout       : per-run timeout seconds (default 120)
    """

    def __init__(self,
                 suricata_path: str = None,
                 rules_dir:     str = None,
                 timeout:       int = 120) -> None:
        self._bin     = suricata_path or _find_suricata()
        self._rules   = rules_dir
        self._timeout = timeout

    def available(self) -> bool:
        return self._bin is not None and os.path.isfile(self._bin)

    def analyze(self, pcap_path: str) -> SuricataResult:
        result = SuricataResult(suricata_path=self._bin or "")

        if not self._bin:
            result.ok    = False
            result.error = ("suricata not found — install Suricata for IDS validation. "
                            "See: https://suricata.io/download/")
            return result

        if not os.path.isfile(pcap_path):
            result.ok    = False
            result.error = "PCAP file not found: %s" % pcap_path
            return result

        with tempfile.TemporaryDirectory(prefix="suricata_") as tmpdir:
            try:
                self._run_suricata(pcap_path, tmpdir)
                self._parse_eve_json(tmpdir, result)
                self._parse_stats_log(tmpdir, result)
            except subprocess.TimeoutExpired:
                result.error = "suricata timed out after %ds" % self._timeout
            except Exception as exc:
                result.error = str(exc)

        result.ok = result.all_pass() and not result.error
        return result

    # ── Run Suricata ──────────────────────────────────────────────────────────

    def _run_suricata(self, pcap_path: str, log_dir: str) -> None:
        cmd = [
            self._bin,
            "-r", pcap_path,
            "-l", log_dir,
            "--set", "app-layer.protocols.http.enabled=yes",
            "--set", "app-layer.protocols.tls.enabled=yes",
            "--set", "app-layer.protocols.dns.enabled=yes",
            "--set", "app-layer.protocols.ssh.enabled=yes",
        ]
        # Add rules directory if specified or auto-detect
        rules = self._find_rules()
        if rules:
            cmd += ["-S", rules]
        else:
            # Run without rules — protocol detection only, no alert matching
            cmd += ["--disable-detection"]

        subprocess.run(
            cmd,
            capture_output=True,
            timeout=self._timeout,
        )

    def _find_rules(self) -> Optional[str]:
        if self._rules and os.path.isfile(self._rules):
            return self._rules
        # Try common default locations
        candidates = [
            "/etc/suricata/rules/suricata.rules",
            "/var/lib/suricata/rules/suricata.rules",
            "/usr/share/suricata/rules/suricata.rules",
            r"C:\Program Files\Suricata\rules\suricata.rules",
        ]
        for p in candidates:
            if os.path.isfile(p):
                return p
        return None

    # ── Parse eve.json ────────────────────────────────────────────────────────

    def _parse_eve_json(self, log_dir: str, r: SuricataResult) -> None:
        eve_path = os.path.join(log_dir, "eve.json")
        if not os.path.isfile(eve_path):
            return

        protos = set()
        with open(eve_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    evt = json.loads(line)
                except json.JSONDecodeError:
                    continue

                event_type = evt.get("event_type", "")

                if event_type == "alert":
                    self._handle_alert(evt, r)

                elif event_type == "flow":
                    self._handle_flow(evt, r, protos)

                elif event_type == "http":
                    protos.add("HTTP")
                elif event_type == "tls":
                    protos.add("TLS")
                elif event_type == "dns":
                    protos.add("DNS")
                elif event_type == "ssh":
                    protos.add("SSH")
                elif event_type == "smtp":
                    protos.add("SMTP")
                elif event_type == "ftp":
                    protos.add("FTP")

        r.detected_protocols = sorted(protos)

    def _handle_alert(self, evt: dict, r: SuricataResult) -> None:
        alert = evt.get("alert", {})
        sig   = alert.get("signature", "")
        cat   = alert.get("category", "")
        sev   = int(alert.get("severity", 3))

        a = SuricataAlert(
            timestamp = evt.get("timestamp", ""),
            src_ip    = evt.get("src_ip", ""),
            dst_ip    = evt.get("dest_ip", ""),
            src_port  = evt.get("src_port", 0),
            dst_port  = evt.get("dest_port", 0),
            proto     = evt.get("proto", ""),
            signature = sig,
            category  = cat,
            severity  = sev,
            action    = alert.get("action", "allowed"),
            gid       = alert.get("gid", 0),
            sid       = alert.get("signature_id", 0),
            rev       = alert.get("rev", 0),
        )
        r.alerts.append(a)
        r.total_alerts += 1

        if sev == 1:
            r.high_severity_alerts += 1
        elif sev == 2:
            r.medium_severity_alerts += 1
        else:
            r.low_severity_alerts += 1

        if cat in _PROTOCOL_ANOMALY_CATEGORIES:
            r.protocol_anomaly_alerts += 1

        sig_lower = sig.lower()
        if any(k in sig_lower for k in ("checksum", "bad stream", "stream bad")):
            r.checksum_error_alerts += 1

    def _handle_flow(self, evt: dict, r: SuricataResult,
                     protos: set) -> None:
        app_proto = evt.get("app_proto", "failed")
        proto     = evt.get("proto", "").upper()
        flow_data = evt.get("flow", {})

        r.total_flows += 1

        flow = SuricataFlow(
            proto         = proto,
            app_proto     = app_proto,
            src_ip        = evt.get("src_ip", ""),
            dst_ip        = evt.get("dest_ip", ""),
            src_port      = evt.get("src_port", 0),
            dst_port      = evt.get("dest_port", 0),
            pkts_toserver = flow_data.get("pkts_toserver", 0),
            pkts_toclient = flow_data.get("pkts_toclient", 0),
            bytes_toserver= flow_data.get("bytes_toserver", 0),
            bytes_toclient= flow_data.get("bytes_toclient", 0),
        )
        r.flows.append(flow)

        # Track protocol counts
        key = app_proto if app_proto not in ("failed", "unknown", "") else proto
        r.protocol_flow_counts[key] = r.protocol_flow_counts.get(key, 0) + 1

        if app_proto not in ("failed", "unknown", ""):
            protos.add(app_proto.upper())

    # ── Parse stats.log ───────────────────────────────────────────────────────

    def _parse_stats_log(self, log_dir: str, r: SuricataResult) -> None:
        stats_path = os.path.join(log_dir, "stats.log")
        if not os.path.isfile(stats_path):
            return

        with open(stats_path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()

        def _extract(pattern: str) -> int:
            m = re.search(pattern, text)
            return int(m.group(1)) if m else 0

        import re
        r.decoder_packets = _extract(r'decoder\.pkts\s+\|\s+(\d+)')
        r.decoder_bytes   = _extract(r'decoder\.bytes\s+\|\s+(\d+)')
        r.decoder_ipv4    = _extract(r'decoder\.ipv4\s+\|\s+(\d+)')
        r.decoder_tcp     = _extract(r'decoder\.tcp\s+\|\s+(\d+)')
        r.decoder_udp     = _extract(r'decoder\.udp\s+\|\s+(\d+)')
