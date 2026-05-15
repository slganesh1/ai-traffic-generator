"""
tshark / Wireshark CLI Analyzer

Runs tshark against a PCAP file and extracts:
  - Protocol hierarchy statistics
  - Expert info (errors, warnings, notes)
  - Checksum errors (IP / TCP / UDP)
  - TCP stream count and reassembly status
  - Malformed packet count
  - Per-protocol packet counts and byte counts
  - HTTP / DNS / TLS specific stats (when detected)

tshark must be installed and on PATH.
  Linux/Mac: apt/brew install wireshark
  Windows:   https://www.wireshark.org/download.html  (includes tshark.exe)

All methods return structured dicts with a top-level "ok" key.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


# ── Tool discovery ─────────────────────────────────────────────────────────────

def _find_tshark() -> Optional[str]:
    """Locate tshark binary. Returns full path or None if not found."""
    for candidate in ["tshark", "tshark.exe"]:
        path = shutil.which(candidate)
        if path:
            return path
    # Common install locations on Windows
    win_paths = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ]
    for p in win_paths:
        if os.path.isfile(p):
            return p
    return None


def tshark_available() -> bool:
    return _find_tshark() is not None


def tshark_version() -> str:
    path = _find_tshark()
    if not path:
        return "not found"
    try:
        out = subprocess.check_output([path, "--version"],
                                       stderr=subprocess.DEVNULL,
                                       timeout=5).decode(errors="replace")
        return out.splitlines()[0] if out else "unknown"
    except Exception:
        return "error"


# ── Result dataclasses ─────────────────────────────────────────────────────────

@dataclass
class ExpertItem:
    severity:  str   # "Error" / "Warning" / "Note" / "Chat"
    group:     str
    message:   str
    count:     int   = 1


@dataclass
class TsharkResult:
    ok:                 bool = True
    tshark_path:        str  = ""
    error:              str  = ""

    # Frame counts
    total_frames:       int  = 0
    total_bytes:        int  = 0

    # Checksum errors
    ip_checksum_errors: int  = 0
    tcp_checksum_errors:int  = 0
    udp_checksum_errors:int  = 0
    checksum_ok:        bool = True

    # Protocol correctness
    malformed_packets:  int  = 0
    decode_errors:      int  = 0
    protocol_errors:    int  = 0
    protocols_ok:       bool = True

    # TCP reassembly
    tcp_streams:        int  = 0
    tcp_retransmissions:int  = 0
    tcp_out_of_order:   int  = 0
    tcp_lost_segments:  int  = 0
    reassembly_ok:      bool = True

    # Expert info
    expert_errors:      List[ExpertItem] = field(default_factory=list)
    expert_warnings:    List[ExpertItem] = field(default_factory=list)
    expert_notes:       List[ExpertItem] = field(default_factory=list)

    # Protocol hierarchy
    protocol_hierarchy: Dict[str, int]   = field(default_factory=dict)

    # Detected application protocols
    detected_protocols: List[str]        = field(default_factory=list)

    def summary(self) -> str:
        status = "PASS" if self.all_pass() else "FAIL"
        lines = [
            "TsharkResult [%s]" % status,
            "  Frames         : %d (%d bytes)" % (self.total_frames, self.total_bytes),
            "  Checksums      : %s  (IP:%d  TCP:%d  UDP:%d errors)" % (
                "OK" if self.checksum_ok else "FAIL",
                self.ip_checksum_errors, self.tcp_checksum_errors, self.udp_checksum_errors,
            ),
            "  Protocol decode: %s  (malformed:%d  errors:%d)" % (
                "OK" if self.protocols_ok else "FAIL",
                self.malformed_packets, self.decode_errors,
            ),
            "  TCP reassembly : %s  (streams:%d  retransmit:%d  OOO:%d)" % (
                "OK" if self.reassembly_ok else "FAIL",
                self.tcp_streams, self.tcp_retransmissions, self.tcp_out_of_order,
            ),
            "  Expert errors  : %d" % len(self.expert_errors),
            "  Expert warnings: %d" % len(self.expert_warnings),
            "  Protocols      : %s" % ", ".join(sorted(self.detected_protocols)),
        ]
        if self.expert_errors:
            lines.append("  Error details:")
            for e in self.expert_errors[:5]:
                lines.append("    [%s] %s" % (e.severity, e.message))
        return "\n".join(lines)

    def all_pass(self) -> bool:
        return (
            self.checksum_ok and
            self.protocols_ok and
            self.reassembly_ok and
            len(self.expert_errors) == 0
        )

    def to_dict(self) -> dict:
        return {
            "ok":                   self.all_pass(),
            "total_frames":         self.total_frames,
            "total_bytes":          self.total_bytes,
            "checksum_ok":          self.checksum_ok,
            "ip_checksum_errors":   self.ip_checksum_errors,
            "tcp_checksum_errors":  self.tcp_checksum_errors,
            "udp_checksum_errors":  self.udp_checksum_errors,
            "protocols_ok":         self.protocols_ok,
            "malformed_packets":    self.malformed_packets,
            "decode_errors":        self.decode_errors,
            "tcp_streams":          self.tcp_streams,
            "tcp_retransmissions":  self.tcp_retransmissions,
            "tcp_out_of_order":     self.tcp_out_of_order,
            "reassembly_ok":        self.reassembly_ok,
            "expert_errors":        [vars(e) for e in self.expert_errors],
            "expert_warnings":      [vars(e) for e in self.expert_warnings],
            "protocol_hierarchy":   self.protocol_hierarchy,
            "detected_protocols":   self.detected_protocols,
            "error":                self.error,
        }


# ── TsharkAnalyzer ────────────────────────────────────────────────────────────

class TsharkAnalyzer:
    """
    Run tshark checks against a PCAP file.

    Parameters
    ----------
    tshark_path  : explicit tshark binary path (auto-detected if None)
    timeout      : per-command timeout in seconds (default 60)
    """

    def __init__(self, tshark_path: str = None, timeout: int = 60) -> None:
        self._bin     = tshark_path or _find_tshark()
        self._timeout = timeout

    def available(self) -> bool:
        return self._bin is not None and os.path.isfile(self._bin)

    def analyze(self, pcap_path: str) -> TsharkResult:
        """
        Run all tshark checks on a PCAP file.

        Returns a TsharkResult with pass/fail per dimension.
        """
        result = TsharkResult(tshark_path=self._bin or "")

        if not self._bin:
            result.ok    = False
            result.error = "tshark not found — install Wireshark to enable PCAP validation"
            return result

        if not os.path.isfile(pcap_path):
            result.ok    = False
            result.error = "PCAP file not found: %s" % pcap_path
            return result

        try:
            self._check_frame_count(pcap_path, result)
            self._check_checksums(pcap_path, result)
            self._check_expert_info(pcap_path, result)
            self._check_tcp_analysis(pcap_path, result)
            self._check_protocol_hierarchy(pcap_path, result)
            self._derive_pass_fail(result)
        except Exception as exc:
            result.ok    = False
            result.error = str(exc)

        return result

    # ── Individual checks ──────────────────────────────────────────────────────

    def _run(self, args: List[str], pcap: str) -> str:
        """Run tshark with args and return stdout as string."""
        cmd = [self._bin, "-r", pcap] + args
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=self._timeout,
        )
        return proc.stdout.decode(errors="replace")

    def _check_frame_count(self, pcap: str, r: TsharkResult) -> None:
        """Total frames and bytes."""
        out = self._run([
            "-q", "-z", "io,stat,0",
        ], pcap)
        # Parse: "| 1234    1234567 |"
        for line in out.splitlines():
            m = re.search(r'\|\s*(\d+)\s+(\d+)\s*\|', line)
            if m and int(m.group(1)) > 0:
                r.total_frames = int(m.group(1))
                r.total_bytes  = int(m.group(2))
                break
        # Fallback: count frames directly
        if r.total_frames == 0:
            out2 = self._run(["-T", "fields", "-e", "frame.number"], pcap)
            frames = [l.strip() for l in out2.splitlines() if l.strip().isdigit()]
            r.total_frames = len(frames)

    def _check_checksums(self, pcap: str, r: TsharkResult) -> None:
        """Count checksum errors per layer."""
        filters = [
            ("ip_checksum_errors",  "ip.checksum_bad == 1"),
            ("tcp_checksum_errors", "tcp.checksum_bad == 1"),
            ("udp_checksum_errors", "udp.checksum_bad == 1"),
        ]
        for attr, filt in filters:
            out = self._run(["-Y", filt, "-T", "fields", "-e", "frame.number"], pcap)
            count = len([l for l in out.splitlines() if l.strip().isdigit()])
            setattr(r, attr, count)

    def _check_expert_info(self, pcap: str, r: TsharkResult) -> None:
        """
        Collect expert info items.
        Uses tshark -z expert (Wireshark 2.x+) or -Y _ws.expert.
        """
        # Method 1: -z expert,warn (gives structured output)
        out = self._run(["-q", "-z", "expert,warn"], pcap)
        self._parse_expert_output(out, r)

        # Method 2: field extraction for malformed packets
        out2 = self._run([
            "-Y", "_ws.malformed",
            "-T", "fields",
            "-e", "frame.number",
            "-e", "_ws.expert.message",
        ], pcap)
        count = len([l for l in out2.splitlines() if l.strip()])
        r.malformed_packets = max(r.malformed_packets, count)

    def _parse_expert_output(self, text: str, r: TsharkResult) -> None:
        """
        Parse -z expert,warn output.
        Format:
            Expert Information (Errors=N, Warnings=N, Notes=N, Chats=N):
            Errors (N)
            Group    Protocol   Summary
            -------- ---------- -------
            Malformed     TCP   ...
        """
        current_sev = ""
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("=") or line.startswith("-"):
                continue
            if line.startswith("Errors"):
                current_sev = "Error"
                m = re.search(r'\((\d+)\)', line)
                if m:
                    r.decode_errors = int(m.group(1))
            elif line.startswith("Warnings"):
                current_sev = "Warning"
            elif line.startswith("Notes"):
                current_sev = "Note"
            elif line.startswith("Chats"):
                current_sev = "Chat"
            elif current_sev and not line.startswith("Group"):
                parts = line.split(None, 2)
                if len(parts) >= 2:
                    item = ExpertItem(
                        severity = current_sev,
                        group    = parts[0] if len(parts) > 1 else "",
                        message  = parts[-1],
                    )
                    if current_sev == "Error":
                        r.expert_errors.append(item)
                    elif current_sev == "Warning":
                        r.expert_warnings.append(item)
                    else:
                        r.expert_notes.append(item)

    def _check_tcp_analysis(self, pcap: str, r: TsharkResult) -> None:
        """TCP stream count, retransmissions, OOO segments."""
        # Stream count
        out = self._run(["-q", "-z", "conv,tcp"], pcap)
        streams = 0
        in_table = False
        for line in out.splitlines():
            if "TCP Conversations" in line:
                in_table = True
                continue
            if in_table and re.match(r'\s*\d+\.\d+', line):
                streams += 1
        r.tcp_streams = streams

        # Retransmissions
        out = self._run([
            "-Y", "tcp.analysis.retransmission",
            "-T", "fields", "-e", "frame.number",
        ], pcap)
        r.tcp_retransmissions = len([l for l in out.splitlines() if l.strip().isdigit()])

        # Out-of-order
        out = self._run([
            "-Y", "tcp.analysis.out_of_order",
            "-T", "fields", "-e", "frame.number",
        ], pcap)
        r.tcp_out_of_order = len([l for l in out.splitlines() if l.strip().isdigit()])

        # Lost segments
        out = self._run([
            "-Y", "tcp.analysis.lost_segment",
            "-T", "fields", "-e", "frame.number",
        ], pcap)
        r.tcp_lost_segments = len([l for l in out.splitlines() if l.strip().isdigit()])

    def _check_protocol_hierarchy(self, pcap: str, r: TsharkResult) -> None:
        """Extract protocol hierarchy stats."""
        out = self._run(["-q", "-z", "io,phs"], pcap)
        protos = set()
        for line in out.splitlines():
            # "eth                              frames:123 bytes:456"
            m = re.match(r'\s*([\w/\-\.]+)\s+frames:(\d+)', line)
            if m:
                proto = m.group(1).lower()
                count = int(m.group(2))
                r.protocol_hierarchy[proto] = count
                protos.add(proto.upper())
        # Application-layer protocols
        app_protos = {
            p for p in protos
            if p not in {"ETH", "IP", "TCP", "UDP", "FRAME", "DATA-TEXT-LINES",
                         "DATA", "SSL", "TLS"}
        }
        r.detected_protocols = sorted(app_protos)

    def _derive_pass_fail(self, r: TsharkResult) -> None:
        """Set pass/fail booleans from counts."""
        r.checksum_ok  = (r.ip_checksum_errors == 0 and
                          r.tcp_checksum_errors == 0 and
                          r.udp_checksum_errors == 0)
        r.protocols_ok = (r.malformed_packets == 0 and r.decode_errors == 0)
        r.reassembly_ok= (r.tcp_retransmissions == 0 and
                          r.tcp_lost_segments == 0)
        r.ok           = r.all_pass()
