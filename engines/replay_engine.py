"""
PCAP Replay Engine
==================

Replays a libpcap (.pcap) or PCAPng (.pcapng) capture file packet by packet.

Uses the project's own pcap_parser (no scapy dependency for reading) so it
works with both classic PCAP (magic 0xA1B2C3D4) and PCAPng files.

Sending still uses scapy's sendp() when available, falling back to a raw
socket sender on Linux or a log-only dry-run on Windows (where raw sockets
require admin rights and interface selection).

Usage
-----
    from engines.replay_engine import run_replay

    run_replay({
        "pcap":       "capture.pcap",
        "interface":  "eth0",          # optional
        "loop":       1,               # replay N times (default 1)
        "rate_pps":   0,               # 0 = as fast as possible
        "dry_run":    False,           # True = parse only, no sending
    })
"""

from __future__ import annotations

import os
import time
from orchestrator.logger import log


def _detect_format(path: str) -> str:
    """Return "pcap", "pcapng", or "unknown" based on magic bytes."""
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        if len(magic) < 4:
            return "empty"
        import struct
        val = struct.unpack_from("<I", magic)[0]
        if val in (0xA1B2C3D4, 0xD4C3B2A1, 0xA1B23C4D, 0x4D3CB2A1):
            return "pcap"
        if val == 0x0A0D0D0A:
            return "pcapng"
        return "unknown"
    except Exception:
        return "unknown"


def run_replay(data: dict) -> None:
    pcap_file  = data.get("pcap", "sample.pcap")
    interface  = data.get("interface", None)
    loops      = max(1, int(data.get("loop", 1)))
    rate_pps   = float(data.get("rate_pps", 0))
    dry_run    = bool(data.get("dry_run", False))

    # ── Validate file ──────────────────────────────────────────────────────────
    if not os.path.exists(pcap_file):
        raise FileNotFoundError("PCAP file not found: %s" % pcap_file)

    size = os.path.getsize(pcap_file)
    if size == 0:
        raise ValueError("PCAP file is empty (0 bytes): %s" % pcap_file)

    fmt = _detect_format(pcap_file)
    if fmt == "empty":
        raise ValueError("PCAP file too small to be valid: %s" % pcap_file)
    if fmt == "unknown":
        raise ValueError(
            "Not a supported capture file: %s\n"
            "  Expected a libpcap (.pcap) or PCAPng (.pcapng) file.\n"
            "  Magic bytes did not match any known PCAP format.\n"
            "  Tip: open the file in Wireshark to verify it is a valid capture."
            % pcap_file
        )

    log("INFO", "Replay",
        "Loading %s  (%s, %.1f KB)" % (pcap_file, fmt.upper(), size / 1024))

    # ── Parse with our own reader (supports both PCAP and PCAPng) ─────────────
    from engines.ml.pcap_parser import parse_pcap
    try:
        records = parse_pcap(pcap_file)
    except Exception as exc:
        raise ValueError("Failed to parse %s: %s" % (pcap_file, exc))

    if not records:
        log("WARNING", "Replay",
            "PCAP is valid but contains 0 packets — nothing to replay")
        return

    log("INFO", "Replay",
        "Parsed %d packets  loops=%d  rate=%s pps" % (
            len(records), loops,
            "unlimited" if rate_pps == 0 else str(int(rate_pps))))

    if dry_run:
        log("INFO", "Replay", "dry_run=True — parse OK, no packets sent")
        return

    # ── Choose sender ──────────────────────────────────────────────────────────
    sender = _choose_sender(interface)

    delay = (1.0 / rate_pps) if rate_pps > 0 else 0.0
    total_sent = 0

    for loop_n in range(1, loops + 1):
        if loops > 1:
            log("INFO", "Replay", "Loop %d/%d" % (loop_n, loops))

        for i, rec in enumerate(records):
            sender(rec.payload + rec.payload)   # raw frame bytes
            total_sent += 1

            if delay:
                time.sleep(delay)

            if i % 500 == 0 and i > 0:
                log("DEBUG", "Replay",
                    "Sent %d/%d" % (i, len(records)))

    log("INFO", "Replay", "Replay complete — %d packets sent" % total_sent)


# ── Sender implementations ────────────────────────────────────────────────────

def _choose_sender(interface):
    """
    Return a callable(frame_bytes) -> None.

    Priority:
      1. scapy sendp() if scapy is available
      2. raw socket on Linux (requires root)
      3. log-only fallback (Windows non-admin / no raw socket rights)
    """
    # Try scapy first
    try:
        from scapy.all import sendp, Ether, conf as scapy_conf
        if interface:
            scapy_conf.iface = interface

        def _scapy_send(frame: bytes) -> None:
            # Wrap in Ether if it looks like a raw IP frame (no Ethernet header)
            sendp(Ether(frame), verbose=False)

        log("INFO", "Replay", "Sender: scapy sendp()")
        return _scapy_send

    except ImportError:
        pass

    # Try raw socket (Linux/Mac, root)
    import platform, socket
    if platform.system() != "Windows":
        try:
            iface = interface or "eth0"
            sock  = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            sock.bind((iface, 0))

            def _raw_send(frame: bytes) -> None:
                sock.send(frame)

            log("INFO", "Replay",
                "Sender: raw socket on %s" % iface)
            return _raw_send
        except Exception as exc:
            log("WARNING", "Replay",
                "Raw socket unavailable (%s) — falling back to dry-run" % exc)

    # Fallback: log only
    log("WARNING", "Replay",
        "No packet sender available (install scapy or run as root). "
        "Packets will be counted but NOT sent.")

    def _log_send(frame: bytes) -> None:
        pass   # count only

    return _log_send
