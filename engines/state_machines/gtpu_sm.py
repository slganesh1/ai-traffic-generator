"""
GTP-U User Plane Engine — 3GPP TS 29.281

Streams G-PDU packets to a UPF/SGW on UDP port 2152, each carrying
a simulated inner IPv4 datagram (UE → internet traffic).

State diagram
─────────────
  IDLE
    │  socket.bind()
    ▼
  BINDING
    │  ready to send
    ▼
  STREAMING ──── send G-PDU loop (rate-limited) ────▶ STREAMING
    │  all packets sent or duration elapsed
    ▼
  COMPLETED
    │  (on any socket error)
    ▼
  ERROR

Integration modes
─────────────────
1. Standalone
     engine = GTPUEngine(upf_ip="10.0.0.1", upf_teid=0xABCD1234,
                         ue_ip="10.45.0.2")
     result = engine.run_stream()
   Provide upf_ip + upf_teid directly (e.g. from manual config / attack mode).

2. Chained (full LTE/5G data session)
     # GTPv2StateMachine establishes the bearer and calls back at ESTABLISHED:
     def _on_established(sm):
         GTPUEngine(upf_ip    = sm.sgw_ip_u or sm.sgw_ip,
                    upf_teid  = sm.sgw_teid_u or sm.sgw_teid_c,
                    ue_ip     = sm.ue_ip,
                    ...).run_stream()

     sm = GTPv2StateMachine(...)
     sm.run_full_flow(on_established=_on_established)

   The callback is called after ESTABLISHED (Modify Bearer Response OK) and
   returns before Delete Session — so user-plane data flows during the session.

Traffic types
─────────────
  "udp"   — generic IPv4/UDP datagram with configurable payload size
  "icmp"  — IPv4/ICMP Echo Request (simulates UE ping to remote_ip)
  "dns"   — IPv4/UDP DNS A-query to dns_ip (default 8.8.8.8)

Rate control
────────────
  pps=50 means the engine sleeps max(0, next_due - now) between packets.
  Drift-free: computes absolute due-time rather than sleeping a fixed interval.

KPIs (GTPUStreamResult)
────────────────────────
  packets_sent   — G-PDU packets successfully sent
  bytes_sent     — total bytes on the wire (GTP-U header + inner IP)
  duration_ms    — wall-clock from STREAMING start to COMPLETED
  pps_actual     — packets_sent / (duration_ms / 1000)
  teid           — UPF TEID used for this stream
  traffic_type   — "udp" | "icmp" | "dns"
"""

import random
import socket
import time
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture
from .base import log_transition
from engines.protocols.gtpu import (
    GTPU_PORT,
    build_gpdu,
    build_inner_udp,
    build_inner_icmp_echo,
    build_inner_dns_query,
)


# ── State enum ────────────────────────────────────────────────────────────────

class GTPUState(Enum):
    IDLE      = "IDLE"
    BINDING   = "BINDING"
    STREAMING = "STREAMING"
    COMPLETED = "COMPLETED"
    ERROR     = "ERROR"


# ── Stream result ─────────────────────────────────────────────────────────────

@dataclass
class GTPUStreamResult:
    ue_id:        str
    teid:         int
    upf_ip:       str
    state:        str
    ok:           bool
    packets_sent: int   = 0
    bytes_sent:   int   = 0
    duration_ms:  float = 0.0
    pps_actual:   float = 0.0
    traffic_type: str   = "udp"
    error:        str   = ""

    def as_dict(self) -> dict:
        return {
            "ue_id":        self.ue_id,
            "teid":         f"0x{self.teid:08X}",
            "upf_ip":       self.upf_ip,
            "state":        self.state,
            "ok":           self.ok,
            "packets_sent": self.packets_sent,
            "bytes_sent":   self.bytes_sent,
            "duration_ms":  round(self.duration_ms, 1),
            "pps_actual":   round(self.pps_actual, 1),
            "traffic_type": self.traffic_type,
            "error":        self.error,
        }


# ── GTP-U Engine ──────────────────────────────────────────────────────────────

class GTPUEngine:
    """
    GTP-U user-plane streaming engine.

    Parameters
    ----------
    upf_ip       : UPF / SGW U-plane IP address
    upf_teid     : UPF / SGW U-plane TEID (from F-TEID bearer context IE)
    ue_ip        : Simulated UE IP (source address in inner IPv4 packets)
    remote_ip    : Destination IP in inner packets (default: 8.8.8.8)
    dns_ip       : DNS server for "dns" traffic type (default: 8.8.8.8)
    pps          : Target send rate in packets/second (default: 50)
    duration_s   : Stream duration in seconds; 0 → use packet_count
    packet_count : Packets to send when duration_s == 0 (default: 100)
    traffic_type : "udp" | "icmp" | "dns"
    payload_size : Inner UDP payload bytes for "udp" type (default: 100)
    use_seq      : Include GTP-U sequence numbers (default: False)
    strict       : True → raise on error; False → return error result
    ue_id        : Label for log lines
    """

    COMPONENT = "GTP-U"

    def __init__(self,
                 upf_ip:       str,
                 upf_teid:     int,
                 ue_ip:        str   = "10.0.0.1",
                 remote_ip:    str   = "8.8.8.8",
                 dns_ip:       str   = "8.8.8.8",
                 pps:          float = 50.0,
                 duration_s:   float = 0.0,
                 packet_count: int   = 100,
                 traffic_type: str   = "udp",
                 payload_size: int   = 100,
                 use_seq:      bool  = False,
                 strict:       bool  = False,
                 ue_id:        str   = "ue0"):

        self.upf_ip       = upf_ip
        self.upf_teid     = upf_teid
        self.ue_ip        = ue_ip
        self.remote_ip    = remote_ip
        self.dns_ip       = dns_ip
        self.pps          = max(0.1, pps)
        self.duration_s   = duration_s
        self.packet_count = max(1, packet_count)
        self.traffic_type = traffic_type.lower()
        self.payload_size = max(1, payload_size)
        self.use_seq      = use_seq
        self.strict       = strict
        self.ue_id        = ue_id

        self.state  = GTPUState.IDLE
        self._sock: Optional[socket.socket] = None
        self._seq   = 0

    # ── Public API ─────────────────────────────────────────────────────────────

    def run_stream(self) -> GTPUStreamResult:
        """
        Open a UDP socket, stream G-PDU packets to the UPF, close.
        Returns GTPUStreamResult with per-stream KPIs.
        """
        result = GTPUStreamResult(
            ue_id        = self.ue_id,
            teid         = self.upf_teid,
            upf_ip       = self.upf_ip,
            state        = GTPUState.COMPLETED.value,
            ok           = False,
            traffic_type = self.traffic_type,
        )

        try:
            if not self._bind():
                result.state = GTPUState.ERROR.value
                result.error = "socket bind failed"
                return result

            pkts, bts, dur = self._stream()

            result.packets_sent = pkts
            result.bytes_sent   = bts
            result.duration_ms  = dur
            result.pps_actual   = round(pkts / (dur / 1000), 1) if dur > 0 else 0.0
            result.ok           = (pkts > 0)
            result.state        = GTPUState.COMPLETED.value
            self._set_state(GTPUState.COMPLETED,
                            f"sent={pkts} bytes={bts} "
                            f"pps={result.pps_actual:.1f} dur={dur:.0f}ms")

        except Exception as exc:
            result.state = GTPUState.ERROR.value
            result.error = str(exc)
            self._set_state(GTPUState.ERROR, str(exc))
            log("ERROR", self.COMPONENT, f"[{self.ue_id}] {exc}")
            if self.strict:
                raise

        finally:
            self._close()

        return result

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _set_state(self, new: GTPUState, detail: str = "") -> None:
        log_transition(self.COMPONENT, self.ue_id,
                       self.state.value, new.value, detail)
        self.state = new

    def _bind(self) -> bool:
        """Create and bind the UDP socket to an ephemeral local port."""
        self._set_state(GTPUState.BINDING,
                        f"→ {self.upf_ip}:{GTPU_PORT} "
                        f"TEID=0x{self.upf_teid:08X}")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 0))
            sock.connect((self.upf_ip, GTPU_PORT))
            sock.settimeout(5.0)
            self._sock = sock
            self._set_state(GTPUState.STREAMING,
                            f"type={self.traffic_type} "
                            f"pps={self.pps}")
            return True
        except OSError as exc:
            log("ERROR", self.COMPONENT,
                f"[{self.ue_id}] bind failed: {exc}")
            if self.strict:
                raise
            return False

    def _stream(self) -> tuple[int, int, float]:
        """
        Send loop — returns (packets_sent, bytes_sent, duration_ms).

        Rate control: drift-free absolute due-time scheduling.
        Each packet is due at t_start + (n / pps) so error does not accumulate.
        """
        interval   = 1.0 / self.pps
        t_start    = time.monotonic()
        use_dur    = self.duration_s > 0
        deadline   = t_start + self.duration_s if use_dur else None
        target_n   = self.packet_count

        packets_sent = 0
        bytes_sent   = 0
        n            = 0

        while True:
            # Stopping condition
            if use_dur:
                if time.monotonic() >= deadline:
                    break
            else:
                if n >= target_n:
                    break

            # Build inner + G-PDU
            inner   = self._build_inner(n)
            self._seq = (self._seq + 1) & 0xFFFF
            gpdu    = build_gpdu(self.upf_teid, inner,
                                  seq=self._seq if self.use_seq else 0)

            try:
                self._sock.send(gpdu)
                packets_sent += 1
                bytes_sent   += len(gpdu)
                increment_packets()
            except OSError as exc:
                log("WARNING", self.COMPONENT,
                    f"[{self.ue_id}] send error at pkt {n}: {exc}")
                if self.strict:
                    raise
                break

            n += 1

            # Drift-free rate control
            next_due = t_start + n * interval
            sleep_s  = next_due - time.monotonic()
            if sleep_s > 0:
                time.sleep(sleep_s)

        duration_ms = (time.monotonic() - t_start) * 1000

        if packets_sent > 0:
            # Capture summary (not every packet — avoid log flooding)
            capture(
                f"GTP-U stream: {packets_sent} G-PDUs → {self.upf_ip} "
                f"TEID=0x{self.upf_teid:08X} type={self.traffic_type}".encode(),
                f"GTP-U stream summary for {self.ue_id}",
            )

        return packets_sent, bytes_sent, duration_ms

    def _build_inner(self, n: int) -> bytes:
        """Build one inner IPv4 packet for iteration n."""
        if self.traffic_type == "icmp":
            return build_inner_icmp_echo(
                src_ip     = self.ue_ip,
                dst_ip     = self.remote_ip,
                identifier = hash(self.ue_id) & 0xFFFF,
                seq        = n & 0xFFFF,
            )

        if self.traffic_type == "dns":
            return build_inner_dns_query(
                src_ip = self.ue_ip,
                dns_ip = self.dns_ip,
            )

        # Default: "udp" — generic payload
        payload  = bytes([n & 0xFF]) * self.payload_size
        src_port = random.randint(49152, 65535)
        return build_inner_udp(
            src_ip   = self.ue_ip,
            dst_ip   = self.remote_ip,
            src_port = src_port,
            dst_port = 12345,
            payload  = payload,
        )

    def _close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
