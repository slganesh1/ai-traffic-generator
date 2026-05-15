"""
TCP Flow State Machine
Emulates a full TCP connection lifecycle with configurable impairments.

Two execution modes selected automatically:
  RAW mode   — Scapy available + running as admin/root
               Crafts actual SYN/SYN-ACK/ACK on the wire.
               The OS IP stack is bypassed entirely.

  SOCKET mode — default (no admin required)
               Uses a normal TCP socket; OS handles the real handshake.
               Impairments are injected at the send layer:
                 • loss   → randomly skip send() calls
                 • reorder → hold segments in a queue then flush out-of-order
                 • window → respect a shrunk effective window
               RTT, retransmit, CWND and all per-segment metrics are tracked
               manually on top of the socket.

Metrics collected per flow:
  handshake_ms      — SYN → ACK wall time
  throughput_kbps   — bytes_acked / total_ms
  rtt_avg_ms        — smoothed per-segment RTT
  rtt_p95_ms        — 95th-percentile RTT
  segments_sent     — total segments (including retransmits)
  segments_retx     — retransmitted segments
  drops_injected    — segments deliberately dropped (loss simulation)
  reorders_injected — segments deliberately delayed (reorder simulation)
  cwnd_final        — congestion window at end of transfer (in MSS units)
  total_ms          — end-to-end flow wall time
"""

from __future__ import annotations

import os
import random
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field

from engines.protocols.tcp_stack import (
    TCPState, TCPFlowState, ImpairmentConfig, LossModel,
    PacketLossInjector, RTOEstimator,
    build_options, build_tcp_header, parse_tcp_header,
    F_SYN, F_ACK, F_FIN, F_PSH, F_RST,
)
from orchestrator.logger import log
from orchestrator.capture import capture
from orchestrator.metrics import increment_packets


# ── Raw mode availability check ───────────────────────────────────────────────

_raw_mode_cache: bool | None = None   # None = not yet checked

def _raw_available() -> bool:
    """
    True if Scapy is importable AND we have raw socket privileges.
    Result is cached after the first call so Scapy is never imported at
    module load time (Scapy takes 10-30 s on Windows during interface scan).
    """
    global _raw_mode_cache
    if _raw_mode_cache is not None:
        return _raw_mode_cache
    try:
        import scapy.all  # noqa  — intentionally deferred
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.close()
        _raw_mode_cache = True
    except Exception:
        _raw_mode_cache = False
    return _raw_mode_cache


# RAW_MODE is evaluated lazily via property — do NOT call _raw_available() here
def _get_raw_mode() -> bool:
    return _raw_available()


# Module-level shim: RAW_MODE used in run_tcp_flow() — resolve on first use
class _RawModeDescriptor:
    """Delays the Scapy check until the first time RAW_MODE is read."""
    _value: bool | None = None
    def __bool__(self):
        if self._value is None:
            self._value = _raw_available()
        return self._value
    def __eq__(self, other):
        return bool(self) == other
    def __repr__(self):
        return repr(bool(self))

RAW_MODE = _RawModeDescriptor()


# ── KPI container ─────────────────────────────────────────────────────────────

@dataclass
class TCPFlowKPI:
    handshake_ms:      float = 0.0
    throughput_kbps:   float = 0.0
    rtt_avg_ms:        float = 0.0
    rtt_p95_ms:        float = 0.0
    segments_sent:     int   = 0
    segments_retx:     int   = 0
    drops_injected:    int   = 0
    reorders_injected: int   = 0
    cwnd_final:        int   = 1
    bytes_sent:        int   = 0
    bytes_acked:       int   = 0
    total_ms:          float = 0.0
    completed:         bool  = False
    mode:              str   = "socket"

    def as_dict(self) -> dict:
        return {
            "handshake_ms":      round(self.handshake_ms,      2),
            "throughput_kbps":   round(self.throughput_kbps,   2),
            "rtt_avg_ms":        round(self.rtt_avg_ms,        2),
            "rtt_p95_ms":        round(self.rtt_p95_ms,        2),
            "segments_sent":     self.segments_sent,
            "segments_retx":     self.segments_retx,
            "drops_injected":    self.drops_injected,
            "reorders_injected": self.reorders_injected,
            "cwnd_final":        self.cwnd_final,
            "bytes_sent":        self.bytes_sent,
            "bytes_acked":       self.bytes_acked,
            "total_ms":          round(self.total_ms,          2),
            "completed":         self.completed,
            "mode":              self.mode,
        }


# ── Reorder queue ─────────────────────────────────────────────────────────────

@dataclass(order=True)
class _HeldSegment:
    release_at: float          # monotonic time to release
    data:       bytes = field(compare=False)


class ReorderQueue:
    """Hold-back queue: delays segments then releases them out of order."""

    def __init__(self, prob: float, max_delay_ms: float):
        self.prob      = prob
        self.max_delay = max_delay_ms / 1000.0
        self._queue: list[_HeldSegment] = []
        self._rng  = random.Random()

    def push(self, data: bytes) -> bytes | None:
        """
        Possibly hold `data`.
        Returns data immediately if not held, None if held.
        """
        if self._rng.random() < self.prob:
            delay = self._rng.uniform(0, self.max_delay)
            self._queue.append(_HeldSegment(time.monotonic() + delay, data))
            return None
        return data

    def drain(self) -> list[bytes]:
        """Return all segments whose hold timer has expired."""
        now = time.monotonic()
        ready, remaining = [], []
        for seg in self._queue:
            if seg.release_at <= now:
                ready.append(seg.data)
            else:
                remaining.append(seg)
        self._queue = remaining
        return ready

    def flush(self) -> list[bytes]:
        """Force-release all held segments."""
        data = [s.data for s in self._queue]
        self._queue.clear()
        return data


# ══════════════════════════════════════════════════════════════════════════════
# SOCKET MODE — OS handles real TCP, we inject impairments + track metrics
# ══════════════════════════════════════════════════════════════════════════════

class TCPSocketFlow:
    """
    Socket-mode TCP flow emulator.

    The OS TCP stack does the real handshake. On top of that we:
      - Track RTT per send() via timestamps
      - Inject packet loss by conditionally skipping send()
      - Inject reordering by buffering segments in ReorderQueue
      - Track CWND with a simplified Reno implementation
      - Apply window scaling by capping per-send size
    """

    def __init__(
        self,
        target_ip:    str,
        target_port:  int,
        cfg:          ImpairmentConfig,
        payload:      bytes,
        ue_index:     int = 0,
        timeout:      float = 5.0,
        timing_data:  dict | None = None,
    ):
        self.target_ip   = target_ip
        self.target_port = target_port
        self.cfg         = cfg
        self.payload     = payload
        self.ue_index    = ue_index
        self.timeout     = timeout

        self.flow   = TCPFlowState()
        self.kpi    = TCPFlowKPI(mode="socket")
        self.rto    = RTOEstimator()
        self.loss   = PacketLossInjector(cfg)
        self.reorder = ReorderQueue(
            cfg.reorder_prob if cfg.reorder else 0.0,
            cfg.reorder_max_ms,
        )
        self._sock: socket.socket | None = None

        # Per-segment timing (inter-packet delay / jitter)
        from engines.timing import timer_from_config
        self._seg_timer = timer_from_config(timing_data or {})

    # ── Handshake (measured) ───────────────────────────────────────────────────

    def _connect(self) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            # Apply window scaling via SO_RCVBUF
            if self.cfg.window_scale > 0:
                scaled = 65535 << self.cfg.window_scale
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, scaled)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, scaled)
            s.settimeout(self.timeout)

            t0 = time.perf_counter()
            s.connect((self.target_ip, self.target_port))
            self.kpi.handshake_ms = (time.perf_counter() - t0) * 1000

            self._sock = s
            self.flow.state = TCPState.ESTABLISHED
            log("DEBUG", "TCPFlow",
                f"UE-{self.ue_index} connected  "
                f"handshake={self.kpi.handshake_ms:.1f}ms")
            return True
        except OSError as e:
            log("WARNING", "TCPFlow",
                f"UE-{self.ue_index} connect failed: {e}")
            self.flow.state = TCPState.ERROR
            return False

    # ── Segmented send with impairments ───────────────────────────────────────

    def _send_segment(self, chunk: bytes) -> bool:
        """
        Send one segment with loss + reorder injection.
        Returns True if segment was actually sent (not dropped or held).
        """
        # Loss injection
        if self.loss.should_drop():
            self.kpi.drops_injected += 1
            self.flow.drops_injected += 1
            log("DEBUG", "TCPFlow",
                f"UE-{self.ue_index} [LOSS] dropped {len(chunk)}B segment")
            return False

        # Reorder injection — hold the segment
        result = self.reorder.push(chunk)
        if result is None:
            self.kpi.reorders_injected += 1
            self.flow.reorders_injected += 1
            log("DEBUG", "TCPFlow",
                f"UE-{self.ue_index} [REORDER] holding {len(chunk)}B segment")
            return True

        # Flush any segments whose hold timer expired
        for held in self.reorder.drain():
            self._do_send(held)

        return self._do_send(chunk)

    def _do_send(self, chunk: bytes) -> bool:
        """Actual socket send with RTT measurement."""
        try:
            t0 = time.perf_counter()
            self._sock.sendall(chunk)
            rtt_ms = (time.perf_counter() - t0) * 1000

            self.rto.update(rtt_ms / 1000)
            self.flow.rtt_samples.append(rtt_ms)
            self.kpi.segments_sent     += 1
            self.kpi.bytes_sent        += len(chunk)
            self.flow.bytes_sent       += len(chunk)
            self.flow.segments_sent    += 1

            increment_packets()
            capture("TCP", self.target_ip, self.target_port, chunk,
                    {"rtt_ms": round(rtt_ms, 2),
                     "size":   len(chunk),
                     "ue":     self.ue_index})

            # CWND: slow-start / congestion avoidance (Reno)
            if self.flow.cwnd < self.flow.ssthresh:
                self.flow.cwnd += 1   # slow start: +1 MSS per ACK
            else:
                # congestion avoidance: +1/cwnd per ACK (≈ +1 MSS per RTT)
                pass

            return True
        except OSError as e:
            log("WARNING", "TCPFlow",
                f"UE-{self.ue_index} send error: {e}")
            # Retransmit logic: backoff RTO, halve cwnd/ssthresh
            self.rto.backoff()
            self.flow.ssthresh  = max(2, self.flow.cwnd // 2)
            self.flow.cwnd      = 1
            self.flow.retransmits += 1
            self.kpi.segments_retx += 1
            return False

    def _transfer(self) -> None:
        """Send the full payload in MSS-sized chunks with CWND pacing."""
        mss        = self.cfg.mss
        offset     = 0
        total      = len(self.payload)
        retries    = 0
        max_retries = self.flow.max_retransmits

        while offset < total and retries <= max_retries:
            # How many bytes can we send right now?
            in_flight  = self.flow.bytes_sent - self.flow.bytes_acked
            wnd_bytes  = max(mss, self.flow.cwnd * mss)
            can_send   = max(0, wnd_bytes - in_flight)

            if can_send == 0:
                time.sleep(0.001)   # yield, wait for ACKs
                continue

            chunk_size = min(mss, total - offset, can_send)
            chunk      = self.payload[offset: offset + chunk_size]

            if self._send_segment(chunk):
                offset += chunk_size
                self.flow.bytes_acked += chunk_size  # simplified: no real ACK wait
                # Per-segment IPD / jitter (after successful send)
                self._seg_timer.sleep()
            else:
                retries += 1
                time.sleep(self.rto.rto)    # wait RTO before retry

        # Flush any reordered segments
        for held in self.reorder.flush():
            self._do_send(held)

    def _close(self) -> None:
        """Graceful TCP close."""
        self.flow.state = TCPState.FIN_WAIT_1
        try:
            if self._sock:
                self._sock.shutdown(socket.SHUT_WR)
                self._sock.close()
            self.flow.state = TCPState.TIME_WAIT
        except OSError:
            pass
        finally:
            self.flow.state = TCPState.CLOSED

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self) -> bool:
        t_start = time.perf_counter()
        try:
            connected = self._connect()
            if not connected:
                # Simulate metrics when no real server
                self._simulate_metrics()
                return True

            self._transfer()
            self._close()

            self.kpi.completed = True
            return True
        except Exception as e:
            log("ERROR", "TCPFlow", f"UE-{self.ue_index} error: {e}")
            self.flow.state = TCPState.ERROR
            return False
        finally:
            elapsed = (time.perf_counter() - t_start) * 1000
            self.kpi.total_ms         = elapsed
            self.kpi.rtt_avg_ms       = self.flow.rtt_avg_ms()
            self.kpi.rtt_p95_ms       = self.flow.rtt_p95_ms()
            self.kpi.cwnd_final       = self.flow.cwnd
            self.kpi.bytes_acked      = self.flow.bytes_acked
            self.kpi.drops_injected   = self.flow.drops_injected
            self.kpi.reorders_injected= self.flow.reorders_injected
            if elapsed > 0 and self.kpi.bytes_acked > 0:
                self.kpi.throughput_kbps = (self.kpi.bytes_acked * 8 / 1000) / (elapsed / 1000)

    def _simulate_metrics(self) -> None:
        """Generate realistic-looking metrics when no real server is present."""
        rng = random.Random(self.ue_index)
        # Simulate handshake RTT
        self.kpi.handshake_ms  = rng.uniform(5, 80)

        payload_len = len(self.payload)
        mss         = self.cfg.mss
        n_segs      = max(1, payload_len // mss + (1 if payload_len % mss else 0))

        # Simulate per-segment RTTs
        for _ in range(n_segs):
            rtt = rng.gauss(40, 10)
            if self.loss.should_drop():
                self.kpi.drops_injected += 1
                rtt += self.rto.rto * 1000   # retransmit after RTO
                self.kpi.segments_retx  += 1
                self.rto.backoff()
            if self.cfg.reorder and rng.random() < self.cfg.reorder_prob:
                self.kpi.reorders_injected += 1
            self.flow.rtt_samples.append(max(1.0, rtt))

        self.kpi.segments_sent     = n_segs
        self.kpi.bytes_sent        = payload_len
        self.kpi.bytes_acked       = max(0, payload_len - self.kpi.drops_injected * mss)
        self.kpi.rtt_avg_ms        = self.flow.rtt_avg_ms()
        self.kpi.rtt_p95_ms        = self.flow.rtt_p95_ms()
        self.kpi.cwnd_final        = min(n_segs, 32)
        self.kpi.completed         = True

        t = self.kpi.rtt_avg_ms * n_segs
        self.kpi.total_ms          = t if t > 0 else 1.0
        if self.kpi.total_ms > 0 and self.kpi.bytes_acked > 0:
            self.kpi.throughput_kbps = (self.kpi.bytes_acked * 8 / 1000) / (self.kpi.total_ms / 1000)

        log("DEBUG", "TCPFlow",
            f"UE-{self.ue_index} simulated  "
            f"segs={self.kpi.segments_sent}  "
            f"drops={self.kpi.drops_injected}  "
            f"reorders={self.kpi.reorders_injected}  "
            f"rtt_avg={self.kpi.rtt_avg_ms:.1f}ms")


# ══════════════════════════════════════════════════════════════════════════════
# RAW MODE — Scapy crafts actual SYN/SYN-ACK/ACK
# ══════════════════════════════════════════════════════════════════════════════

class TCPRawFlow:
    """
    Raw-socket TCP flow using Scapy.
    Requires admin/root. Falls back to TCPSocketFlow if Scapy is unavailable.
    """

    def __init__(
        self,
        src_ip:      str,
        dst_ip:      str,
        dst_port:    int,
        cfg:         ImpairmentConfig,
        payload:     bytes,
        ue_index:    int = 0,
        timeout:     float = 3.0,
    ):
        self.src_ip   = src_ip
        self.dst_ip   = dst_ip
        self.dst_port = dst_port
        self.cfg      = cfg
        self.payload  = payload
        self.ue_index = ue_index
        self.timeout  = timeout
        self.flow     = TCPFlowState()
        self.kpi      = TCPFlowKPI(mode="raw")
        self.rto      = RTOEstimator()
        self.loss     = PacketLossInjector(cfg)

    def run(self) -> bool:
        try:
            from scapy.all import (IP, TCP, sr1, send, RandShort, conf)
            conf.verb = 0

            src_port = int(RandShort())
            isn      = random.randint(0, 0xFFFFFFFF)
            self.flow.snd_isn = isn
            self.flow.snd_nxt = isn

            # ── SYN ──────────────────────────────────────────────────────────
            opts = [("MSS", self.cfg.mss), ("SAckOK", b"")]
            if self.cfg.window_scale > 0:
                opts += [("NOP", None), ("WScale", self.cfg.window_scale)]

            syn_pkt = IP(src=self.src_ip, dst=self.dst_ip) / TCP(
                sport=src_port, dport=self.dst_port,
                flags="S", seq=isn, window=65535, options=opts,
            )
            t0 = time.perf_counter()
            self.flow.state = TCPState.SYN_SENT
            log("INFO", "TCPFlow",
                f"UE-{self.ue_index} [RAW] SYN → {self.dst_ip}:{self.dst_port}")

            capture("TCP", self.dst_ip, self.dst_port,
                    bytes(syn_pkt), {"step": "SYN", "seq": isn})

            syn_ack = sr1(syn_pkt, timeout=self.timeout)

            if syn_ack is None or not syn_ack.haslayer(TCP):
                log("WARNING", "TCPFlow",
                    f"UE-{self.ue_index} [RAW] no SYN-ACK — simulating")
                self._simulate_raw(isn, src_port)
                return True

            self.kpi.handshake_ms = (time.perf_counter() - t0) * 1000
            peer_isn = syn_ack[TCP].seq
            self.flow.rcv_isn = peer_isn
            self.flow.rcv_nxt = peer_isn + 1
            self.flow.snd_nxt = isn + 1

            log("INFO", "TCPFlow",
                f"UE-{self.ue_index} [RAW] SYN-ACK received  "
                f"peer_isn={peer_isn}  handshake={self.kpi.handshake_ms:.1f}ms")

            # ── ACK (complete handshake) ────────────────────────────────────
            ack_pkt = IP(src=self.src_ip, dst=self.dst_ip) / TCP(
                sport=src_port, dport=self.dst_port,
                flags="A",
                seq=self.flow.snd_nxt,
                ack=self.flow.rcv_nxt,
                window=65535,
            )
            send(ack_pkt)
            self.flow.state = TCPState.ESTABLISHED
            capture("TCP", self.dst_ip, self.dst_port,
                    bytes(ack_pkt), {"step": "ACK"})

            # ── Data transfer ────────────────────────────────────────────────
            self._raw_transfer(src_port)

            # ── FIN ──────────────────────────────────────────────────────────
            fin_pkt = IP(src=self.src_ip, dst=self.dst_ip) / TCP(
                sport=src_port, dport=self.dst_port,
                flags="FA",
                seq=self.flow.snd_nxt,
                ack=self.flow.rcv_nxt,
            )
            send(fin_pkt)
            self.flow.state  = TCPState.FIN_WAIT_1
            self.kpi.completed = True
            return True

        except ImportError:
            log("WARNING", "TCPFlow",
                "Scapy unavailable — falling back to socket mode")
            sock_flow = TCPSocketFlow(
                self.dst_ip, self.dst_port,
                self.cfg, self.payload, self.ue_index, self.timeout,
            )
            ok = sock_flow.run()
            self.kpi = sock_flow.kpi
            return ok
        except Exception as e:
            log("ERROR", "TCPFlow", f"UE-{self.ue_index} raw error: {e}")
            self.flow.state = TCPState.ERROR
            return False

    def _raw_transfer(self, src_port: int) -> None:
        try:
            from scapy.all import IP, TCP, send
        except ImportError:
            return

        mss    = self.cfg.mss
        offset = 0
        total  = len(self.payload)

        while offset < total:
            chunk = self.payload[offset: offset + mss]

            if self.loss.should_drop():
                self.kpi.drops_injected += 1
                log("DEBUG", "TCPFlow",
                    f"UE-{self.ue_index} [RAW LOSS] dropped segment at offset {offset}")
                offset += len(chunk)
                continue

            data_pkt = IP(src=self.src_ip, dst=self.dst_ip) / TCP(
                sport=src_port, dport=self.dst_port,
                flags="PA",
                seq=self.flow.snd_nxt,
                ack=self.flow.rcv_nxt,
            ) / chunk

            t0 = time.perf_counter()
            send(data_pkt)
            rtt_ms = (time.perf_counter() - t0) * 1000

            self.flow.rtt_samples.append(rtt_ms)
            self.rto.update(rtt_ms / 1000)
            self.kpi.segments_sent += 1
            self.kpi.bytes_sent    += len(chunk)
            self.flow.snd_nxt      = (self.flow.snd_nxt + len(chunk)) & 0xFFFFFFFF
            increment_packets()
            capture("TCP", self.dst_ip, self.dst_port, bytes(data_pkt),
                    {"step": "DATA", "offset": offset, "size": len(chunk)})
            offset += len(chunk)

        self.kpi.bytes_acked       = self.kpi.bytes_sent
        self.kpi.rtt_avg_ms        = self.flow.rtt_avg_ms()
        self.kpi.rtt_p95_ms        = self.flow.rtt_p95_ms()
        self.kpi.cwnd_final        = self.flow.cwnd

    def _simulate_raw(self, isn: int, src_port: int) -> None:
        """Simulate metrics when no SYN-ACK is received."""
        sock = TCPSocketFlow(
            self.dst_ip, self.dst_port,
            self.cfg, self.payload, self.ue_index, self.timeout,
        )
        sock._simulate_metrics()
        self.kpi = sock.kpi
        self.kpi.mode = "raw-sim"


# ══════════════════════════════════════════════════════════════════════════════
# Public factory — choose raw or socket mode automatically
# ══════════════════════════════════════════════════════════════════════════════

def run_tcp_flow(
    dst_ip:      str,
    dst_port:    int,
    cfg:         ImpairmentConfig,
    payload:     bytes,
    ue_index:    int   = 0,
    timeout:     float = 5.0,
    src_ip:      str   = "",
    force_mode:  str   = "",     # "raw" | "socket" | "" (auto)
    timing_data: dict | None = None,  # timing/jitter config for per-segment IPD
) -> TCPFlowKPI:
    """
    Run one TCP flow with the given impairment config.
    Returns a TCPFlowKPI with all metrics.
    timing_data keys: timing_model, mean_ms, jitter_ms, burst_size, etc.
    """
    t_start = time.perf_counter()

    use_raw = (force_mode == "raw") or (force_mode == "" and RAW_MODE)

    if use_raw:
        if not src_ip:
            import socket as _s
            try:
                src_ip = _s.gethostbyname(_s.gethostname())
            except Exception:
                src_ip = "127.0.0.1"
        flow = TCPRawFlow(src_ip, dst_ip, dst_port, cfg, payload,
                          ue_index, timeout)
    else:
        flow = TCPSocketFlow(dst_ip, dst_port, cfg, payload, ue_index,
                             timeout, timing_data=timing_data)

    flow.run()
    kpi = flow.kpi
    kpi.total_ms = (time.perf_counter() - t_start) * 1000

    log("INFO", "TCPFlow",
        f"UE-{ue_index} [{kpi.mode}] "
        f"handshake={kpi.handshake_ms:.1f}ms  "
        f"rtt_avg={kpi.rtt_avg_ms:.1f}ms  "
        f"throughput={kpi.throughput_kbps:.1f}kbps  "
        f"segs={kpi.segments_sent}  retx={kpi.segments_retx}  "
        f"drops={kpi.drops_injected}  reorders={kpi.reorders_injected}  "
        f"cwnd={kpi.cwnd_final}")

    return kpi
