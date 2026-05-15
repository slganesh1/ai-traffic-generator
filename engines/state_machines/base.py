"""
UDP transceiver base class for stateful protocol flows.

Handles:
  - Send request to (target_ip, target_port)
  - Receive response (timeout-safe)
  - Logging each state transition
  - Graceful fallback when no server responds (simulation mode)
"""

import random
import socket
import time
import threading
from enum import Enum

from orchestrator.logger import log
from orchestrator.metrics import increment_packets
from orchestrator.capture import capture as _capture


class FlowResult(Enum):
    OK          = "OK"           # server responded, accepted
    REJECTED    = "REJECTED"     # server responded, rejected (cause != accepted)
    TIMEOUT     = "TIMEOUT"      # no response within timeout period
    ERROR       = "ERROR"        # local exception


class UDPTransceiver:
    """
    UDP socket wrapper for a single protocol flow.

    send_and_recv() returns (response_bytes | None, FlowResult).
    When result is TIMEOUT the caller can decide whether to advance state
    anyway (simulation/load mode) or abort (strict compliance mode).
    """

    def __init__(self,
                 target_ip:   str,
                 target_port: int,
                 timeout:     float = 3.0,
                 strict:      bool  = False):
        """
        strict=False  → advance state on timeout (traffic generation / load test)
        strict=True   → abort flow on timeout    (compliance / interop test)
        """
        self.target      = (target_ip, target_port)
        self.target_ip   = target_ip
        self.timeout     = timeout
        self.strict      = strict
        self._sock       = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.settimeout(timeout)
        self._sock.bind(("0.0.0.0", 0))    # ephemeral local port
        _, self._local_port = self._sock.getsockname()

    @property
    def local_ip(self) -> str:
        # Derive the routable local IP toward the target
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((self.target_ip, 1))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    def send(self, pkt: bytes) -> None:
        self._sock.sendto(pkt, self.target)
        increment_packets()

    def recv(self, bufsize: int = 4096) -> bytes | None:
        try:
            data, _ = self._sock.recvfrom(bufsize)
            return data
        except socket.timeout:
            return None

    def exchange(self, pkt: bytes, bufsize: int = 4096) -> tuple[bytes | None, FlowResult]:
        """Send pkt, wait for response. Returns (data, result)."""
        try:
            self.send(pkt)
            data = self.recv(bufsize)
            if data:
                return data, FlowResult.OK
            return None, FlowResult.TIMEOUT
        except OSError as e:
            log("WARNING", "Transceiver", f"no response ({e})")
            return None, FlowResult.ERROR

    def retransmit_exchange(
        self,
        pkt:      bytes,
        bufsize:  int   = 4096,
        t1:       float = 0.500,   # RFC 3261 §17: initial retransmit interval
        t2:       float = 4.000,   # RFC 3261 §17: max retransmit interval
        timer_b:  float = 32.0,    # 64 * T1 — give up after this
        stop_fn         = None,    # callable(response_bytes) → True = stop retrying
    ) -> tuple[bytes | None, FlowResult]:
        """
        RFC 3261 §17.1 UDP retransmission: send pkt, retransmit at T1, 2*T1,
        4*T1 … capped at T2, until a response arrives or Timer B expires.

        stop_fn lets the caller accept or reject a response midstream
        (e.g. skip 100 Trying and keep waiting for 180/200).
        """
        interval = t1
        deadline = time.monotonic() + timer_b
        attempt  = 0

        old_timeout = self.timeout
        try:
            while time.monotonic() < deadline:
                if attempt == 0 or True:   # always retransmit per RFC 3261
                    self._sock.sendto(pkt, self.target)
                    increment_packets()

                self._sock.settimeout(min(interval, deadline - time.monotonic()))
                try:
                    data, _ = self._sock.recvfrom(bufsize)
                    if data:
                        if stop_fn and not stop_fn(data):
                            # provisional we don't want — keep waiting, reset interval
                            interval = t1
                            attempt += 1
                            continue
                        return data, FlowResult.OK
                except socket.timeout:
                    pass

                interval = min(interval * 2, t2)
                attempt += 1
        except OSError as e:
            log("WARNING", "Transceiver", f"no response ({e})")
            return None, FlowResult.ERROR
        finally:
            self._sock.settimeout(old_timeout)

        return None, FlowResult.TIMEOUT

    def close(self):
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def log_transition(component: str, ue_id: str,
                   old_state: str, new_state: str, detail: str = ""):
    arrow = f"{old_state} → {new_state}"
    msg   = f"[{ue_id}]  {arrow}"
    if detail:
        msg += f"  ({detail})"
    log("INFO", component, msg)
