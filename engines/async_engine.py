"""
Async Traffic Engine — asyncio-based execution

Runs N protocol flows concurrently using asyncio.gather() + asyncio.Semaphore.
Each flow is a coroutine that wraps the existing sync state machine in
asyncio.to_thread() — no GIL blocking, OS-level I/O multiplexing.

Advantages over ThreadPoolExecutor alone:
  - Queue 100k coroutines with near-zero memory (no pre-allocated threads)
  - asyncio.Semaphore gates active threads precisely (no over-scheduling)
  - Event loop handles progress, timeouts, cancellation uniformly
  - Native async UDP for fire-and-forget paths (no thread overhead at all)

Execution modes:
  stateful  — GTPv2-C / SIP / 5G NAS full request/response flows
  udp_blast — native asyncio DatagramTransport (max throughput, no recv)

Windows note:
  Uses WindowsSelectorEventLoopPolicy so DatagramEndpoint works correctly.
"""

import asyncio
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from orchestrator.logger import log
from orchestrator.metrics import increment_packets


# ── Native async UDP (fire-and-forget) ────────────────────────────────────────

class _FireForgetProtocol(asyncio.DatagramProtocol):
    """asyncio UDP sender — discards all received data."""

    def __init__(self):
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport):
        self.transport = transport

    def error_received(self, exc: Exception):
        pass   # suppress ICMP unreachable


async def _udp_blast_worker(target: str, port: int, count: int,
                              pkt_fn: Callable[[], bytes],
                              sem:    asyncio.Semaphore) -> int:
    """
    Send `count` datagrams using a dedicated asyncio DatagramTransport.
    pkt_fn() builds each packet.  sem limits how many workers run at once.
    """
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(
        _FireForgetProtocol,
        remote_addr=(target, port),
    )
    sent = 0
    try:
        async with sem:
            for i in range(count):
                pkt = pkt_fn()
                proto.transport.sendto(pkt)
                increment_packets()
                sent += 1
                if i % 500 == 0:
                    await asyncio.sleep(0)   # yield to event loop periodically
    finally:
        transport.close()
    return sent


async def run_async_udp_blast(target: str, port: int, total: int,
                               concurrency: int = 10,
                               pkt_fn: Callable = None) -> int:
    """
    Fire-and-forget UDP blast: `total` packets split across `concurrency`
    concurrent DatagramTransport workers.
    """
    if pkt_fn is None:
        def pkt_fn():
            return f"AT-Gen|ts={time.time():.4f}".encode()

    sem         = asyncio.Semaphore(concurrency)
    per_worker  = max(1, total // concurrency)
    remainder   = total - per_worker * concurrency

    tasks = []
    for i in range(concurrency):
        n = per_worker + (1 if i < remainder else 0)
        tasks.append(_udp_blast_worker(target, port, n, pkt_fn, sem))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    return sum(r for r in results if isinstance(r, int))


# ── Async stateful flow wrapper ────────────────────────────────────────────────

async def _stateful_coroutine(runner_fn: Callable,
                               target:    str,
                               ue_index:  int,
                               config:    dict,
                               sem:       asyncio.Semaphore,
                               tracker:   "AsyncProgressTracker") -> dict:
    """
    Run one UE's sync state machine inside a thread, gated by `sem`.
    asyncio.to_thread() picks a thread from the loop's default executor
    without blocking the event loop.
    """
    async with sem:
        try:
            result = await asyncio.to_thread(runner_fn, target, ue_index, config)
            tracker.record(result.get("ok", False))
            return result
        except Exception as exc:
            tracker.record(ok=False)
            return {"ue": f"UE-{ue_index}", "ok": False, "error": str(exc)}


# ── Progress tracker (async-safe) ─────────────────────────────────────────────

class AsyncProgressTracker:
    """
    Lock-free progress counter (safe for asyncio — single-threaded event loop).
    """

    def __init__(self, total: int, label: str = "", log_interval: int = 10):
        self.total        = total
        self.label        = label
        self.log_interval = max(1, total // log_interval)
        self._ok  = 0
        self._err = 0
        self._t0  = time.monotonic()

    def record(self, ok: bool = True) -> None:
        if ok:
            self._ok  += 1
        else:
            self._err += 1
        done = self._ok + self._err
        if done % self.log_interval == 0:
            elapsed = time.monotonic() - self._t0
            rate    = done / elapsed if elapsed > 0 else 0
            log("DEBUG", "AsyncEngine",
                f"  [{self.label}] {done}/{self.total}"
                f"  ok={self._ok} err={self._err}"
                f"  rate={rate:.0f}/s")

    def summary(self) -> dict:
        elapsed = time.monotonic() - self._t0
        done    = self._ok + self._err
        rate    = done / elapsed if elapsed > 0 else 0
        return {
            "ok": self._ok, "err": self._err, "total": self.total,
            "elapsed_s": round(elapsed, 2), "rate": round(rate, 1),
        }


# ── Main async orchestrator ────────────────────────────────────────────────────

async def _async_main(data: dict) -> dict:
    from engines.stateful_engine import _PROTOCOL_RUNNERS

    protocol    = data.get("protocol", "gtpv2").lower()
    target      = data.get("target", "127.0.0.1")
    ue_count    = int(data.get("ue_count", 1))
    concurrency = int(data.get("concurrency", min(ue_count, 1000)))
    port        = int(data.get("port", 2123))
    count       = int(data.get("count", 100))

    log("INFO", "AsyncEngine",
        f"▶ {protocol.upper()} async  {ue_count} UE(s) → {target}"
        f"  concurrency={concurrency}")

    runner = _PROTOCOL_RUNNERS.get(protocol)

    if runner:
        # ── Stateful flows (GTPv2, SIP, 5G NAS) ──────────────────────────────
        # Set a large executor so concurrency threads can actually run
        loop = asyncio.get_running_loop()
        loop.set_default_executor(
            ThreadPoolExecutor(max_workers=concurrency,
                               thread_name_prefix="AsyncTG")
        )

        sem     = asyncio.Semaphore(concurrency)
        tracker = AsyncProgressTracker(ue_count, protocol.upper())

        coros = [
            _stateful_coroutine(runner, target, i, data, sem, tracker)
            for i in range(ue_count)
        ]

        results = await asyncio.gather(*coros)
        s = tracker.summary()
        log("INFO", "AsyncEngine",
            f"Done — {ue_count} UE(s)  ok={s['ok']} err={s['err']}"
            f"  elapsed={s['elapsed_s']}s  rate={s['rate']}/s")
        return s

    else:
        # ── Native async UDP blast ─────────────────────────────────────────────
        log("INFO", "AsyncEngine",
            f"UDP blast  count={count}  port={port}  concurrency={concurrency}")
        sent = await run_async_udp_blast(target, port, count,
                                         concurrency=concurrency)
        log("INFO", "AsyncEngine", f"Done — {sent} UDP packets sent")
        return {"sent": sent}


# ── Public entry point ─────────────────────────────────────────────────────────

def run_async(data: dict) -> dict:
    """
    Synchronous entry point: sets up the event loop and runs the async engine.

    data keys (same as stateful_engine.run_stateful + extras):
      concurrency : max simultaneous active coroutines (default 200)
      protocol    : gtpv2 | sip | nas5g | udp
      target, ue_count, + protocol-specific keys
    """
    # Windows: SelectorEventLoop required for DatagramEndpoint
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    return asyncio.run(_async_main(data))
