"""
Distributed Traffic Engine — multiprocessing worker pool

Spawns N worker processes, each handling a partition of the UE space.
Each worker runs its own ThreadPoolExecutor for intra-process concurrency.

Architecture:
  Coordinator (main process)
  ├─ Worker-0  UE [0     … k)    → threads  → state machines → DUT
  ├─ Worker-1  UE [k     … 2k)   → threads  → state machines → DUT
  ├─ Worker-2  UE [2k    … 3k)   → threads  → state machines → DUT
  └─ Worker-N  UE [(N-1)k … end) → threads  → state machines → DUT

Why multiprocessing vs threads:
  - Each process has its own GIL — true CPU parallelism for packet building
  - Each process has its own socket descriptor table — more sockets
  - Failure isolation: a crash in Worker-2 does not kill the coordinator
  - Scales across NUMA nodes and CPU sockets on large servers

Windows compatibility:
  - Uses 'spawn' start method (Windows default) — all functions picklable
  - Worker entry point is a module-level function (not lambda/closure)
  - Adds project root to sys.path in each worker (spawn doesn't inherit path)

Metrics note:
  Worker processes have isolated metric counters.
  Coordinator aggregates packet counts from worker result dicts.
"""

import multiprocessing
import os
import sys
import time
from typing import Optional

from orchestrator.logger import log
from orchestrator.metrics import increment_packets


# ── Worker entry point (must be module-level for pickle on Windows) ────────────

def _worker_main(worker_id:    int,
                  protocol:     str,
                  target:       str,
                  ue_start:     int,
                  ue_end:       int,
                  config:       dict,
                  result_queue: multiprocessing.Queue,
                  max_threads:  int) -> None:
    """
    Subprocess entry point.  Runs UEs [ue_start, ue_end) through the
    stateful engine and writes a result summary to result_queue.

    All imports are lazy (after sys.path fix) to work under spawn.
    """
    # Fix import path in spawned subprocess
    proj_root = config.get("_proj_root", ".")
    if proj_root not in sys.path:
        sys.path.insert(0, proj_root)

    from concurrent.futures import ThreadPoolExecutor, as_completed

    count     = ue_end - ue_start
    completed = 0
    errors    = 0
    t0        = time.monotonic()

    try:
        from engines.stateful_engine import _PROTOCOL_RUNNERS
        runner = _PROTOCOL_RUNNERS.get(protocol)
        if not runner:
            result_queue.put({
                "worker_id": worker_id, "ok": False,
                "error": f"Unknown protocol: {protocol}",
                "completed": 0, "errors": count,
            })
            return

        with ThreadPoolExecutor(max_workers=max_threads,
                                 thread_name_prefix=f"W{worker_id}") as pool:
            futures = {
                pool.submit(runner, target, ue_start + i, config): i
                for i in range(count)
            }
            milestone = max(1, count // 5)
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                    if res.get("ok"):
                        completed += 1
                    else:
                        errors += 1
                except Exception:
                    errors += 1

                done = completed + errors
                if done % milestone == 0:
                    # Print directly — this subprocess has no shared log queue
                    elapsed = time.monotonic() - t0
                    rate    = done / elapsed if elapsed > 0 else 0
                    print(f"[Worker-{worker_id}] {done}/{count}"
                          f"  ok={completed} err={errors}  {rate:.0f}/s",
                          flush=True)

    except Exception as exc:
        result_queue.put({
            "worker_id": worker_id, "ok": False,
            "error": str(exc),
            "completed": completed, "errors": errors,
        })
        return

    elapsed = time.monotonic() - t0
    rate    = count / elapsed if elapsed > 0 else 0.0

    result_queue.put({
        "worker_id": worker_id,
        "ok":        True,
        "ue_start":  ue_start,
        "ue_end":    ue_end,
        "completed": completed,
        "errors":    errors,
        "elapsed_s": round(elapsed, 2),
        "rate":      round(rate, 1),
    })


# ── UE range partitioner ───────────────────────────────────────────────────────

def _partition(ue_count: int, num_workers: int) -> list[tuple[int, int, int]]:
    """
    Split [0, ue_count) into num_workers roughly equal ranges.
    Returns list of (worker_id, ue_start, ue_end).
    """
    base  = ue_count // num_workers
    extra = ue_count  % num_workers
    ranges: list[tuple[int, int, int]] = []
    start = 0
    for wid in range(num_workers):
        end = start + base + (1 if wid < extra else 0)
        if start < end:
            ranges.append((wid, start, end))
        start = end
    return ranges


# ── Coordinator ────────────────────────────────────────────────────────────────

def run_distributed(data: dict) -> list[dict]:
    """
    Distribute N UE flows across M worker processes.

    data keys:
      protocol            : gtpv2 | sip | nas5g
      target              : IP address of DUT
      ue_count            : total UEs to simulate
      num_workers         : worker processes (default min(cpu_count, ue_count, 8))
      max_threads_per_proc: threads per worker  (default 50)
      worker_timeout_s    : per-worker result timeout (default 300s)
      + all protocol-specific keys (mcc, mnc, apn, timeout, strict, …)
    """
    protocol    = data.get("protocol", "gtpv2").lower()
    target      = data.get("target", "127.0.0.1")
    ue_count    = int(data.get("ue_count", 1))
    num_procs   = int(data.get("num_workers",
                               min(os.cpu_count() or 4, ue_count, 8)))
    per_proc    = int(data.get("max_threads_per_proc", 50))
    w_timeout   = float(data.get("worker_timeout_s", 300.0))

    # Inject project root so workers can fix their sys.path
    proj_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    worker_cfg = {**data, "_proj_root": proj_root}

    ranges = _partition(ue_count, num_procs)
    actual = len(ranges)

    log("INFO", "Distributed",
        f"▶ {protocol.upper()}  {ue_count} UE(s) → {target}"
        f"  workers={actual}  threads/worker={per_proc}")

    # Windows requires 'spawn' — this is the default, but be explicit
    ctx = multiprocessing.get_context("spawn")
    result_queue: multiprocessing.Queue = ctx.Queue()
    processes: list[multiprocessing.Process] = []

    t0 = time.monotonic()

    try:
        # ── Launch workers ─────────────────────────────────────────────────────
        for wid, ue_start, ue_end in ranges:
            p = ctx.Process(
                target = _worker_main,
                args   = (wid, protocol, target, ue_start, ue_end,
                          worker_cfg, result_queue, per_proc),
                daemon = True,
                name   = f"TG-Worker-{wid}",
            )
            p.start()
            processes.append(p)
            log("INFO", "Distributed",
                f"  Worker-{wid} PID={p.pid}  UE[{ue_start}–{ue_end})")

        # ── Collect results ────────────────────────────────────────────────────
        summaries:  list[dict] = []
        total_ok  = 0
        total_err = 0

        for _ in ranges:
            try:
                result = result_queue.get(timeout=w_timeout)
            except Exception:
                log("WARNING", "Distributed",
                    "  Timed out waiting for a worker result")
                result = {"ok": False, "error": "timeout",
                          "completed": 0, "errors": 0}

            summaries.append(result)
            wid_str = result.get("worker_id", "?")

            if result.get("ok"):
                ok  = result.get("completed", 0)
                err = result.get("errors", 0)
                total_ok  += ok
                total_err += err
                log("INFO", "Distributed",
                    f"  Worker-{wid_str} done"
                    f"  UE[{result.get('ue_start','?')}–{result.get('ue_end','?')})"
                    f"  ok={ok} err={err}"
                    f"  rate={result.get('rate','?')}/s"
                    f"  elapsed={result.get('elapsed_s','?')}s")
            else:
                log("WARNING", "Distributed",
                    f"  Worker-{wid_str} FAILED: {result.get('error','?')}")
                total_err += result.get("errors", 0)

            # Aggregate into main-process packet counter
            increment_packets()

        # ── Join workers ───────────────────────────────────────────────────────
        for p in processes:
            p.join(timeout=15)
            if p.is_alive():
                log("WARNING", "Distributed",
                    f"  {p.name} did not exit cleanly — terminating")
                p.terminate()
                p.join(timeout=5)

    except KeyboardInterrupt:
        log("WARNING", "Distributed", "Interrupted — terminating all workers")
        for p in processes:
            p.terminate()
        raise

    finally:
        # Last resort: kill any still-alive workers
        for p in processes:
            if p.is_alive():
                try:
                    p.kill()
                except Exception:
                    pass

    elapsed = time.monotonic() - t0
    log("INFO", "Distributed",
        f"Complete — {ue_count} UE(s)  ok={total_ok} err={total_err}"
        f"  workers={actual}  total_time={elapsed:.1f}s"
        f"  overall_rate={ue_count/elapsed:.1f}/s")

    return summaries
