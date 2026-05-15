"""
Concurrency Primitives for High-Scale Traffic Generation

TokenBucket      — precise PPS rate control (no drift, burst-aware)
PerTargetLimiter — caps simultaneous flows per target IP
BoundedWorkerPool— thread pool with bounded queue + backpressure
ProgressTracker  — thread-safe progress / ETA display

Why this matters at scale:
  - time.sleep(1/pps) drifts — accumulates error over 10k packets
  - Unbounded ThreadPoolExecutor.submit() queues all 10k tasks into RAM at once
  - No per-target cap → floods a single SGW with 10k simultaneous TCP connects
"""

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from typing import Callable, Iterator


# ── Token Bucket ───────────────────────────────────────────────────────────────

class TokenBucket:
    """
    Token bucket rate limiter — thread-safe, drift-free PPS control.

    Better than sleep(1/pps) because:
      - Refill is time-based, not fixed-interval (no cumulative drift)
      - Supports burst: bucket holds up to `burst_s` seconds of tokens
      - Multiple threads safely share one bucket

    Usage:
        bucket = TokenBucket(rate=1000)    # 1000 pps
        for pkt in packets:
            bucket.acquire()               # blocks until token available
            send(pkt)
    """

    def __init__(self, rate: float, burst_s: float = 0.1):
        """
        rate    : tokens/second (= target PPS)
        burst_s : bucket holds rate × burst_s tokens (default 100ms of burst)
        """
        if rate <= 0:
            raise ValueError("rate must be > 0")
        self.rate     = float(rate)
        self.capacity = rate * burst_s
        self._tokens  = self.capacity
        self._last    = time.monotonic()
        self._lock    = threading.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        self._tokens = min(self.capacity,
                           self._tokens + (now - self._last) * self.rate)
        self._last = now

    def acquire(self, n: float = 1.0) -> None:
        """Block until n tokens are available."""
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= n:
                    self._tokens -= n
                    return
                wait = (n - self._tokens) / self.rate
            time.sleep(wait)

    def try_acquire(self, n: float = 1.0) -> bool:
        """Non-blocking — returns True if token(s) available, False otherwise."""
        with self._lock:
            self._refill()
            if self._tokens >= n:
                self._tokens -= n
                return True
            return False

    @property
    def available(self) -> float:
        with self._lock:
            self._refill()
            return self._tokens


# ── Per-Target Connection Limiter ──────────────────────────────────────────────

class PerTargetLimiter:
    """
    Limits concurrent flows to each target IP.

    Prevents a single SGW/P-CSCF/AMF from being overwhelmed when the test
    tool itself generates more concurrency than the DUT can handle.

    Usage:
        limiter = PerTargetLimiter(max_per_target=100)
        with limiter.slot("10.0.0.1"):
            run_flow(...)        # at most 100 flows in parallel to 10.0.0.1
    """

    def __init__(self, max_per_target: int = 100):
        self.max_per_target = max_per_target
        self._sems:   dict[str, threading.Semaphore] = {}
        self._counts: dict[str, int]                 = {}
        self._lock    = threading.Lock()

    def _sem(self, target: str) -> threading.Semaphore:
        with self._lock:
            if target not in self._sems:
                self._sems[target]   = threading.Semaphore(self.max_per_target)
                self._counts[target] = 0
        return self._sems[target]

    def slot(self, target: str) -> "_TargetSlot":
        return _TargetSlot(self, target)

    def _inc(self, target: str) -> None:
        with self._lock:
            self._counts[target] = self._counts.get(target, 0) + 1

    def _dec(self, target: str) -> None:
        with self._lock:
            self._counts[target] = max(0, self._counts.get(target, 1) - 1)

    def active(self, target: str) -> int:
        with self._lock:
            return self._counts.get(target, 0)

    def status(self) -> dict[str, int]:
        with self._lock:
            return {k: v for k, v in self._counts.items() if v > 0}


class _TargetSlot:
    __slots__ = ("_lim", "_tgt")

    def __init__(self, lim: PerTargetLimiter, tgt: str):
        self._lim = lim
        self._tgt = tgt

    def __enter__(self):
        self._lim._sem(self._tgt).acquire()
        self._lim._inc(self._tgt)
        return self

    def __exit__(self, *_):
        self._lim._dec(self._tgt)
        self._lim._sem(self._tgt).release()


# ── Bounded Worker Pool ────────────────────────────────────────────────────────

class BoundedWorkerPool:
    """
    Thread pool with bounded pending queue (backpressure).

    Problem with raw ThreadPoolExecutor:
      pool.submit() for 50k UEs instantly queues 50k work items into RAM.
      At ~1 KB/item that's ~50 MB just for the queue — before any sockets open.

    Solution:
      A counting Semaphore(queue_size) gates submission.
      Each submitted task releases the semaphore when done, making room.
      Caller blocks in submit() instead of in RAM.

    Usage:
        pool = BoundedWorkerPool(max_workers=200, queue_size=1000)
        results = pool.run_batch(my_fn, [(arg,) for arg in range(50_000)])
        pool.shutdown()
    """

    def __init__(self,
                 max_workers:      int = 100,
                 queue_size:       int = 500,
                 per_target_limit: int = 0,
                 thread_prefix:    str = "TG"):
        self.max_workers = max_workers
        self.queue_size  = queue_size
        self._limiter    = (PerTargetLimiter(per_target_limit)
                            if per_target_limit > 0 else None)
        self._executor   = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix=thread_prefix,
        )
        self._gate   = threading.Semaphore(queue_size)
        self._lock   = threading.Lock()
        self._active = 0

    def submit(self, fn: Callable, *args, target: str = None) -> Future:
        """
        Submit fn(*args). Blocks if queue is full (backpressure).
        target: if provided and per_target_limit > 0, also gates per-IP concurrency.
        """
        self._gate.acquire()   # block until a queue slot is free

        def _wrapper(*a):
            try:
                if self._limiter and target:
                    with self._limiter.slot(target):
                        return fn(*a)
                return fn(*a)
            finally:
                with self._lock:
                    self._active -= 1
                self._gate.release()   # free the queue slot

        with self._lock:
            self._active += 1
        return self._executor.submit(_wrapper, *args)

    def run_batch(self,
                  fn:          Callable,
                  arg_list:    list[tuple],
                  target:      str      = None,
                  on_progress: Callable = None) -> list:
        """
        Submit all tasks and collect results as they complete.

        on_progress(done, total, ok, err) called every ~10% for logging.
        """
        total = len(arg_list)
        ok = err = 0
        results: list = []

        futures = {
            self.submit(fn, *args, target=target): i
            for i, args in enumerate(arg_list)
        }

        milestone = max(1, total // 10)
        for fut in as_completed(futures):
            try:
                res = fut.result()
                results.append(res)
                ok += 1
            except Exception as exc:
                err += 1
                results.append({"ok": False, "error": str(exc)})

            done = ok + err
            if on_progress and done % milestone == 0:
                on_progress(done, total, ok, err)

        return results

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.shutdown()


# ── Progress Tracker ───────────────────────────────────────────────────────────

class ProgressTracker:
    """Thread-safe counter with rate and ETA estimation."""

    __slots__ = ("total", "label", "_ok", "_err", "_start", "_lock")

    def __init__(self, total: int, label: str = ""):
        self.total  = total
        self.label  = label
        self._ok    = 0
        self._err   = 0
        self._start = time.monotonic()
        self._lock  = threading.Lock()

    def record(self, ok: bool = True) -> None:
        with self._lock:
            if ok:
                self._ok  += 1
            else:
                self._err += 1

    @property
    def done(self) -> int:
        with self._lock:
            return self._ok + self._err

    def summary(self) -> dict:
        with self._lock:
            done    = self._ok + self._err
            elapsed = time.monotonic() - self._start
            rate    = done / elapsed if elapsed > 0 else 0.0
            eta     = (self.total - done) / rate if rate > 0 and done < self.total else 0.0
            return {
                "label":     self.label,
                "done":      done,
                "total":     self.total,
                "ok":        self._ok,
                "err":       self._err,
                "pct":       f"{done / self.total * 100:.1f}%" if self.total else "0%",
                "rate":      f"{rate:.1f}/s",
                "eta_s":     f"{eta:.0f}",
                "elapsed_s": f"{elapsed:.1f}",
            }
