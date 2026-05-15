"""
Cross-Protocol Session Chainer
================================

Executes a sequence of protocol state machines as one correlated session.
All packets produced by steps in a chain share a ``session_id`` tag so that
they appear as a single conversation in Wireshark / the Packet Inspector.

Step context flow
-----------------
Each step can:
  • Override any config key for that step
  • Extract values from results to pass to later steps
    (e.g. DNS resolves an IP → HTTP uses that IP as target)
  • Introduce realistic think-time between steps

Typical use
-----------
    from engines.session_chain import SessionChain

    chain = SessionChain("web_browse", target_ip="8.8.8.8")
    chain.step("dns",   config={"port": 53})
    chain.step("https", config={"port": 443, "path": "/search"})
    chain.run()

The module also exports ``_STEP_RUNNERS`` which maps protocol names to
callable ``(target_ip, step_idx, merged_config) → dict`` functions, using
the same runners registered in ``stateful_engine._PROTOCOL_RUNNERS``.
"""

from __future__ import annotations

import random
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from orchestrator.logger import log
from orchestrator.metrics import increment_packets


# ── Step runner dispatch ──────────────────────────────────────────────────────
# Lazily populated from stateful_engine on first use so we don't create an
# import cycle at module load time.

_RUNNERS_CACHE: Optional[dict] = None


def _get_runners() -> dict:
    global _RUNNERS_CACHE
    if _RUNNERS_CACHE is None:
        from engines.stateful_engine import _PROTOCOL_RUNNERS
        _RUNNERS_CACHE = _PROTOCOL_RUNNERS
    return _RUNNERS_CACHE


# ── Per-step config ───────────────────────────────────────────────────────────

class ChainStep:
    """
    Descriptor for one step in a session chain.

    Parameters
    ----------
    protocol       : protocol key (must be in _PROTOCOL_RUNNERS)
    config         : per-step config overrides (merged with chain base config)
    think_time_ms  : (min, max) wait after this step in milliseconds
    context_fn     : callable(result_dict, current_context) → dict of updates
                     Use to forward values (resolved IPs, tokens, etc.) to
                     later steps.
    label          : human-readable name for logging
    repeat         : run this step N times (default 1)
    skip_on_error  : if True, don't abort chain when this step fails
    """

    def __init__(
        self,
        protocol:      str,
        config:        Dict[str, Any]                       = None,
        think_time_ms: Tuple[float, float]                  = (50, 500),
        context_fn:    Optional[Callable[[dict, dict], dict]] = None,
        label:         str                                  = "",
        repeat:        int                                  = 1,
        skip_on_error: bool                                 = False,
    ):
        self.protocol      = protocol.lower()
        self.config        = config or {}
        self.think_time_ms = think_time_ms
        self.context_fn    = context_fn
        self.label         = label or protocol.upper()
        self.repeat        = max(1, repeat)
        self.skip_on_error = skip_on_error


# ── Session chain ─────────────────────────────────────────────────────────────

class SessionChain:
    """
    Executes a sequence of protocol steps as one correlated session.

    Parameters
    ----------
    name       : human-readable scenario name
    target_ip  : default target IP (overridable per step)
    base_config: default config shared by all steps (overridable per step)
    seed       : RNG seed for reproducible think-times
    """

    def __init__(
        self,
        name:        str,
        target_ip:   str,
        base_config: Dict[str, Any] = None,
        seed:        Optional[int]  = None,
    ):
        self.name        = name
        self.target_ip   = target_ip
        self.base_config = base_config or {}
        self._rng        = random.Random(seed)
        self._steps:     List[ChainStep] = []
        self.session_id  = uuid.uuid4().hex[:12]
        self._context:   Dict[str, Any] = {}   # flows between steps

    # ── Fluent builder ────────────────────────────────────────────────────────

    def step(
        self,
        protocol:      str,
        config:        Dict[str, Any]                       = None,
        think_time_ms: Tuple[float, float]                  = (50, 500),
        context_fn:    Optional[Callable[[dict, dict], dict]] = None,
        label:         str                                  = "",
        repeat:        int                                  = 1,
        skip_on_error: bool                                 = False,
    ) -> "SessionChain":
        """Add a step to the chain. Returns self for fluent chaining."""
        self._steps.append(ChainStep(
            protocol      = protocol,
            config        = config,
            think_time_ms = think_time_ms,
            context_fn    = context_fn,
            label         = label,
            repeat        = repeat,
            skip_on_error = skip_on_error,
        ))
        return self

    # ── Execution ─────────────────────────────────────────────────────────────

    def run(self, ue_index: int = 0) -> List[dict]:
        """
        Execute all steps sequentially.

        Returns a list of result dicts, one per step (repeated steps
        are included as separate entries).
        """
        runners = _get_runners()
        results = []
        t_chain_start = time.monotonic()

        log("INFO", "SessionChain",
            "[%s] START  scenario=%s  target=%s  steps=%d  session=%s" % (
                "UE-%04d" % ue_index, self.name, self.target_ip,
                len(self._steps), self.session_id))

        for step_idx, step in enumerate(self._steps):
            runner = runners.get(step.protocol)
            if runner is None:
                log("WARNING", "SessionChain",
                    "Unknown protocol '%s' in step %d — skipping" % (
                        step.protocol, step_idx))
                continue

            for rep in range(step.repeat):
                # Build merged config: base → context overrides → step config
                cfg = {**self.base_config}
                cfg.update(self._context)          # inject shared context
                cfg.update(step.config)            # step overrides win
                cfg["ue_count"]   = 1
                cfg["session_id"] = self.session_id
                cfg["_chain_step"] = "%s[%d]" % (step.label, rep)

                # Resolve target: context["resolved_ip"] beats base target
                target = (cfg.pop("target_ip", None)
                          or self._context.get("resolved_ip")
                          or cfg.get("target")
                          or self.target_ip)
                cfg["target"] = target

                step_label = "%s[%d/%d]" % (step.label, rep + 1, step.repeat)
                log("INFO", "SessionChain",
                    "[UE-%04d] step %d/%d  %s  target=%s" % (
                        ue_index, step_idx + 1, len(self._steps),
                        step_label, target))

                try:
                    result = runner(target, ue_index, cfg)
                    ok = result.get("ok", True) if isinstance(result, dict) else bool(result)
                except Exception as exc:
                    log("WARNING", "SessionChain",
                        "[UE-%04d] step %s raised: %s" % (ue_index, step_label, exc))
                    result = {"ok": False, "error": str(exc),
                              "protocol": step.protocol, "step": step_label}
                    ok = False

                if not isinstance(result, dict):
                    result = {"ok": ok, "protocol": step.protocol}

                result["_step"]    = step_label
                result["_session"] = self.session_id
                results.append(result)

                # Extract context for subsequent steps
                if step.context_fn and result:
                    try:
                        updates = step.context_fn(result, self._context)
                        if updates:
                            self._context.update(updates)
                            log("DEBUG", "SessionChain",
                                "[UE-%04d] context updated: %s" % (
                                    ue_index, list(updates.keys())))
                    except Exception as exc:
                        log("WARNING", "SessionChain",
                            "context_fn failed: %s" % exc)

                if not ok and not step.skip_on_error:
                    log("WARNING", "SessionChain",
                        "[UE-%04d] step %s failed — aborting chain" % (
                            ue_index, step_label))
                    break

            else:
                # Think time after the step (only if not aborted)
                if step_idx < len(self._steps) - 1:
                    lo, hi = step.think_time_ms
                    sleep_s = self._rng.uniform(lo, hi) / 1000.0
                    time.sleep(sleep_s)
                continue
            break  # inner repeat loop broke → propagate abort

        total_ms = (time.monotonic() - t_chain_start) * 1000
        ok_count = sum(1 for r in results if r.get("ok", False))
        log("INFO", "SessionChain",
            "[UE-%04d] END  scenario=%s  steps=%d/%d ok  total=%.0fms  session=%s" % (
                ue_index, self.name, ok_count, len(results),
                total_ms, self.session_id))

        return results


# ── Pre-built context extractors ──────────────────────────────────────────────

def extract_dns_ip(result: dict, ctx: dict) -> dict:
    """
    After a DNS step, resolve the last queried domain to an IP using the OS
    resolver and expose it as ``resolved_ip`` for subsequent steps.

    Falls back gracefully: if resolution fails (sim-only env, NXDOMAIN, etc.)
    the context is left unchanged and the chain target stays as-is.
    """
    import socket as _socket
    domain = result.get("last_domain") or ctx.get("_dns_domain", "")
    if not domain:
        return {}
    try:
        infos = _socket.getaddrinfo(domain, None, _socket.AF_INET,
                                    _socket.SOCK_STREAM)
        if infos:
            ip = infos[0][4][0]
            log("DEBUG", "SessionChain",
                "extract_dns_ip: %s → %s" % (domain, ip))
            return {"resolved_ip": ip}
    except OSError:
        pass
    return {}


def make_dns_resolver(domain: str):
    """
    Return a context_fn that resolves *domain* to an IPv4 address and stores
    it as ``resolved_ip`` in the chain context so that the next step can use
    it as the target IP.

    Usage::

        chain.step("dns", ..., context_fn=make_dns_resolver("example.com"))
        chain.step("https", ...)  # will connect to the resolved IP
    """
    import socket as _socket

    def _resolve(result: dict, ctx: dict) -> dict:
        try:
            infos = _socket.getaddrinfo(domain, None, _socket.AF_INET,
                                        _socket.SOCK_STREAM)
            if infos:
                ip = infos[0][4][0]
                log("DEBUG", "SessionChain",
                    "make_dns_resolver: %s → %s" % (domain, ip))
                return {"resolved_ip": ip, "_dns_domain": domain}
        except OSError:
            pass
        return {"_dns_domain": domain}

    return _resolve


def extract_cookie(result: dict, ctx: dict) -> dict:
    """Forward HTTP Set-Cookie values to subsequent HTTP steps."""
    cookies = result.get("cookies_set", 0)
    if cookies:
        return {"_cookie_count": cookies}
    return {}


def extract_http_status(result: dict, ctx: dict) -> dict:
    """Surface the HTTP status code for conditional step logic."""
    return {"last_http_status": result.get("http_status", 0)}
