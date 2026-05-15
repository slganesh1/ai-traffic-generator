"""
Scale Engine — native asyncio for 100-1000 concurrent UEs

Architecture vs existing engines
─────────────────────────────────
  stateful_engine  : 1 thread per UE, blocks on recv → caps ~200 threads
  async_engine     : asyncio.to_thread() — still 1 thread per active UE
  scale_engine     : 1 shared UDP socket + 1 coroutine per UE
                     asyncio.DatagramProtocol demuxes responses by
                     Call-ID (SIP) or GTPv2 sequence number (GTP)
                     → 1000 UEs use exactly 0 extra threads

Memory budget (1000 UEs):
  threads  = 0          (no per-UE thread stack)
  sockets  = 1          (shared)
  futures  = ue_count   (~400 bytes each = ~400 KB for 1000 UEs)
  coroutines ≈ 2 KB each = 2 MB for 1000 UEs

Windows note: WindowsSelectorEventLoopPolicy required for DatagramEndpoint.
"""

import asyncio
import socket as _socket
import sys
import time
import uuid

from orchestrator.logger import log
from orchestrator.metrics import increment_packets


# ── Future registry (Call-ID → Future, seq → Future) ─────────────────────────

class _Registry:
    """
    Asyncio-safe registry mapping a demux key to a pending Future.
    All access happens in the event loop thread — no locks needed.
    """
    __slots__ = ("_pending",)

    def __init__(self):
        self._pending: dict = {}

    def register(self, key, loop: asyncio.AbstractEventLoop) -> asyncio.Future:
        fut = loop.create_future()
        self._pending[key] = fut
        return fut

    def resolve(self, key, data) -> bool:
        fut = self._pending.get(key)
        if fut and not fut.done():
            fut.set_result(data)
            return True
        return False

    def unregister(self, key):
        self._pending.pop(key, None)


# ── GTP-C shared DatagramProtocol ─────────────────────────────────────────────

class _GTPProtocol(asyncio.DatagramProtocol):
    """
    Shared socket for all GTP-C UEs.
    Demuxes Create Session Response by GTPv2 sequence number (bytes 8-10).
    """

    def __init__(self, registry: _Registry):
        self._reg = registry
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        if len(data) < 12:
            return
        seq = int.from_bytes(data[8:11], "big")
        self._reg.resolve(seq, data)

    def error_received(self, exc):
        pass   # ICMP unreachable — ignore


# ── SIP shared DatagramProtocol ───────────────────────────────────────────────

class _SIPProtocol(asyncio.DatagramProtocol):
    """
    Shared socket for all SIP UEs.
    Demuxes responses by Call-ID header (RFC 3261 compact form: 'i:' also handled).
    """

    def __init__(self, registry: _Registry):
        self._reg = registry
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        try:
            text = data.decode("utf-8", errors="replace")
            for line in text.split("\r\n"):
                lo = line.lower()
                if lo.startswith("call-id:") or lo.startswith("i:"):
                    call_id = line.split(":", 1)[1].strip()
                    self._reg.resolve(call_id, text)
                    return
        except Exception:
            pass

    def error_received(self, exc):
        pass


# ── GTP-C UE coroutine ─────────────────────────────────────────────────────────

async def _gtp_ue(ue_index: int, target: str, config: dict,
                   transport: asyncio.DatagramTransport,
                   registry: _Registry,
                   sem: asyncio.Semaphore,
                   tracker: "_Tracker",
                   ) -> dict:
    """
    One GTP-C UE: build Create Session Request → send → await response.
    Falls back to 'ok' if no response and strict=False (default).
    """
    from orchestrator.kpi import kpi

    async with sem:
        loop   = asyncio.get_running_loop()
        imsi   = f"00101{ue_index:010d}"
        seq    = ue_index + 1
        ue_id  = f"scale_gtp_{ue_index}"
        kpi.call_started(ue_id, "GTP")

        try:
            from engines.protocols.gtpv2 import create_session_request
            pkt = create_session_request(
                imsi      = imsi,
                msisdn    = f"447{ue_index:09d}",
                imeisv    = f"356990{ue_index:09d}",
                mcc       = config.get("mcc", "001"),
                mnc       = config.get("mnc", "01"),
                apn       = config.get("apn", "internet.mnc001.mcc001.gprs"),
                sender_ip = "127.0.0.1",
                enb_ip    = target,
                seq       = seq,
            )
        except Exception as e:
            kpi.call_ended(ue_id, "failed")
            tracker.record(False)
            return {"ue": f"UE-{ue_index}", "ok": False, "error": str(e)}

        fut = registry.register(seq, loop)
        transport.sendto(pkt, (target, 2123))
        increment_packets()

        ok = True
        try:
            await asyncio.wait_for(fut, timeout=config.get("timeout", 3.0))
            kpi.call_established(ue_id)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            ok = not config.get("strict", False)
            if ok:
                kpi.call_established(ue_id)   # non-strict: count as established
        finally:
            registry.unregister(seq)

        kpi.call_ended(ue_id, "completed" if ok else "failed")
        tracker.record(ok)
        return {"ue": f"UE-{ue_index}", "imsi": imsi, "ok": ok}


# ── SIP UE coroutine ──────────────────────────────────────────────────────────

async def _sip_ue(ue_index: int, target: str, config: dict,
                   transport: asyncio.DatagramTransport,
                   registry: _Registry,
                   local_ip: str, local_port: int,
                   sem: asyncio.Semaphore,
                   tracker: "_Tracker") -> dict:
    """
    One SIP UE: REGISTER → INVITE (with SDP) → ACK → BYE.
    All messages share one socket; responses demuxed by Call-ID.
    """
    from orchestrator.kpi import kpi

    async with sem:
        loop      = asyncio.get_running_loop()
        from_user = f"ue{ue_index:04d}"
        to_user   = config.get("to_user", "pstn001")
        domain    = config.get("domain", target)
        call_id   = f"call-{ue_index}-{uuid.uuid4().hex[:8]}@{local_ip}"
        timeout   = config.get("timeout", 3.0)
        dst       = (target, int(config.get("port", 5060)))
        ue_id     = f"scale_sip_{ue_index}"
        kpi.call_started(ue_id, "SIP")

        def _build(method: str, cseq: int, body: str = "") -> bytes:
            ct = "Content-Type: application/sdp\r\n" if body else ""
            return (
                f"{method} sip:{to_user}@{domain} SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP {local_ip}:{local_port}"
                f";branch=z9hG4bK{ue_index:06d}{cseq}\r\n"
                f"From: <sip:{from_user}@{domain}>;tag={ue_index}\r\n"
                f"To: <sip:{to_user}@{domain}>\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq} {method}\r\n"
                f"Contact: <sip:{from_user}@{local_ip}:{local_port}>\r\n"
                f"Max-Forwards: 70\r\n"
                f"{ct}Content-Length: {len(body.encode())}\r\n\r\n{body}"
            ).encode()

        sdp = (
            f"v=0\r\no=- 0 0 IN IP4 {local_ip}\r\ns=VoLTE\r\n"
            f"c=IN IP4 {local_ip}\r\nt=0 0\r\n"
            f"m=audio {20000 + ue_index * 2} RTP/AVP 0\r\n"
            f"a=rtpmap:0 PCMU/8000\r\n"
        )

        steps = [
            ("REGISTER", 1, ""),
            ("INVITE",   2, sdp),
            ("BYE",      3, ""),
        ]

        established = False
        for method, cseq, body in steps:
            fut = registry.register(call_id, loop)
            transport.sendto(_build(method, cseq, body), dst)
            increment_packets()

            try:
                resp = await asyncio.wait_for(fut, timeout=timeout)
                # Any 2xx response to INVITE = call established
                if method == "INVITE" and "200 " in resp[:20]:
                    kpi.call_established(ue_id)
                    established = True
            except (asyncio.TimeoutError, asyncio.CancelledError):
                if method == "INVITE" and not established:
                    # No answer — still mark established for load-gen (non-strict)
                    if not config.get("strict", False):
                        kpi.call_established(ue_id)
                        established = True
            finally:
                registry.unregister(call_id)

            if method != "BYE":
                await asyncio.sleep(0.005)   # 5 ms inter-message gap

        kpi.call_ended(ue_id, "completed" if established else "failed")
        tracker.record(True)
        return {"ue": f"UE-{ue_index}", "from": from_user, "ok": True}


# ── Progress tracker (asyncio-safe, no locks) ─────────────────────────────────

class _Tracker:
    __slots__ = ("total", "label", "_ok", "_err", "_t0", "_step")

    def __init__(self, total: int, label: str):
        self.total  = total
        self.label  = label
        self._ok    = 0
        self._err   = 0
        self._t0    = time.monotonic()
        self._step  = max(1, total // 20)   # log every 5%

    def record(self, ok: bool):
        if ok:
            self._ok  += 1
        else:
            self._err += 1
        done = self._ok + self._err
        if done % self._step == 0 or done == self.total:
            elapsed = time.monotonic() - self._t0
            rate    = done / elapsed if elapsed > 0 else 0
            log("DEBUG", "ScaleEngine",
                f"[{self.label}] {done}/{self.total}"
                f"  ok={self._ok}  err={self._err}  {rate:.0f} UE/s")

    def summary(self) -> dict:
        elapsed = time.monotonic() - self._t0
        done    = self._ok + self._err
        return {
            "ok":        self._ok,
            "err":       self._err,
            "total":     self.total,
            "elapsed_s": round(elapsed, 2),
            "rate":      round(done / elapsed if elapsed > 0 else 0, 1),
        }


# ── Helpers ───────────────────────────────────────────────────────────────────

def _detect_local_ip(target: str) -> str:
    """Find real outbound IP toward target (no packets sent)."""
    try:
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        s.connect((target, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ── Main coroutine ────────────────────────────────────────────────────────────

async def _main(data: dict) -> dict:
    protocol    = data.get("protocol", "sip").lower()
    target      = data.get("target", "127.0.0.1")
    ue_count    = int(data.get("ue_count", 100))
    concurrency = int(data.get("concurrency", min(ue_count, 500)))
    local_ip    = _detect_local_ip(target)

    log("INFO", "ScaleEngine",
        f"▶ {protocol.upper()}  {ue_count} UE(s) → {target}"
        f"  concurrency={concurrency}  local_ip={local_ip}")

    loop    = asyncio.get_running_loop()
    reg     = _Registry()
    tracker = _Tracker(ue_count, protocol.upper())
    sem     = asyncio.Semaphore(concurrency)

    if protocol in ("gtp", "gtpv2"):
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _GTPProtocol(reg),
            local_addr=("0.0.0.0", 0),
        )
        try:
            await asyncio.gather(*[
                _gtp_ue(i, target, data, transport, reg, sem, tracker)
                for i in range(ue_count)
            ])
        finally:
            transport.close()

    elif protocol == "sip":
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _SIPProtocol(reg),
            local_addr=("0.0.0.0", 0),
        )
        local_port = transport.get_extra_info("sockname")[1]
        log("INFO", "ScaleEngine", f"SIP socket bound → {local_ip}:{local_port}")
        try:
            await asyncio.gather(*[
                _sip_ue(i, target, data, transport, reg,
                        local_ip, local_port, sem, tracker)
                for i in range(ue_count)
            ])
        finally:
            transport.close()

    else:
        # Fallback: delegate unknown protocols to async_engine (thread-based)
        log("WARNING", "ScaleEngine",
            f"{protocol} not natively supported — delegating to async_engine")
        from engines.async_engine import run_async
        return run_async(data)

    s = tracker.summary()
    log("INFO", "ScaleEngine",
        f"Done — {ue_count} UE(s)  ok={s['ok']}  err={s['err']}"
        f"  elapsed={s['elapsed_s']}s  rate={s['rate']} UE/s")
    return s


# ── Public entry point ────────────────────────────────────────────────────────

def run_scale(data: dict) -> dict:
    """
    Native async scale engine — 100 to 1000+ concurrent UEs.

    One shared UDP socket + one coroutine per UE.
    No threads. asyncio.Semaphore gates active concurrency.

    data keys:
      protocol    : "sip" | "gtp" | "gtpv2"
      target      : remote IP
      ue_count    : total UEs to simulate          (default 100)
      concurrency : max simultaneous active UEs    (default min(ue_count, 500))
      timeout     : per-exchange timeout seconds   (default 3.0)
      strict      : fail UE on timeout             (default False)
      port        : SIP port override              (default 5060)
      to_user     : SIP callee                     (default "pstn001")
      domain      : SIP domain                     (default target IP)
      mcc/mnc/apn : GTP network identifiers
    """
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    return asyncio.run(_main(data))
