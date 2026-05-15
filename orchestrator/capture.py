"""
Ring buffer of recently generated packets — shown in the Inspector tab.
Each entry holds raw bytes, decoded protocol fields, and metadata.

Session correlation
-------------------
Call ``set_session(session_id, ue_id)`` at the start of a UE's execution thread
and ``clear_session()`` when it finishes.  All ``capture()`` calls on that thread
are automatically tagged with the session — no changes needed in individual SMs.

PCAP recording
--------------
Call ``start_pcap(path)`` / ``stop_pcap()`` from ``orchestrator.pcap_writer``
to begin/end writing a Wireshark-compatible .pcap file.  Every ``capture()``
call automatically forwards the raw bytes to the writer when recording is active.
"""
import threading
import uuid as _uuid
from collections import deque
from datetime import datetime

_lock    = threading.Lock()
_packets = deque(maxlen=2000)   # enlarged: sessions can be 11+ packets each
_seq     = 0
_local   = threading.local()    # per-thread session context


# ── Session context helpers ───────────────────────────────────────────────────

def set_session(session_id: str = None, ue_id: str = "") -> str:
    """
    Tag all subsequent capture() calls in this thread with *session_id*.
    Returns the session_id that was set (generated if not provided).
    Call clear_session() when the UE's execution finishes.
    """
    sid = session_id or _uuid.uuid4().hex[:12]
    _local.session_id = sid
    _local.ue_id      = ue_id or ""
    return sid


def clear_session():
    """Remove session tagging for this thread."""
    _local.session_id = None
    _local.ue_id      = ""


def current_session() -> str | None:
    """Return the session_id active on this thread, or None."""
    return getattr(_local, "session_id", None)


# ── Core capture function ─────────────────────────────────────────────────────

def capture(proto: str, dst: str, port: int, raw: bytes, fields: dict = None):
    global _seq
    session_id = getattr(_local, "session_id", None)
    ue_id      = getattr(_local, "ue_id",      "")
    direction  = (fields or {}).get("direction", "")

    with _lock:
        _seq += 1
        _packets.append({
            "seq":        _seq,
            "ts":         datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "proto":      proto,
            "dst":        dst,
            "port":       port,
            "size":       len(raw),
            "hex":        raw.hex(),
            "fields":     fields or {},
            "session_id": session_id,
            "ue_id":      ue_id,
            "direction":  direction,
        })

    # Forward to PCAP file writer (no-op when no file is open)
    try:
        from orchestrator.pcap_writer import write_packet
        write_packet(proto, dst, port, raw)
    except Exception:
        pass


# ── Query helpers ─────────────────────────────────────────────────────────────

def get_captures(limit: int = 100) -> list:
    with _lock:
        return list(_packets)[-limit:]


def get_sessions() -> list[dict]:
    """
    Return one summary dict per unique session_id, ordered by first-seen time.

    Each dict: { session_id, ue_id, count, protos, ts_start, ts_end }
    Sessions without an id (untagged packets) are grouped under session_id=None.
    """
    with _lock:
        seen: dict[str | None, dict] = {}
        for p in _packets:
            sid = p.get("session_id")
            if sid not in seen:
                seen[sid] = {
                    "session_id": sid,
                    "ue_id":      p.get("ue_id", ""),
                    "count":      0,
                    "protos":     [],
                    "ts_start":   p["ts"],
                    "ts_end":     p["ts"],
                }
            e = seen[sid]
            e["count"]  += 1
            e["ts_end"]  = p["ts"]
            proto = p["proto"]
            if proto not in e["protos"]:
                e["protos"].append(proto)
        # Put tagged sessions first, untagged last
        tagged   = [v for k, v in seen.items() if k is not None]
        untagged = [v for k, v in seen.items() if k is None]
        return tagged + untagged


def clear():
    global _seq
    with _lock:
        _packets.clear()
        _seq = 0
