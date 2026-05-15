"""
Go Engine Runner — Python wrapper for the native Go GTP/SIP binaries.

Compiles Go source on first use (go build → cached binary).
Falls back to `go run` if build fails.

Binaries are placed in engines/go_engine/bin/:
  gtp_engine[.exe]
  sip_engine[.exe]
"""

import os
import shutil
import subprocess
import sys
import threading

from orchestrator.logger import log

_HERE    = os.path.dirname(os.path.abspath(__file__))
_BIN_DIR = os.path.join(_HERE, "bin")
_EXE     = ".exe" if sys.platform == "win32" else ""

_GTP_SRC = os.path.join(_HERE, "gtp")
_SIP_SRC = os.path.join(_HERE, "sip")
_GTP_BIN = os.path.join(_BIN_DIR, f"gtp_engine{_EXE}")
_SIP_BIN = os.path.join(_BIN_DIR, f"sip_engine{_EXE}")

_build_lock = threading.Lock()
_built: dict[str, bool] = {}   # "gtp" | "sip" → True/False


# ── Availability check ────────────────────────────────────────────────────────

def go_available() -> bool:
    """True if Go compiler is installed AND source files exist."""
    return (
        shutil.which("go") is not None
        and os.path.isfile(os.path.join(_GTP_SRC, "main.go"))
        and os.path.isfile(os.path.join(_SIP_SRC, "main.go"))
    )


def binary_available(proto: str) -> bool:
    """True if the compiled binary for proto ('gtp'|'sip') exists."""
    path = _GTP_BIN if proto == "gtp" else _SIP_BIN
    return os.path.isfile(path)


# ── Compiler ──────────────────────────────────────────────────────────────────

def _build(proto: str) -> bool:
    """
    Compile the Go source for proto into bin/.
    Returns True on success.  Thread-safe via _build_lock.
    """
    with _build_lock:
        if _built.get(proto):
            return True

        src  = _GTP_SRC if proto == "gtp" else _SIP_SRC
        out  = _GTP_BIN  if proto == "gtp" else _SIP_BIN

        os.makedirs(_BIN_DIR, exist_ok=True)

        try:
            result = subprocess.run(
                ["go", "build", "-o", out, "."],
                cwd     = src,
                capture_output = True,
                text    = True,
                timeout = 60,
            )
            if result.returncode == 0:
                log("INFO", "GoEngine", f"Built {proto} engine → {out}")
                _built[proto] = True
                return True
            else:
                log("WARNING", "GoEngine",
                    f"go build {proto} failed: {result.stderr.strip()}")
                return False
        except Exception as e:
            log("WARNING", "GoEngine", f"go build error: {e}")
            return False


def _ensure_built(proto: str) -> bool:
    """Return True if binary is ready (already built or just compiled)."""
    if binary_available(proto):
        return True
    if not go_available():
        return False
    return _build(proto)


# ── Runners ───────────────────────────────────────────────────────────────────

def run_go_gtp(target: str, imsi: str = "001010000000001",
               teid: int = None, count: int = 1) -> bool:
    """
    Run the Go GTP-C engine.
    Sends `count` Create Session Requests to target:2123.
    Uses compiled binary if available, falls back to `go run`.
    """
    if not _ensure_built("gtp"):
        # Fallback: go run (slower, recompiles each invocation)
        if not go_available():
            log("ERROR", "GoEngine", "Go not available — cannot run GTP engine")
            return False
        cmd = ["go", "run", "."]
        cwd = _GTP_SRC
    else:
        cmd = [_GTP_BIN]
        cwd = None

    cmd += [target, imsi]
    if teid is not None:
        cmd.append(str(teid))

    ok = True
    for i in range(count):
        try:
            result = subprocess.run(
                cmd, cwd=cwd,
                capture_output=True, text=True, timeout=10,
            )
            out = (result.stdout + result.stderr).strip()
            log("INFO" if result.returncode == 0 else "WARNING",
                "GoEngine", f"[GTP UE-{i}] {out}")
            if result.returncode != 0:
                ok = False
        except Exception as e:
            log("ERROR", "GoEngine", f"[GTP UE-{i}] {e}")
            ok = False

    return ok


def _local_ip_for(target: str) -> str:
    """Detect the real outbound IP toward target (no packets sent)."""
    import socket as _sock
    try:
        s = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM)
        s.connect((target, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def run_go_sip(target: str,
               steps: str = "REGISTER,INVITE,ACK,BYE",
               count: int = 1) -> bool:
    """
    Run the Go SIP engine.
    Sends `steps` SIP message sequence to target:5060.
    """
    if not _ensure_built("sip"):
        if not go_available():
            log("ERROR", "GoEngine", "Go not available — cannot run SIP engine")
            return False
        cmd = ["go", "run", "."]
        cwd = _SIP_SRC
    else:
        cmd = [_SIP_BIN]
        cwd = None

    local_ip = _local_ip_for(target)
    log("INFO", "GoEngine", f"SIP local outbound IP: {local_ip}")
    cmd += [target, steps, local_ip]

    ok = True
    for i in range(count):
        try:
            result = subprocess.run(
                cmd, cwd=cwd,
                capture_output=True, text=True, timeout=15,
            )
            out = (result.stdout + result.stderr).strip()
            log("INFO" if result.returncode == 0 else "WARNING",
                "GoEngine", f"[SIP UE-{i}] {out}")
            if result.returncode != 0:
                ok = False
        except Exception as e:
            log("ERROR", "GoEngine", f"[SIP UE-{i}] {e}")
            ok = False

    return ok
