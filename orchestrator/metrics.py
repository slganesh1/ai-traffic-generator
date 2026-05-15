import threading
import time
from datetime import datetime

_lock = threading.Lock()
_data = {
    "packets_sent": 0,
    "scenarios_run": 0,
    "errors": 0,
    "history": [],
    "pps_window": [],
    "current_pps": 0,
    "peak_pps": 0,
    "start_time": None,
}

def increment_packets(n: int = 1):
    with _lock:
        _data["packets_sent"] += n
        now = time.time()
        _data["pps_window"].append((now, n))
        _data["pps_window"] = [(t, c) for t, c in _data["pps_window"] if now - t < 2]
        _data["current_pps"] = round(sum(c for _, c in _data["pps_window"]) / 2)
        if _data["current_pps"] > _data["peak_pps"]:
            _data["peak_pps"] = _data["current_pps"]
        _data["history"].append({
            "ts": datetime.now().strftime("%H:%M:%S"),
            "packets": _data["packets_sent"],
            "pps": _data["current_pps"],
        })
        if len(_data["history"]) > 300:
            _data["history"] = _data["history"][-300:]

def increment_scenarios():
    with _lock:
        _data["scenarios_run"] += 1
        _data["start_time"] = time.time()

def increment_errors():
    with _lock:
        _data["errors"] += 1

def get_metrics() -> dict:
    with _lock:
        elapsed = round(time.time() - _data["start_time"], 1) if _data["start_time"] else 0
        return {
            "packets_sent":  _data["packets_sent"],
            "scenarios_run": _data["scenarios_run"],
            "errors":        _data["errors"],
            "current_pps":   _data["current_pps"],
            "peak_pps":      _data["peak_pps"],
            "elapsed":       elapsed,
            "history":       list(_data["history"]),
        }

def reset():
    with _lock:
        _data["packets_sent"] = 0
        _data["scenarios_run"] = 0
        _data["errors"] = 0
        _data["history"] = []
        _data["pps_window"] = []
        _data["current_pps"] = 0
        _data["peak_pps"] = 0
        _data["start_time"] = None
