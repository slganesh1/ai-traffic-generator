import logging
import os
import threading
from collections import deque
from datetime import datetime

_log_queue = deque(maxlen=1000)
_lock = threading.Lock()

LOG_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
}

def _setup_file_logger():
    os.makedirs("logs", exist_ok=True)
    logger = logging.getLogger("traffic_gen")
    logger.propagate = False  # don't bubble up to root logger's cp1252 console handler
    if not logger.handlers:
        logger.setLevel(logging.DEBUG)
        fh = logging.FileHandler("logs/traffic.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    return logger

_file_logger = _setup_file_logger()

def log(level: str, component: str, message: str):
    entry = {
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "level": level.upper(),
        "component": component,
        "message": message,
    }
    with _lock:
        _log_queue.append(entry)
    _file_logger.log(LOG_LEVELS.get(level.upper(), logging.INFO), f"[{component}] {message}")

def get_logs():
    with _lock:
        return list(_log_queue)

def clear_logs():
    with _lock:
        _log_queue.clear()
