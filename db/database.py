"""
SQLite persistence layer — test runs, captured packets, saved profiles.
Uses only the built-in sqlite3 module (no extra dependencies).
"""
import json
import os
import sqlite3
import threading
from datetime import datetime

_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "traffic_gen.db"
)
os.makedirs(os.path.dirname(_DB_PATH), exist_ok=True)

_lock = threading.Lock()

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS test_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL DEFAULT 'Unnamed Run',
    protocol      TEXT,
    target        TEXT,
    mode          TEXT    DEFAULT 'scenario',
    status        TEXT    DEFAULT 'running',
    config        TEXT    DEFAULT '{}',
    started_at    TEXT,
    ended_at      TEXT,
    packets_sent  INTEGER DEFAULT 0,
    scenarios_run INTEGER DEFAULT 0,
    errors        INTEGER DEFAULT 0,
    peak_pps      REAL    DEFAULT 0,
    duration_sec  REAL    DEFAULT 0,
    notes         TEXT    DEFAULT ''
);

CREATE TABLE IF NOT EXISTS captured_packets (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id   INTEGER NOT NULL REFERENCES test_runs(id) ON DELETE CASCADE,
    seq      INTEGER,
    ts       TEXT,
    proto    TEXT,
    dst      TEXT,
    port     INTEGER,
    size     INTEGER,
    hex_data TEXT,
    fields   TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_cap_run ON captured_packets(run_id);

CREATE TABLE IF NOT EXISTS saved_profiles (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT UNIQUE NOT NULL,
    config     TEXT DEFAULT '{}',
    created_at TEXT,
    used_count INTEGER DEFAULT 0
);
"""


def _connect() -> sqlite3.Connection:
    c = sqlite3.connect(_DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with _lock:
        with _connect() as c:
            c.executescript(_SCHEMA)


# ── Test Runs ─────────────────────────────────────────────────────────────────

def start_run(name: str, protocol: str, target: str, mode: str, config: dict) -> int:
    with _lock:
        with _connect() as c:
            cur = c.execute(
                """INSERT INTO test_runs
                   (name, protocol, target, mode, config, started_at)
                   VALUES (?,?,?,?,?,?)""",
                (name, protocol, target, mode,
                 json.dumps(config), datetime.utcnow().isoformat(timespec="seconds"))
            )
            return cur.lastrowid


def end_run(run_id: int, packets_sent: int, scenarios_run: int,
            errors: int, peak_pps: float, duration: float,
            status: str = "passed"):
    with _lock:
        with _connect() as c:
            c.execute(
                """UPDATE test_runs
                   SET status=?, ended_at=?, packets_sent=?,
                       scenarios_run=?, errors=?, peak_pps=?, duration_sec=?
                   WHERE id=?""",
                (status, datetime.utcnow().isoformat(timespec="seconds"),
                 packets_sent, scenarios_run, errors,
                 round(peak_pps, 1), round(duration, 2), run_id)
            )


def save_captures(run_id: int, captures: list):
    """Persist up to 200 captured packets from a run."""
    with _lock:
        with _connect() as c:
            for cap in captures[:200]:
                c.execute(
                    """INSERT INTO captured_packets
                       (run_id,seq,ts,proto,dst,port,size,hex_data,fields)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (run_id, cap.get("seq"), cap.get("ts"),
                     cap.get("proto"), cap.get("dst"), cap.get("port"),
                     cap.get("size"), cap.get("hex", ""),
                     json.dumps(cap.get("fields", {})))
                )


def get_runs(limit: int = 200) -> list:
    with _connect() as c:
        rows = c.execute(
            "SELECT * FROM test_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["config"] = json.loads(d.get("config") or "{}")
        except Exception:
            d["config"] = {}
        result.append(d)
    return result


def get_run_detail(run_id: int) -> dict | None:
    with _connect() as c:
        row = c.execute(
            "SELECT * FROM test_runs WHERE id=?", (run_id,)
        ).fetchone()
        if not row:
            return None
        run = dict(row)
        try:
            run["config"] = json.loads(run.get("config") or "{}")
        except Exception:
            run["config"] = {}

        pkts = c.execute(
            """SELECT * FROM captured_packets
               WHERE run_id=? ORDER BY seq LIMIT 200""",
            (run_id,)
        ).fetchall()

    run["captures"] = []
    for p in pkts:
        pd = dict(p)
        try:
            pd["fields"] = json.loads(pd.get("fields") or "{}")
        except Exception:
            pd["fields"] = {}
        pd["hex"] = pd.pop("hex_data", "")
        run["captures"].append(pd)
    return run


def delete_run(run_id: int):
    with _lock:
        with _connect() as c:
            c.execute("DELETE FROM captured_packets WHERE run_id=?", (run_id,))
            c.execute("DELETE FROM test_runs WHERE id=?", (run_id,))


def get_run_stats() -> dict:
    with _connect() as c:
        row = c.execute("""
            SELECT COUNT(*) as total,
                   SUM(packets_sent) as total_packets,
                   MAX(peak_pps) as max_pps,
                   SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) as failures
            FROM test_runs
        """).fetchone()
    return dict(row) if row else {}


# ── Saved Profiles ────────────────────────────────────────────────────────────

def save_profile(name: str, config: dict) -> dict:
    with _lock:
        with _connect() as c:
            c.execute(
                """INSERT INTO saved_profiles (name,config,created_at,used_count)
                   VALUES (?,?,?,0)
                   ON CONFLICT(name) DO UPDATE
                   SET config=excluded.config, created_at=excluded.created_at""",
                (name, json.dumps(config),
                 datetime.utcnow().isoformat(timespec="seconds"))
            )
    return {"name": name, "config": config}


def get_profiles() -> list:
    with _connect() as c:
        rows = c.execute(
            "SELECT * FROM saved_profiles ORDER BY used_count DESC, id DESC"
        ).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["config"] = json.loads(d.get("config") or "{}")
        except Exception:
            d["config"] = {}
        result.append(d)
    return result


def delete_profile(name: str):
    with _lock:
        with _connect() as c:
            c.execute("DELETE FROM saved_profiles WHERE name=?", (name,))


def use_profile(name: str):
    with _lock:
        with _connect() as c:
            c.execute(
                "UPDATE saved_profiles SET used_count=used_count+1 WHERE name=?",
                (name,)
            )


# ── Initialise on import ──────────────────────────────────────────────────────
init_db()
