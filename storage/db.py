"""SQLite store for execution results, normalized records, and agent sessions."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from integrations.schemas import ExecutionResult, NormalizedRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS executions (
    task_hash      TEXT PRIMARY KEY,
    adapter        TEXT NOT NULL,
    target         TEXT NOT NULL,
    args_json      TEXT NOT NULL,
    risk           TEXT NOT NULL,
    argv_json      TEXT NOT NULL,
    exit_code      INTEGER NOT NULL,
    duration_s     REAL NOT NULL,
    raw_sha256     TEXT NOT NULL,
    truncated      INTEGER NOT NULL DEFAULT 0,
    raw_excerpt    TEXT NOT NULL DEFAULT '',
    stderr_excerpt TEXT NOT NULL DEFAULT '',
    executed_ts    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    task_hash   TEXT NOT NULL REFERENCES executions(task_hash),
    adapter     TEXT NOT NULL,
    target      TEXT NOT NULL,
    record_type TEXT NOT NULL,
    data_json   TEXT NOT NULL,
    created_ts  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_records_task ON records(task_hash);
CREATE INDEX IF NOT EXISTS idx_records_type ON records(record_type);
CREATE TABLE IF NOT EXISTS sessions (
    engagement      TEXT PRIMARY KEY,
    specialist      TEXT NOT NULL,
    goal            TEXT NOT NULL,
    status          TEXT NOT NULL,
    transcript_json TEXT NOT NULL,
    steps_json      TEXT NOT NULL,
    delivered_json  TEXT NOT NULL,
    updated_ts      REAL NOT NULL
);
"""


class StorageError(Exception):
    """Raised when the store cannot be opened or written."""


class WicketStore:
    """One SQLite connection per process; WAL from the first open."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path))
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open store {self.path}: {exc}") from exc

    def insert_execution(self, result: ExecutionResult, args: dict, risk: str) -> None:
        """Persist one ExecutionResult and its records in a single atomic transaction."""
        ts = time.time()
        try:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO executions (task_hash, adapter, target, args_json,"
                    " risk, argv_json, exit_code, duration_s, raw_sha256, truncated,"
                    " raw_excerpt, stderr_excerpt, executed_ts)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        result.task_hash,
                        result.adapter,
                        result.target,
                        json.dumps(args, sort_keys=True, separators=(",", ":")),
                        risk,
                        json.dumps(result.argv, separators=(",", ":")),
                        result.exit_code,
                        result.duration_s,
                        result.raw_sha256,
                        int(result.truncated),
                        result.raw_excerpt,
                        result.stderr_excerpt,
                        ts,
                    ),
                )
                self._insert_records_rows(result.task_hash, result.records, ts)
        except sqlite3.IntegrityError as exc:
            raise StorageError(
                f"execution {result.task_hash[:12]}... already stored or violates FK "
                f"(single-use tickets must not be stored twice)"
            ) from exc
        except sqlite3.Error as exc:
            raise StorageError(f"insert failed for {result.task_hash[:12]}...: {exc}") from exc

    def insert_records(self, task_hash: str, records: list[NormalizedRecord]) -> None:
        ts = time.time()
        try:
            with self._conn:
                self._insert_records_rows(task_hash, records, ts)
        except sqlite3.Error as exc:
            raise StorageError(f"record insert failed for {task_hash[:12]}...: {exc}") from exc

    def _insert_records_rows(
        self, task_hash: str, records: list[NormalizedRecord], ts: float
    ) -> None:
        if not records:
            return
        self._conn.executemany(
            "INSERT INTO records (task_hash, adapter, target, record_type,"
            " data_json, created_ts) VALUES (?,?,?,?,?,?)",
            [
                (
                    task_hash,
                    rec.adapter,
                    rec.target,
                    rec.record_type,
                    json.dumps(rec.data, sort_keys=True, separators=(",", ":")),
                    ts,
                )
                for rec in records
            ],
        )

    def executions(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM executions ORDER BY executed_ts"
        ).fetchall()
        return [dict(r) for r in rows]

    def records(
        self,
        record_type: str | None = None,
        task_hash: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM records WHERE 1=1"
        params: list[Any] = []
        if record_type:
            query += " AND record_type=?"
            params.append(record_type)
        if task_hash:
            query += " AND task_hash=?"
            params.append(task_hash)
        query += " ORDER BY id"
        rows = self._conn.execute(query, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d.pop("data_json"))
            out.append(d)
        return out

    def save_session(
        self,
        *,
        engagement: str,
        specialist: str,
        goal: str,
        status: str,
        transcript: list[dict[str, str]],
        steps: list[dict[str, Any]],
        delivered: list[str],
    ) -> None:
        """Persist one agent session (upsert: the audit chain stays the
        durable security record; this only enables `run --continue`)."""
        try:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO sessions (engagement, specialist, goal, status,"
                    " transcript_json, steps_json, delivered_json, updated_ts)"
                    " VALUES (?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(engagement) DO UPDATE SET"
                    " specialist=excluded.specialist, goal=excluded.goal,"
                    " status=excluded.status, transcript_json=excluded.transcript_json,"
                    " steps_json=excluded.steps_json, delivered_json=excluded.delivered_json,"
                    " updated_ts=excluded.updated_ts",
                    (
                        engagement,
                        specialist,
                        goal,
                        status,
                        json.dumps(transcript, separators=(",", ":")),
                        json.dumps(steps, separators=(",", ":")),
                        json.dumps(delivered, separators=(",", ":")),
                        time.time(),
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"session save failed for {engagement!r}: {exc}") from exc

    def load_session(self, engagement: str) -> dict[str, Any] | None:
        """Return the persisted session or None (caller rebuilds models)."""
        row = self._conn.execute(
            "SELECT * FROM sessions WHERE engagement=?", (engagement,)
        ).fetchone()
        if row is None:
            return None
        return {
            "engagement": row["engagement"],
            "specialist": row["specialist"],
            "goal": row["goal"],
            "status": row["status"],
            "transcript": json.loads(row["transcript_json"]),
            "steps": json.loads(row["steps_json"]),
            "delivered": json.loads(row["delivered_json"]),
            "updated_ts": row["updated_ts"],
        }

    def close(self) -> None:
        self._conn.close()
