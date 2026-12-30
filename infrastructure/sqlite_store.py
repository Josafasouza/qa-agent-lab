from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import threading

from domain.entities import PipelineCheckpoint
from domain.exceptions import ValidationError


def _ensure_parent_dir(db_path: str) -> None:
    if db_path == ":memory:":
        return
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)


class SqliteAtomicStanGenerator:
    """Atomic per-terminal DE11 STAN generator backed by SQLite with 999999 wrap-around."""

    MAX_STAN = 999_999

    def __init__(self, db_path: str) -> None:
        if not db_path or not db_path.strip():
            raise ValidationError("SQLite db_path cannot be empty.")
        self._db_path = db_path
        self._lock = threading.Lock()
        _ensure_parent_dir(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stan_sequences (
                    terminal_id TEXT PRIMARY KEY,
                    current_stan INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

    def next_stan(self, terminal_id: str) -> str:
        normalized = terminal_id.strip().upper()
        if not normalized or len(normalized) > 8:
            raise ValidationError("terminal_id must be between 1 and 8 characters.")
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT current_stan FROM stan_sequences WHERE terminal_id = ?",
                    (normalized,),
                ).fetchone()
                if row is None:
                    next_val = 1
                    conn.execute(
                        "INSERT INTO stan_sequences (terminal_id, current_stan, updated_at) VALUES (?, ?, ?)",
                        (normalized, next_val, now_iso),
                    )
                else:
                    current_val = int(row[0])
                    next_val = 1 if current_val >= self.MAX_STAN else current_val + 1
                    conn.execute(
                        "UPDATE stan_sequences SET current_stan = ?, updated_at = ? WHERE terminal_id = ?",
                        (next_val, now_iso, normalized),
                    )
                conn.execute("COMMIT")
                return f"{next_val:06d}"
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def set_current_stan(self, terminal_id: str, value: int) -> None:
        normalized = terminal_id.strip().upper()
        if not normalized or len(normalized) > 8:
            raise ValidationError("terminal_id must be between 1 and 8 characters.")
        if value < 0 or value > self.MAX_STAN:
            raise ValidationError(f"STAN value must be between 0 and {self.MAX_STAN}.")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO stan_sequences (terminal_id, current_stan, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(terminal_id) DO UPDATE SET
                    current_stan = excluded.current_stan,
                    updated_at = excluded.updated_at
                """,
                (normalized, value, now_iso),
            )
            conn.execute("COMMIT")


class SqliteCheckpointStore:
    """Durable SQLite checkpoint store surviving container and process restarts."""

    def __init__(self, db_path: str) -> None:
        if not db_path or not db_path.strip():
            raise ValidationError("SQLite db_path cannot be empty.")
        self._db_path = db_path
        self._lock = threading.Lock()
        _ensure_parent_dir(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS pipeline_checkpoints (
                        thread_id TEXT PRIMARY KEY,
                        status TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_checkpoints_updated_at
                    ON pipeline_checkpoints (updated_at DESC)
                    """
                )

    def save(self, checkpoint: PipelineCheckpoint) -> None:
        payload_json = checkpoint.model_dump_json()
        with self._lock, closing(self._connect()) as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO pipeline_checkpoints (thread_id, status, payload_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(thread_id) DO UPDATE SET
                        status = excluded.status,
                        payload_json = excluded.payload_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        checkpoint.thread_id,
                        checkpoint.status.value,
                        payload_json,
                        checkpoint.created_at,
                        checkpoint.updated_at,
                    ),
                )

    def get(self, thread_id: str) -> PipelineCheckpoint | None:
        if not thread_id or not thread_id.strip():
            raise ValidationError("thread_id cannot be empty.")
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload_json FROM pipeline_checkpoints WHERE thread_id = ?",
                (thread_id.strip(),),
            ).fetchone()
        if row is None:
            return None
        return PipelineCheckpoint.model_validate_json(row[0])

    def list_recent(self, limit: int = 50) -> list[PipelineCheckpoint]:
        if limit < 1 or limit > 500:
            raise ValidationError("limit must be between 1 and 500.")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT payload_json FROM pipeline_checkpoints ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [PipelineCheckpoint.model_validate_json(row[0]) for row in rows]

    def health_check(self) -> bool:
        try:
            with self._lock, closing(self._connect()) as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False
