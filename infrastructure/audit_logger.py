from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
from typing import Any
import uuid

from domain.entities import AuditEvent, AuditVerificationResult
from domain.exceptions import ValidationError
from domain.services import sanitize_dict_for_audit


class SqliteHmacAuditLogger:
    """Append-only SQLite audit log with HMAC-SHA256 hash chaining."""

    GENESIS_HASH = "GENESIS"

    def __init__(self, db_path: str, hmac_secret: str) -> None:
        if not db_path or not db_path.strip():
            raise ValidationError("Audit SQLite db_path cannot be empty.")
        if not hmac_secret or not hmac_secret.strip():
            raise ValidationError("Audit HMAC secret cannot be empty.")
        self._db_path = db_path
        self._secret = hmac_secret.encode("utf-8")
        self._lock = threading.Lock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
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
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    thread_id TEXT,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    hmac_signature TEXT NOT NULL
                )
                """
            )

    def _sign_record(
        self,
        *,
        event_id: str,
        timestamp: str,
        event_type: str,
        actor_id: str,
        actor_role: str,
        thread_id: str | None,
        payload_json: str,
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "event_id": event_id,
                "timestamp": timestamp,
                "event_type": event_type,
                "actor_id": actor_id,
                "actor_role": actor_role,
                "thread_id": thread_id,
                "payload_json": payload_json,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()

    def append(
        self,
        *,
        event_type: str,
        actor_id: str,
        actor_role: str,
        payload: dict[str, Any],
        thread_id: str | None = None,
    ) -> AuditEvent:
        if not event_type or not event_type.strip():
            raise ValidationError("event_type cannot be empty.")
        if not actor_id or not actor_id.strip():
            raise ValidationError("actor_id cannot be empty.")
        if not actor_role or not actor_role.strip():
            raise ValidationError("actor_role cannot be empty.")

        safe_payload = sanitize_dict_for_audit(payload)
        payload_json = json.dumps(safe_payload, sort_keys=True, ensure_ascii=False)
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                last_row = conn.execute(
                    "SELECT hmac_signature FROM audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last_row[0] if last_row is not None else self.GENESIS_HASH
                signature = self._sign_record(
                    event_id=event_id,
                    timestamp=timestamp,
                    event_type=event_type.strip(),
                    actor_id=actor_id.strip(),
                    actor_role=actor_role.strip(),
                    thread_id=thread_id,
                    payload_json=payload_json,
                    prev_hash=prev_hash,
                )
                cursor = conn.execute(
                    """
                    INSERT INTO audit_log (
                        event_id, timestamp, event_type, actor_id, actor_role,
                        thread_id, payload_json, prev_hash, hmac_signature
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        timestamp,
                        event_type.strip(),
                        actor_id.strip(),
                        actor_role.strip(),
                        thread_id,
                        payload_json,
                        prev_hash,
                        signature,
                    ),
                )
                seq = int(cursor.lastrowid)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        return AuditEvent(
            seq=seq,
            event_id=event_id,
            timestamp=timestamp,
            event_type=event_type.strip(),
            actor_id=actor_id.strip(),
            actor_role=actor_role.strip(),
            thread_id=thread_id,
            payload=safe_payload,
            prev_hash=prev_hash,
            hmac_signature=signature,
        )

    def list_events(self, limit: int = 100) -> list[AuditEvent]:
        if limit < 1 or limit > 500:
            raise ValidationError("Audit list limit must be between 1 and 500.")
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, event_type, actor_id, actor_role,
                       thread_id, payload_json, prev_hash, hmac_signature
                FROM audit_log
                ORDER BY seq DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            AuditEvent(
                seq=int(r[0]),
                event_id=r[1],
                timestamp=r[2],
                event_type=r[3],
                actor_id=r[4],
                actor_role=r[5],
                thread_id=r[6],
                payload=json.loads(r[7]),
                prev_hash=r[8],
                hmac_signature=r[9],
            )
            for r in rows
        ]

    def verify_chain(self) -> AuditVerificationResult:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, event_type, actor_id, actor_role,
                       thread_id, payload_json, prev_hash, hmac_signature
                FROM audit_log
                ORDER BY seq ASC
                """
            ).fetchall()

        total = len(rows)
        expected_prev = self.GENESIS_HASH
        checked = 0

        for row in rows:
            seq = int(row[0])
            checked += 1
            if row[8] != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    total_events=total,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason=f"Hash chain discontinuity detected at seq={seq} (prev_hash mismatch).",
                )
            recomputed = self._sign_record(
                event_id=row[1],
                timestamp=row[2],
                event_type=row[3],
                actor_id=row[4],
                actor_role=row[5],
                thread_id=row[6],
                payload_json=row[7],
                prev_hash=row[8],
            )
            if not hmac.compare_digest(recomputed, row[9]):
                return AuditVerificationResult(
                    valid=False,
                    total_events=total,
                    checked_events=checked,
                    broken_at_seq=seq,
                    reason=f"HMAC SHA-256 signature mismatch at seq={seq} (record tampered).",
                )
            expected_prev = row[9]

        return AuditVerificationResult(
            valid=True,
            total_events=total,
            checked_events=checked,
            broken_at_seq=None,
            reason="Cadeia HMAC SHA-256 íntegra: nenhuma adulteração detectada.",
        )

    def run_tamper_demo(self) -> dict[str, Any]:
        """Isolated didactic tamper-detection simulation in a temporary SQLite database."""
        with tempfile.TemporaryDirectory(prefix="qa_audit_demo_") as tmp_dir:
            demo_db = str(Path(tmp_dir) / "tamper_demo.db")
            demo_logger = SqliteHmacAuditLogger(
                db_path=demo_db,
                hmac_secret=self._secret.decode("utf-8"),
            )
            demo_logger.append(
                event_type="PIPELINE_STARTED",
                actor_id="qa.analyst",
                actor_role="QA_ANALYST",
                thread_id="demo-thread-001",
                payload={"channel": "POS", "amount_cents": 15000},
            )
            demo_logger.append(
                event_type="ISO_PAYLOAD_GENERATED",
                actor_id="qa.analyst",
                actor_role="QA_ANALYST",
                thread_id="demo-thread-001",
                payload={"de02_pan_masked": "411111******1111", "de04_amount_cents": "000000015000"},
            )
            demo_logger.append(
                event_type="HITL_APPROVED",
                actor_id="qa.lead",
                actor_role="QA_LEAD",
                thread_id="demo-thread-001",
                payload={"decision": "APPROVE"},
            )

            before = demo_logger.verify_chain()

            conn = sqlite3.connect(demo_db)
            try:
                tampered_payload = json.dumps(
                    {"de02_pan_masked": "411111******1111", "de04_amount_cents": "000099999900"},
                    sort_keys=True,
                )
                conn.execute(
                    "UPDATE audit_log SET payload_json = ? WHERE seq = 2",
                    (tampered_payload,),
                )
                conn.commit()
            finally:
                conn.close()

            after = demo_logger.verify_chain()
            return {
                "isolated_database": True,
                "production_audit_untouched": True,
                "tampered_field": "seq=2 payload_json (DE04 alterado de R$ 150,00 para R$ 999.999,00)",
                "before_tamper": before.model_dump(),
                "after_tamper": after.model_dump(),
            }
