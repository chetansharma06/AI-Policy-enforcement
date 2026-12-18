"""Queued, append-only decision persistence and hash-chain construction."""

import json
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4

from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.decisions.chain import GENESIS_HASH, compute_row_hash
from backend.app.models import Decision


class DecisionWriter(Protocol):
    """Interface for persisting an enforcement decision."""

    def write(
        self,
        session: Session,
        *,
        request_id: str,
        user_id: str | None,
        policy_version_id: str | None,
        action: str,
        effect: str,
        reason: str,
        request_payload: dict[str, Any],
        role: str | None = None,
        department: str | None = None,
        model: str | None = None,
        tool: str | None = None,
        matched_rule_ids: list[str] | None = None,
        exception_id: str | None = None,
        exception_approver_id: str | None = None,
        content_hash: str = "",
        request_hash: str = "",
        redacted_preview: str = "",
        latency_ms: float = 0.0,
    ) -> str:
        """Queue a privacy-safe decision row and return its identifier."""


@dataclass(frozen=True)
class _DecisionItem:
    engine: Engine
    fields: dict[str, Any]


_STOP = object()


class DatabaseDecisionWriter:
    """Bounded asynchronous writer that serializes each immutable chain append."""

    def __init__(self) -> None:
        self._queue: queue.Queue[_DecisionItem | object] = queue.Queue(
            maxsize=get_settings().decision_queue_size
        )
        self._state_lock = threading.Lock()
        self._error_lock = threading.Lock()
        self._errors: list[tuple[_DecisionItem, Exception]] = []
        self._thread: threading.Thread | None = None
        self._accepting = False

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and self._accepting

    def start(self) -> None:
        """Start the single ordered flush worker; safe to call more than once."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                self._accepting = True
                return
            self._accepting = True
            self._thread = threading.Thread(
                target=self._run,
                name="decision-flush-worker",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        """Stop accepting queued writes and flush all accepted rows before returning."""
        with self._state_lock:
            thread = self._thread
            if thread is None or not thread.is_alive():
                self._accepting = False
                self._retry_failed_items()
                return
            self._accepting = False
        flush_error: Exception | None = None
        try:
            self._queue.join()
            self._retry_failed_items()
        except Exception as exc:
            flush_error = exc
        finally:
            self._queue.put(_STOP)
            thread.join()
        with self._state_lock:
            self._thread = None
        if flush_error is not None:
            raise flush_error

    def flush(self) -> None:
        """Wait until accepted writes are persisted and surface worker failures."""
        self._queue.join()
        self._retry_failed_items()

    def write(
        self,
        session: Session,
        *,
        request_id: str,
        user_id: str | None,
        policy_version_id: str | None,
        action: str,
        effect: str,
        reason: str,
        request_payload: dict[str, Any],
        role: str | None = None,
        department: str | None = None,
        model: str | None = None,
        tool: str | None = None,
        matched_rule_ids: list[str] | None = None,
        exception_id: str | None = None,
        exception_approver_id: str | None = None,
        content_hash: str = "",
        request_hash: str = "",
        redacted_preview: str = "",
        latency_ms: float = 0.0,
    ) -> str:
        decision_id = str(uuid4())
        fields = {
            "id": decision_id,
            "request_id": request_id,
            "user_id": user_id,
            "policy_version_id": policy_version_id,
            "exception_id": exception_id,
            "exception_approver_id": exception_approver_id,
            "action": action,
            "effect": effect,
            "role": role,
            "department": department,
            "model": model,
            "tool": tool,
            "reason": reason,
            "matched_rule_ids": matched_rule_ids or [],
            "request_payload": request_payload,
            "content_hash": content_hash,
            "request_hash": request_hash,
            "redacted_preview": redacted_preview[:200],
            "latency_ms": float(latency_ms),
            "created_at": datetime.now(timezone.utc),
        }
        item = _DecisionItem(engine=session.get_bind(), fields=fields)

        with self._state_lock:
            accepting = self._accepting
            if accepting:
                try:
                    self._queue.put_nowait(item)
                    return decision_id
                except queue.Full:
                    self._persist_with_retry(item)
                    return decision_id
            self._persist_in_session(session, fields)
        return decision_id

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is _STOP:
                    return
                if isinstance(item, _DecisionItem):
                    try:
                        self._persist_with_retry(item)
                    except Exception as exc:
                        with self._error_lock:
                            self._errors.append((item, exc))
            finally:
                self._queue.task_done()

    @staticmethod
    def _lock_chain(session: Session) -> None:
        dialect = session.get_bind().dialect.name
        if dialect == "sqlite":
            session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        else:
            session.execute(text("LOCK TABLE decisions IN EXCLUSIVE MODE"))

    @classmethod
    def _persist_in_session(cls, session: Session, fields: dict[str, Any]) -> None:
        cls._lock_chain(session)
        previous = session.scalar(
            select(Decision)
            .order_by(Decision.chain_position.desc())
            .limit(1)
        )
        prev_hash = previous.row_hash if previous is not None else GENESIS_HASH
        chain_position = previous.chain_position + 1 if previous is not None else 1
        row = Decision(
            **fields,
            chain_position=chain_position,
            prev_hash=prev_hash,
            row_hash="",
        )
        row.row_hash = compute_row_hash(row, prev_hash)
        session.add(row)
        session.commit()

    @classmethod
    def _persist_with_retry(cls, item: _DecisionItem) -> None:
        last_error: Exception | None = None
        for attempt in range(3):
            try:
                with Session(item.engine, expire_on_commit=False) as session:
                    cls._persist_in_session(session, item.fields)
                return
            except Exception as exc:
                last_error = exc
                time.sleep(0.01 * (2**attempt))
        if last_error is None:
            raise RuntimeError("Decision write did not complete")
        raise last_error

    def _retry_failed_items(self) -> None:
        with self._error_lock:
            errors, self._errors = self._errors, []
        remaining: list[tuple[_DecisionItem, Exception]] = []
        for item, _original_error in errors:
            try:
                self._persist_with_retry(item)
            except Exception as exc:
                remaining.append((item, exc))
        if remaining:
            with self._error_lock:
                self._errors.extend(remaining)
            raise RuntimeError(
                f"Failed to flush {len(remaining)} decision audit row(s)"
            ) from remaining[0][1]


_writer = DatabaseDecisionWriter()


def get_decision_writer() -> DatabaseDecisionWriter:
    """Return the process-wide writer shared by PDP, PEP, and shutdown hooks."""
    return _writer


def ensure_decision_schema(engine: Engine) -> None:
    """Upgrade SQLite decision columns, backfill chain hashes, and install guards."""
    if engine.dialect.name != "sqlite":
        return
    columns = {column["name"] for column in inspect(engine).get_columns("decisions")}
    additions = {
        "chain_position": "INTEGER NOT NULL DEFAULT 0",
        "exception_id": "VARCHAR(36)",
        "exception_approver_id": "VARCHAR(36)",
        "role": "VARCHAR(32)",
        "department": "VARCHAR(120)",
        "model": "VARCHAR(160)",
        "tool": "VARCHAR(160)",
        "matched_rule_ids": "JSON NOT NULL DEFAULT '[]'",
        "content_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        "request_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        "redacted_preview": "TEXT NOT NULL DEFAULT ''",
        "latency_ms": "FLOAT NOT NULL DEFAULT 0.0",
        "prev_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        "row_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
    }
    added_columns: set[str] = set()
    with engine.begin() as connection:
        for column, definition in additions.items():
            if column not in columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE decisions ADD COLUMN {column} {definition}"
                )
                added_columns.add(column)

    with engine.begin() as connection:
        rows = connection.execute(
            text("SELECT * FROM decisions ORDER BY created_at, id")
        ).mappings().all()
        needs_backfill = bool(added_columns) or any(
            not row["chain_position"] or not row["row_hash"] for row in rows
        )
        if needs_backfill:
            connection.exec_driver_sql("DROP TRIGGER IF EXISTS decisions_no_update")
            connection.exec_driver_sql("DROP TRIGGER IF EXISTS decisions_no_delete")
            previous_hash = GENESIS_HASH
            for position, row in enumerate(rows, start=1):
                payload = row["request_payload"]
                if isinstance(payload, str):
                    payload = json.loads(payload or "{}")
                matched_rules = row["matched_rule_ids"]
                if isinstance(matched_rules, str):
                    matched_rules = json.loads(matched_rules or "[]")
                user_data = connection.execute(
                    text("SELECT role, department FROM users WHERE id = :user_id"),
                    {"user_id": row["user_id"]},
                ).mappings().first()
                created_at = row["created_at"]
                if isinstance(created_at, str):
                    created_at = datetime.fromisoformat(created_at)
                fields = dict(row)
                fields.update(
                    {
                        "chain_position": position,
                        "exception_id": row["exception_id"],
                        "exception_approver_id": row["exception_approver_id"],
                        "role": row["role"] or (user_data["role"] if user_data else None),
                        "department": row["department"]
                        or (user_data["department"] if user_data else None),
                        "model": row["model"] or payload.get("model"),
                        "tool": row["tool"] or payload.get("tool"),
                        "matched_rule_ids": matched_rules
                        or payload.get("matched_rule_ids", []),
                        "request_payload": payload or {},
                        "content_hash": row["content_hash"] or "",
                        "request_hash": row["request_hash"] or "",
                        "redacted_preview": row["redacted_preview"] or "",
                        "latency_ms": row["latency_ms"] or 0.0,
                        "prev_hash": previous_hash,
                        "created_at": created_at,
                    }
                )
                row_hash = compute_row_hash(fields, previous_hash)
                connection.execute(
                    text(
                        """
                        UPDATE decisions
                        SET chain_position = :chain_position,
                            role = :role,
                            exception_approver_id = :exception_approver_id,
                            department = :department,
                            model = :model,
                            tool = :tool,
                            matched_rule_ids = :matched_rule_ids,
                            content_hash = :content_hash,
                            request_hash = :request_hash,
                            redacted_preview = :redacted_preview,
                            latency_ms = :latency_ms,
                            prev_hash = :prev_hash,
                            row_hash = :row_hash
                        WHERE id = :id
                        """
                    ),
                    {
                        **fields,
                        "matched_rule_ids": json.dumps(matched_rules or []),
                        "row_hash": row_hash,
                    },
                )
                previous_hash = row_hash
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_decisions_chain_position "
            "ON decisions (chain_position)"
        )
        connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_decisions_created_id "
            "ON decisions (created_at, id)"
        )
        connection.exec_driver_sql(
            """
            CREATE TRIGGER IF NOT EXISTS decisions_no_update
            BEFORE UPDATE ON decisions
            BEGIN
                SELECT RAISE(ABORT, 'decisions are append-only');
            END
            """
        )
        connection.exec_driver_sql(
            """
            CREATE TRIGGER IF NOT EXISTS decisions_no_delete
            BEFORE DELETE ON decisions
            BEGIN
                SELECT RAISE(ABORT, 'decisions are append-only');
            END
            """
        )
