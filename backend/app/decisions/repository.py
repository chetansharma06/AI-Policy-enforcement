"""Filtered decision reads, cursor pagination, exports, and hash-chain verification."""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import String, and_, cast, func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from backend.app.decisions.chain import GENESIS_HASH, compute_row_hash
from backend.app.models import Decision, PolicyVersion


@dataclass(frozen=True)
class DecisionFilters:
    date_from: datetime | None = None
    date_to: datetime | None = None
    user_id: str | None = None
    role: str | None = None
    department: str | None = None
    effect: str | None = None
    action: str | None = None
    model: str | None = None
    tool: str | None = None
    rule_id: str | None = None
    policy_version: str | None = None
    exception_id: str | None = None
    reason_query: str | None = None


def _base_query(filters: DecisionFilters):
    query = select(Decision)
    if filters.policy_version is not None:
        query = query.join(
            PolicyVersion,
            Decision.policy_version_id == PolicyVersion.id,
        ).where(PolicyVersion.version == filters.policy_version)
    conditions = []
    for field in (
        "user_id",
        "role",
        "department",
        "effect",
        "action",
        "model",
        "tool",
        "exception_id",
    ):
        value = getattr(filters, field)
        if value is not None:
            conditions.append(getattr(Decision, field) == value)
    if filters.date_from is not None:
        conditions.append(Decision.created_at >= filters.date_from)
    if filters.date_to is not None:
        conditions.append(Decision.created_at <= filters.date_to)
    if filters.rule_id is not None:
        encoded_rule = json.dumps(filters.rule_id, ensure_ascii=True)
        conditions.append(
            func.instr(cast(Decision.matched_rule_ids, String), encoded_rule) > 0
        )
    if filters.reason_query:
        conditions.append(Decision.reason.ilike(f"%{filters.reason_query}%"))
    if conditions:
        query = query.where(and_(*conditions))
    return query


def _encode_cursor(created_at: datetime, decision_id: str) -> str:
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    raw = f"{created_at.astimezone(timezone.utc).isoformat()}|{decision_id}"
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        created_at_text, decision_id = base64.urlsafe_b64decode(padded).decode().split("|", 1)
        created_at = datetime.fromisoformat(created_at_text)
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        return created_at, decision_id
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid decision cursor") from exc


def list_decisions(
    session: Session,
    filters: DecisionFilters,
    *,
    limit: int,
    cursor: str | None,
    sort_order: str,
) -> tuple[list[Decision], int, str | None]:
    if sort_order not in {"asc", "desc"}:
        raise HTTPException(status_code=422, detail="sort_order must be asc or desc")
    query = _base_query(filters)
    total = session.scalar(
        select(func.count()).select_from(_base_query(filters).subquery())
    ) or 0
    if cursor:
        cursor_time, cursor_id = _decode_cursor(cursor)
        if sort_order == "asc":
            query = query.where(
                or_(
                    Decision.created_at > cursor_time,
                    and_(
                        Decision.created_at == cursor_time,
                        Decision.id > cursor_id,
                    ),
                )
            )
        else:
            query = query.where(
                or_(
                    Decision.created_at < cursor_time,
                    and_(
                        Decision.created_at == cursor_time,
                        Decision.id < cursor_id,
                    ),
                )
            )
    ordering = (
        (Decision.created_at.asc(), Decision.id.asc())
        if sort_order == "asc"
        else (Decision.created_at.desc(), Decision.id.desc())
    )
    rows = list(
        session.scalars(query.order_by(*ordering).limit(limit + 1)).all()
    )
    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = (
        _encode_cursor(rows[-1].created_at, rows[-1].id)
        if has_more and rows
        else None
    )
    return rows, total, next_cursor


def get_decision(session: Session, decision_id: str) -> Decision:
    row = session.get(Decision, decision_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Decision not found")
    return row


def iter_filtered_decisions(
    engine: Engine,
    filters: DecisionFilters,
    *,
    sort_order: str = "asc",
) -> Iterator[Decision]:
    """Yield export rows from a dedicated session that outlives the HTTP handler."""
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with factory() as session:
        query = _base_query(filters)
        ordering = (
            (Decision.created_at.asc(), Decision.id.asc())
            if sort_order == "asc"
            else (Decision.created_at.desc(), Decision.id.desc())
        )
        yield from session.scalars(query.order_by(*ordering)).yield_per(500)


def verify_decision_chain(session: Session) -> dict[str, Any]:
    rows = session.scalars(
        select(Decision).order_by(Decision.chain_position.asc())
    ).yield_per(500)
    expected_previous = GENESIS_HASH
    checked = 0
    for row in rows:
        checked += 1
        if row.prev_hash != expected_previous:
            return {
                "valid": False,
                "checked_rows": checked,
                "first_broken_row": row.id,
                "failure": "previous_hash",
                "expected_hash": expected_previous,
                "actual_hash": row.prev_hash,
            }
        expected_hash = compute_row_hash(row, expected_previous)
        if row.row_hash != expected_hash:
            return {
                "valid": False,
                "checked_rows": checked,
                "first_broken_row": row.id,
                "failure": "row_hash",
                "expected_hash": expected_hash,
                "actual_hash": row.row_hash,
            }
        expected_previous = row.row_hash
    return {"valid": True, "checked_rows": checked}


def evidence_dict(row: Decision) -> dict[str, Any]:
    """Build the public evidence representation without raw content."""
    return {
        column.name: getattr(row, column.name)
        for column in Decision.__table__.columns
    }


def json_export_line(row: Decision) -> str:
    return json.dumps(evidence_dict(row), default=str, ensure_ascii=False)
