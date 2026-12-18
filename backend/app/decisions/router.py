"""Decision search, evidence, streamed exports, and hash-chain verification API."""

import csv
import json
from datetime import datetime
from io import StringIO
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.decisions.repository import (
    DecisionFilters,
    evidence_dict,
    get_decision,
    iter_filtered_decisions,
    json_export_line,
    list_decisions,
    verify_decision_chain,
)
from backend.app.decisions.schemas import (
    ChainVerification,
    DecisionEvidence,
    DecisionPage,
)
from backend.app.decisions.service import get_decision_writer
from backend.app.models import Decision, User
from backend.app.security import require_role

router = APIRouter(prefix="/api/v1/decisions", tags=["decision audit"])
DbSession = Annotated[Session, Depends(get_db)]
Reader = Annotated[
    User,
    Depends(require_role("policy_admin", "approver", "auditor")),
]


def _filters(
    date_from: datetime | None,
    date_to: datetime | None,
    user_id: str | None,
    role: str | None,
    department: str | None,
    effect: str | None,
    action: str | None,
    model: str | None,
    tool: str | None,
    rule_id: str | None,
    policy_version: str | None,
    exception_id: str | None,
    reason_query: str | None,
) -> DecisionFilters:
    if date_from is not None and date_to is not None and date_from > date_to:
        raise HTTPException(status_code=422, detail="date_from must not be after date_to")
    return DecisionFilters(
        date_from=date_from,
        date_to=date_to,
        user_id=user_id,
        role=role,
        department=department,
        effect=effect,
        action=action,
        model=model,
        tool=tool,
        rule_id=rule_id,
        policy_version=policy_version,
        exception_id=exception_id,
        reason_query=reason_query,
    )


def _csv_line(row: dict[str, Any]) -> str:
    buffer = StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            json.dumps(value, ensure_ascii=False, default=str)
            if isinstance(value, (dict, list))
            else value
            for value in row.values()
        ]
    )
    return buffer.getvalue()


@router.get("", response_model=DecisionPage)
def search_decisions(
    session: DbSession,
    _: Reader,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    user_id: str | None = None,
    role: str | None = None,
    department: str | None = None,
    effect: str | None = None,
    action: str | None = None,
    model: str | None = None,
    tool: str | None = None,
    rule_id: str | None = None,
    policy_version: str | None = None,
    exception_id: str | None = None,
    reason_query: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = None,
    sort_order: Literal["asc", "desc"] = "desc",
) -> DecisionPage:
    """Search audit rows using stable keyset pagination."""
    get_decision_writer().flush()
    filters = _filters(
        date_from,
        date_to,
        user_id,
        role,
        department,
        effect,
        action,
        model,
        tool,
        rule_id,
        policy_version,
        exception_id,
        reason_query,
    )
    rows, total, next_cursor = list_decisions(
        session,
        filters,
        limit=limit,
        cursor=cursor,
        sort_order=sort_order,
    )
    return DecisionPage(
        items=[DecisionEvidence.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        next_cursor=next_cursor,
    )


@router.get("/export")
def export_decisions(
    session: DbSession,
    _: Reader,
    export_format: Literal["csv", "json"] = Query(default="csv", alias="format"),
    sort_order: Literal["asc", "desc"] = "asc",
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    user_id: str | None = None,
    role: str | None = None,
    department: str | None = None,
    effect: str | None = None,
    action: str | None = None,
    model: str | None = None,
    tool: str | None = None,
    rule_id: str | None = None,
    policy_version: str | None = None,
    exception_id: str | None = None,
    reason_query: str | None = None,
) -> StreamingResponse:
    """Stream filtered decision rows as CSV or a JSON array."""
    get_decision_writer().flush()
    filters = _filters(
        date_from,
        date_to,
        user_id,
        role,
        department,
        effect,
        action,
        model,
        tool,
        rule_id,
        policy_version,
        exception_id,
        reason_query,
    )
    engine = session.get_bind()
    rows = iter_filtered_decisions(engine, filters, sort_order=sort_order)
    if export_format == "json":
        def json_rows():
            yield "["
            first = True
            for row in rows:
                if not first:
                    yield ","
                yield json_export_line(row)
                first = False
            yield "]"

        return StreamingResponse(
            json_rows(),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="decisions.json"'},
        )

    def csv_rows():
        yield _csv_line(
            {column.name: column.name for column in Decision.__table__.columns}
        )
        for row in rows:
            yield _csv_line(evidence_dict(row))

    return StreamingResponse(
        csv_rows(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="decisions.csv"'},
    )


@router.get("/verify-chain", response_model=ChainVerification)
def verify_chain(session: DbSession, _: Reader) -> ChainVerification:
    """Verify every persisted decision row against the predecessor hash."""
    get_decision_writer().flush()
    return ChainVerification(**verify_decision_chain(session))


@router.get("/{decision_id}", response_model=DecisionEvidence)
def decision_evidence(
    decision_id: str,
    session: DbSession,
    _: Reader,
) -> DecisionEvidence:
    get_decision_writer().flush()
    return DecisionEvidence.model_validate(get_decision(session, decision_id))
