"""RBAC-protected operational dashboard endpoint."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.dashboard.service import dashboard_summary
from backend.app.db import get_db
from backend.app.models import User
from backend.app.security import require_role

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])
DbSession = Annotated[Session, Depends(get_db)]
Reader = Annotated[
    User,
    Depends(require_role("policy_admin", "approver", "auditor")),
]


@router.get("/summary")
def get_summary(
    session: DbSession,
    _: Reader,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
) -> dict[str, Any]:
    try:
        return dashboard_summary(session, date_from, date_to)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
