"""RBAC-protected shadow run, report, stop, and replay endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.models import User
from backend.app.policies import service as policy_service
from backend.app.security import require_role
from backend.app.shadow import service
from backend.app.shadow.schemas import (
    ShadowReplayRequest,
    ShadowReplayResponse,
    ShadowReport,
    ShadowRunResponse,
    ShadowRunStartRequest,
)

router = APIRouter(prefix="/api/v1/shadow/runs", tags=["shadow mode"])
DbSession = Annotated[Session, Depends(get_db)]
Reader = Annotated[
    User,
    Depends(require_role("policy_admin", "approver", "auditor")),
]
PolicyAdmin = Annotated[User, Depends(require_role("policy_admin"))]


@router.post("", response_model=ShadowRunResponse, status_code=201)
def start_run(
    payload: ShadowRunStartRequest,
    session: DbSession,
    user: PolicyAdmin,
) -> ShadowRunResponse:
    return policy_service.start_shadow_run(
        session,
        payload.policy_version_id,
        user.id,
        payload.sample_rate,
    )


@router.post("/{run_id}/stop", response_model=ShadowRunResponse)
def stop_run(run_id: str, session: DbSession, user: PolicyAdmin) -> ShadowRunResponse:
    return service.stop_shadow_run(session, run_id, user.id)


@router.post("/{run_id}/replay", response_model=ShadowReplayResponse)
def replay_run(
    run_id: str,
    payload: ShadowReplayRequest,
    session: DbSession,
    user: PolicyAdmin,
) -> ShadowReplayResponse:
    return ShadowReplayResponse(
        **service.replay_window(
            session,
            run_id,
            user.id,
            payload.date_from,
            payload.date_to,
            payload.limit,
        )
    )


@router.get("/{run_id}/report", response_model=ShadowReport)
def get_report(run_id: str, session: DbSession, _: Reader) -> ShadowReport:
    return ShadowReport(**service.shadow_report(session, run_id))
