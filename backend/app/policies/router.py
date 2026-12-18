"""REST API for policy sets, version lifecycle, and policy diffs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.models import PolicyVersionHistory, User
from backend.app.policies import service
from backend.app.policies.schema import validate_policy_yaml
from backend.app.schemas import (
    PaginatedResponse,
    PolicyDiffResponse,
    PolicyHistoryEntry,
    PolicyPublishRequest,
    PolicyRejectRequest,
    PolicyRollbackRequest,
    PolicySetCreate,
    PolicySetResponse,
    PolicyValidationResponse,
    PolicyVersion,
    PolicyVersionCreate,
)
from backend.app.security import require_role
from backend.app.shadow.schemas import ShadowRunResponse

router = APIRouter(prefix="/api/v1/policy-sets", tags=["policies"])
DbSession = Annotated[Session, Depends(get_db)]
Reader = Annotated[
    User,
    Depends(require_role("policy_admin", "approver", "auditor")),
]
PolicyAdmin = Annotated[User, Depends(require_role("policy_admin"))]
Approver = Annotated[User, Depends(require_role("approver"))]


@router.post("", response_model=PolicySetResponse, status_code=201)
def create_set(
    payload: PolicySetCreate,
    session: DbSession,
    user: PolicyAdmin,
) -> PolicySetResponse:
    return service.create_policy_set(session, payload.name, payload.description, user.id)


@router.get("", response_model=PaginatedResponse[PolicySetResponse])
def get_sets(
    session: DbSession,
    _: Reader,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse[PolicySetResponse]:
    items, total = service.list_policy_sets(session, limit, offset)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{policy_set_id}", response_model=PolicySetResponse)
def get_set(
    policy_set_id: str,
    session: DbSession,
    _: Reader,
) -> PolicySetResponse:
    return service.get_policy_set(session, policy_set_id)


@router.post("/{policy_set_id}/versions", response_model=PolicyVersion, status_code=201)
def create_version(
    policy_set_id: str,
    payload: PolicyVersionCreate,
    session: DbSession,
    user: PolicyAdmin,
) -> PolicyVersion:
    return service.create_version(
        session,
        policy_set_id,
        payload.yaml_source,
        user.id,
        bump=payload.bump,
        source_version_id=payload.source_version_id,
        history_actor_id=user.id,
        change_note=payload.change_note,
    )


@router.get("/{policy_set_id}/versions", response_model=PaginatedResponse[PolicyVersion])
def get_versions(
    policy_set_id: str,
    session: DbSession,
    _: Reader,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> PaginatedResponse[PolicyVersion]:
    items, total = service.list_versions(session, policy_set_id, limit, offset)
    return PaginatedResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{policy_set_id}/versions/{version_id}", response_model=PolicyVersion)
def get_version(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    _: Reader,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return version


@router.post("/{policy_set_id}/versions/validate", response_model=PolicyValidationResponse)
def validate_source(
    policy_set_id: str,
    payload: PolicyVersionCreate,
    session: DbSession,
    _: Reader,
) -> PolicyValidationResponse:
    service.get_policy_set(session, policy_set_id)
    _, errors = validate_policy_yaml(payload.yaml_source)
    return PolicyValidationResponse(valid=not errors, errors=errors)


@router.post(
    "/{policy_set_id}/versions/{version_id}/validate",
    response_model=PolicyValidationResponse,
)
def validate_existing(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    _: Reader,
) -> PolicyValidationResponse:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    _, errors = service.validate_version(session, version_id)
    return PolicyValidationResponse(valid=not errors, errors=errors)


@router.post("/{policy_set_id}/versions/{version_id}/submit", response_model=PolicyVersion)
def submit(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    user: PolicyAdmin,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.submit_for_review(session, version_id, user.id)


@router.post("/{policy_set_id}/versions/{version_id}/approve", response_model=PolicyVersion)
def approve(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    user: Approver,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.approve_version(session, version_id, user.id)


@router.post("/{policy_set_id}/versions/{version_id}/reject", response_model=PolicyVersion)
def reject(
    policy_set_id: str,
    version_id: str,
    payload: PolicyRejectRequest,
    session: DbSession,
    user: Approver,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.reject_version(session, version_id, user.id, payload.reason)


@router.post(
    "/{policy_set_id}/versions/{version_id}/shadow",
    response_model=ShadowRunResponse,
)
def complete_shadow(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    user: PolicyAdmin,
    sample_rate: float = Query(default=1.0, ge=0, le=1),
) -> ShadowRunResponse:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.start_shadow_run(session, version_id, user.id, sample_rate)


@router.post("/{policy_set_id}/versions/{version_id}/publish", response_model=PolicyVersion)
def publish(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    user: PolicyAdmin,
    payload: PolicyPublishRequest | None = None,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.publish_version(
        session,
        version_id,
        user.id,
        payload.override_reason if payload else None,
    )


@router.post(
    "/{policy_set_id}/versions/{version_id}/rollback",
    response_model=PolicyVersion,
)
def rollback(
    policy_set_id: str,
    version_id: str,
    payload: PolicyRollbackRequest,
    session: DbSession,
    user: PolicyAdmin,
) -> PolicyVersion:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return service.rollback_version(
        session,
        version_id,
        user.id,
        payload.override_reason,
    )


@router.get(
    "/{policy_set_id}/versions/{left_id}/diff/{right_id}",
    response_model=PolicyDiffResponse,
)
def diff(
    policy_set_id: str,
    left_id: str,
    right_id: str,
    session: DbSession,
    _: Reader,
) -> PolicyDiffResponse:
    left = service.get_policy_version(session, left_id)
    right = service.get_policy_version(session, right_id)
    if left.policy_set_id != policy_set_id or right.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return PolicyDiffResponse(**service.diff_versions(session, left_id, right_id))


@router.get(
    "/{policy_set_id}/versions/{version_id}/history",
    response_model=list[PolicyHistoryEntry],
)
def history(
    policy_set_id: str,
    version_id: str,
    session: DbSession,
    _: Reader,
) -> list[PolicyHistoryEntry]:
    version = service.get_policy_version(session, version_id)
    if version.policy_set_id != policy_set_id:
        raise HTTPException(status_code=404, detail="Policy version not found")
    rows = session.scalars(
        select(PolicyVersionHistory)
        .where(PolicyVersionHistory.policy_version_id == version_id)
        .order_by(PolicyVersionHistory.changed_at, PolicyVersionHistory.id)
    ).all()
    return [PolicyHistoryEntry.model_validate(row) for row in rows]
