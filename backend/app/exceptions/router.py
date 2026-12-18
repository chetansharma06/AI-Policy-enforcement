"""RBAC-protected exception, escalation, and in-app notification APIs."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.exceptions import service
from backend.app.exceptions.schemas import (
    EscalationPage,
    EscalationRead,
    EscalationResolution,
    ExceptionApprove,
    ExceptionCreate,
    ExceptionPage,
    ExceptionRead,
    ExceptionReject,
    ExceptionRevoke,
    NotificationPage,
    NotificationRead,
)
from backend.app.models import User
from backend.app.security import get_current_user, require_role

router = APIRouter(tags=["exceptions and escalations"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]
Approver = Annotated[User, Depends(require_role("approver"))]
Reader = Annotated[
    User,
    Depends(require_role("user", "approver", "policy_admin", "auditor")),
]


@router.post(
    "/api/v1/exceptions",
    response_model=ExceptionRead,
    status_code=201,
)
def request_exception(
    payload: ExceptionCreate,
    session: DbSession,
    user: CurrentUser,
) -> ExceptionRead:
    exception = service.create_exception_request(
        session,
        user,
        rule_id=payload.rule_id,
        action=payload.action.value,
        model=payload.model,
        tool=payload.tool,
        justification=payload.justification,
        requested_duration_hours=payload.requested_duration_hours,
        starts_at=payload.starts_at,
    )
    return ExceptionRead.model_validate(exception)


@router.get("/api/v1/exceptions", response_model=ExceptionPage)
def get_exceptions(
    session: DbSession,
    user: Reader,
    status: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ExceptionPage:
    items, total = service.list_exceptions(
        session, user, status=status, limit=limit, offset=offset
    )
    return ExceptionPage(
        items=[ExceptionRead.model_validate(item) for item in items],
        total=total,
    )


@router.get(
    "/api/v1/exceptions/{exception_id}/events",
)
def get_exception_events(
    exception_id: str,
    session: DbSession,
    user: Reader,
) -> list[dict[str, object]]:
    return [
        {
            "id": event.id,
            "event_type": event.event_type,
            "actor_id": event.actor_id,
            "note": event.note,
            "payload": event.payload,
            "created_at": event.created_at,
        }
        for event in service.list_exception_events(session, exception_id, user)
    ]


@router.post(
    "/api/v1/exceptions/{exception_id}/approve",
    response_model=ExceptionRead,
)
def approve_exception(
    exception_id: str,
    payload: ExceptionApprove,
    session: DbSession,
    user: Approver,
) -> ExceptionRead:
    exception = service.approve_exception(
        session,
        exception_id,
        user.id,
        ends_at=payload.ends_at,
        note=payload.note,
    )
    return ExceptionRead.model_validate(exception)


@router.post(
    "/api/v1/exceptions/{exception_id}/reject",
    response_model=ExceptionRead,
)
def reject_exception(
    exception_id: str,
    payload: ExceptionReject,
    session: DbSession,
    user: Approver,
) -> ExceptionRead:
    exception = service.reject_exception(
        session, exception_id, user.id, payload.note
    )
    return ExceptionRead.model_validate(exception)


@router.post(
    "/api/v1/exceptions/{exception_id}/revoke",
    response_model=ExceptionRead,
)
def revoke_exception(
    exception_id: str,
    payload: ExceptionRevoke,
    session: DbSession,
    user: Approver,
) -> ExceptionRead:
    exception = service.revoke_exception(
        session, exception_id, user.id, payload.reason
    )
    return ExceptionRead.model_validate(exception)


@router.get(
    "/api/v1/notifications",
    response_model=NotificationPage,
)
def notifications(
    session: DbSession,
    user: CurrentUser,
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
) -> NotificationPage:
    rows, total = service.list_notifications(
        session, user.id, unread_only=unread_only, limit=limit
    )
    return NotificationPage(
        items=[
            NotificationRead(
                id=notification.id,
                event_type=event.event_type,
                message=event.note or event.event_type.replace("_", " ").title(),
                payload=event.payload,
                read_at=notification.read_at,
                created_at=notification.created_at,
            )
            for notification, event in rows
        ],
        total=total,
    )


@router.post("/api/v1/notifications/{notification_id}/read", status_code=204)
def read_notification(
    notification_id: str,
    session: DbSession,
    user: CurrentUser,
) -> None:
    service.mark_notification_read(session, notification_id, user.id)


@router.get(
    "/api/v1/escalations",
    response_model=EscalationPage,
)
def pending_escalations(
    session: DbSession,
    _: Approver,
    status: str = "PENDING",
    limit: int = Query(default=100, ge=1, le=200),
) -> EscalationPage:
    items, total = service.list_escalations(session, status=status, limit=limit)
    return EscalationPage(
        items=[EscalationRead.model_validate(item) for item in items],
        total=total,
    )


@router.get(
    "/api/v1/escalations/{escalation_id}",
    response_model=EscalationRead,
)
def get_escalation(
    escalation_id: str,
    session: DbSession,
    user: CurrentUser,
) -> EscalationRead:
    escalation = service.get_escalation(session, escalation_id)
    if not service.can_view_escalation(escalation, user):
        raise HTTPException(status_code=403, detail="Cannot view this escalation")
    return EscalationRead.model_validate(escalation)


@router.post(
    "/api/v1/escalations/{escalation_id}/resolve",
    response_model=EscalationRead,
)
def resolve_escalation(
    escalation_id: str,
    payload: EscalationResolution,
    session: DbSession,
    user: Approver,
) -> EscalationRead:
    escalation = service.resolve_escalation(
        session,
        escalation_id,
        user.id,
        action=payload.action,
        note=payload.note,
    )
    return EscalationRead.model_validate(escalation)
