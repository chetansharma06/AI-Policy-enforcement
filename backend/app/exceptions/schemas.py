"""Contracts for exceptions, escalation review, and in-app notifications."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.app.schemas import RequestAction


class ExceptionCreate(BaseModel):
    rule_id: str = Field(min_length=1, max_length=100)
    action: RequestAction
    model: str | None = Field(default=None, max_length=160)
    tool: str | None = Field(default=None, max_length=160)
    justification: str = Field(min_length=30, max_length=4000)
    requested_duration_hours: int = Field(default=24, gt=0)
    starts_at: datetime | None = None


class ExceptionApprove(BaseModel):
    ends_at: datetime | None = None
    note: str | None = Field(default=None, max_length=2000)


class ExceptionReject(BaseModel):
    note: str = Field(min_length=1, max_length=2000)


class ExceptionRevoke(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


class ExceptionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    requester_id: str
    approver_id: str | None
    reason: str
    rule_id: str | None
    action: str | None
    model: str | None
    tool: str | None
    starts_at: datetime | None
    expires_at: datetime
    requested_ends_at: datetime | None
    status: str
    approved_at: datetime | None
    rejected_at: datetime | None
    revoked_at: datetime | None
    expired_at: datetime | None
    approval_note: str | None
    rejection_note: str | None
    revocation_note: str | None
    use_limit: int | None
    use_count: int
    created_at: datetime
    decided_at: datetime | None


class ExceptionPage(BaseModel):
    items: list[ExceptionRead]
    total: int


class EscalationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    decision_id: str
    requester_id: str
    rule_id: str
    action: str
    model: str | None
    tool: str | None
    status: str
    resolved_by_id: str | None
    exception_id: str | None
    resolution_note: str | None
    created_at: datetime
    resolved_at: datetime | None


class EscalationPage(BaseModel):
    items: list[EscalationRead]
    total: int


class EscalationResolution(BaseModel):
    action: Literal["approve_once", "deny"]
    note: str | None = Field(default=None, max_length=2000)


class NotificationRead(BaseModel):
    id: str
    event_type: str
    message: str
    payload: dict[str, Any]
    read_at: datetime | None
    created_at: datetime


class NotificationPage(BaseModel):
    items: list[NotificationRead]
    total: int
