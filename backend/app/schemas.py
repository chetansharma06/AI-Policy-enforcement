"""Pydantic request and response contracts for the initial API."""

from datetime import datetime
from enum import Enum
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field


class Role(str, Enum):
    USER = "user"
    APPROVER = "approver"
    POLICY_ADMIN = "policy_admin"
    AUDITOR = "auditor"


class DecisionEffect(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    DENY = "DENY"
    ESCALATE = "ESCALATE"


class RequestAction(str, Enum):
    PROMPT = "prompt"
    TOOL_CALL = "tool_call"
    RESPONSE = "response"


class PolicyState(str, Enum):
    DRAFT = "DRAFT"
    IN_REVIEW = "IN_REVIEW"
    APPROVED = "APPROVED"
    SHADOW = "SHADOW"
    ACTIVE = "ACTIVE"
    ARCHIVED = "ARCHIVED"


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class APIKeyCreated(BaseModel):
    id: str
    name: str
    key_prefix: str
    api_key: str
    expires_at: datetime | None


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    display_name: str
    department: str | None
    role: Role
    is_active: bool


class DecisionRequest(BaseModel):
    request_id: str | None = Field(default=None, min_length=1, max_length=64)
    user_id: str
    role: Role
    department: str | None = None
    action: RequestAction
    model: str | None = None
    tool: str | None = None
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class DecisionResponse(BaseModel):
    decision_id: str
    request_id: str
    effect: DecisionEffect
    reason: str
    matched_rule_ids: list[str] = Field(default_factory=list)
    policy_version: str | None = None
    policy_version_id: str | None = None
    redacted_content: str | None = None
    latency_ms: float
    evaluator: str
    data_classes: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    failure_mode_applied: bool = False
    evaluator_error: str | None = None
    exception_id: str | None = None
    exception_approver_id: str | None = None
    escalation_id: str | None = None


class PolicyVersion(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    policy_set_id: str
    version: str
    state: PolicyState
    content: str
    checksum: str
    author_id: str
    reviewer_id: str | None = None
    source_version_id: str | None = None
    created_at: datetime


class PolicySetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str | None = None


class PolicySetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str | None
    owner_id: str
    created_at: datetime


class PolicyVersionCreate(BaseModel):
    yaml_source: str = Field(min_length=1)
    bump: Literal["major", "minor", "patch"] = "patch"
    source_version_id: str | None = None
    change_note: str | None = Field(default=None, max_length=2000)


class PolicyValidationResponse(BaseModel):
    valid: bool
    errors: list[str] = Field(default_factory=list)


class PolicyDiffResponse(BaseModel):
    added: list[str]
    removed: list[str]
    changed: dict[str, dict[str, dict[str, Any]]]
    unified_diff: str


class PolicyHistoryEntry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    policy_version_id: str
    from_state: str | None
    to_state: str
    changed_by_id: str
    note: str | None
    changed_at: datetime


class PolicyTransitionRequest(BaseModel):
    note: str | None = None


class PolicyRejectRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=2000)


class PolicyPublishRequest(BaseModel):
    override_reason: str | None = Field(default=None, max_length=2000)


class PolicyRollbackRequest(BaseModel):
    override_reason: str = Field(min_length=1, max_length=2000)


class ExceptionRequest(BaseModel):
    reason: str
    scope: dict[str, Any] = Field(default_factory=dict)
    expires_at: datetime


class ExceptionRequestResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    requester_id: str
    approver_id: str | None = None
    reason: str
    scope: dict[str, Any]
    status: str
    expires_at: datetime
    created_at: datetime


class PaginationParams(BaseModel):
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


T = TypeVar("T")


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int
