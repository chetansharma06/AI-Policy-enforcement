"""Decision search, evidence, export, and integrity-verification schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class DecisionEvidence(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    chain_position: int
    request_id: str
    user_id: str | None
    policy_version_id: str | None
    exception_id: str | None
    exception_approver_id: str | None
    action: str
    effect: str
    role: str | None
    department: str | None
    model: str | None
    tool: str | None
    reason: str
    matched_rule_ids: list[str]
    request_payload: dict[str, Any]
    content_hash: str
    request_hash: str
    redacted_preview: str
    latency_ms: float
    prev_hash: str
    row_hash: str
    created_at: datetime


class DecisionPage(BaseModel):
    items: list[DecisionEvidence]
    total: int
    limit: int
    next_cursor: str | None


class ChainVerification(BaseModel):
    valid: bool
    checked_rows: int
    first_broken_row: str | None = None
    failure: Literal["previous_hash", "row_hash"] | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None
