"""Shadow-run lifecycle, replay, and reporting contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ShadowStartRequest(BaseModel):
    sample_rate: float = Field(default=1.0, ge=0, le=1)


class ShadowRunStartRequest(ShadowStartRequest):
    policy_version_id: str = Field(min_length=1, max_length=36)


class ShadowRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    policy_version_id: str
    status: str
    sample_rate: float
    started_at: datetime | None
    completed_at: datetime | None
    created_by_id: str
    override_reason: str | None
    replay_start: datetime | None
    replay_end: datetime | None
    dropped_count: int
    created_at: datetime


class ShadowReplayRequest(BaseModel):
    date_from: datetime
    date_to: datetime
    limit: int = Field(default=10000, ge=1, le=10000)

    @model_validator(mode="after")
    def validate_window(self) -> ShadowReplayRequest:
        if self.date_from > self.date_to:
            raise ValueError("date_from must not be after date_to")
        return self


class ShadowReplayResponse(BaseModel):
    run_id: str
    queued: int
    dropped: int
    skipped_without_sanitized_context: int


class ShadowReport(BaseModel):
    run_id: str
    policy_version_id: str
    status: str
    total_mirrored: int
    total_drift: int
    drift_rate: float
    transition_matrix: dict[str, dict[str, int]]
    top_rules_causing_drift: list[dict[str, Any]]
    affected_users: list[dict[str, Any]]
    affected_departments: list[dict[str, Any]]
    sample_decisions_per_transition: dict[str, list[str]]
    dropped_count: int
    enqueue_max_latency_ms: float
    recommendation: str
