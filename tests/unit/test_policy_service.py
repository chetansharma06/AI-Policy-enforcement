import asyncio
import json
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from backend.app.config import get_settings
from backend.app.db import Base
from backend.app.detectors.pipeline import DetectorPipeline, DetectorResult
from backend.app.models import (
    Decision,
    PolicySet,
    PolicyVersion,
    PolicyVersionHistory,
    ShadowRun,
    User,
)
from backend.app.pdp.evaluator import EvaluatorFactory
from backend.app.pdp.service import decide
from backend.app.policies import service
from backend.app.policies.schema import validate_policy_yaml
from backend.app.schemas import DecisionRequest

BASELINE = (
    Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
).read_text(encoding="utf-8")


@pytest.fixture
def session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as db:
        db.add_all(
            [
                User(
                    id="admin",
                    email="admin@novaretail.com",
                    password_hash="hash",
                    display_name="Admin",
                    role="policy_admin",
                ),
                User(
                    id="approver",
                    email="approver@novaretail.com",
                    password_hash="hash",
                    display_name="Approver",
                    role="approver",
                ),
            ]
        )
        db.commit()
        yield db
    engine.dispose()


def create_baseline_version(session: Session) -> tuple[PolicySet, PolicyVersion]:
    policy_set = service.create_policy_set(session, "Baseline", "Test policy", "admin")
    version = service.create_version(session, policy_set.id, BASELINE, "admin")
    return policy_set, version


def approve_and_shadow(session: Session, version: PolicyVersion) -> None:
    service.submit_for_review(session, version.id, "admin")
    service.approve_version(session, version.id, "approver")
    service.complete_shadow_run(session, version.id, "admin")


def test_baseline_schema_validates_with_twelve_rules():
    policy, errors = validate_policy_yaml(BASELINE)

    assert errors == []
    assert policy is not None
    assert len(policy.rules) >= 12
    assert {rule.effect.value for rule in policy.rules} == {
        "ALLOW",
        "REDACT",
        "DENY",
        "ESCALATE",
    }


def test_validation_catches_duplicate_unknown_fields_and_bad_enums():
    duplicate = BASELINE.replace("id: allow-public-data", "id: deny-prompt-injection")
    _, duplicate_errors = validate_policy_yaml(duplicate)
    assert any("duplicate rule id" in error for error in duplicate_errors)

    unknown = BASELINE.replace("default_effect: DENY", "default_effect: DENY\nunknown: true")
    _, unknown_errors = validate_policy_yaml(unknown)
    assert any("unknown" in error.lower() for error in unknown_errors)

    bad_enum = BASELINE.replace("    effect: DENY", "    effect: PERMIT", 1)
    _, enum_errors = validate_policy_yaml(bad_enum)
    assert any("effect" in error.lower() for error in enum_errors)
    assert any("line " in error for error in enum_errors)

    bad_action = BASELINE.replace("actions: [prompt, tool_call]", "actions: [chat]")
    _, action_errors = validate_policy_yaml(bad_action)
    assert any("actions" in error and "tool_call" in error for error in action_errors)
    assert all("line " in error for error in action_errors)


def test_duplicate_priority_with_overlapping_effects_is_rejected():
    conflicting = """metadata:
  name: Conflict
  description: Test priority conflicts.
default_effect: DENY
rules:
  - id: allow-user
    description: Allow users.
    priority: 10
    effect: ALLOW
    reason: Test.
    match:
      roles: [user]
  - id: deny-prompts
    description: Deny prompts.
    priority: 10
    effect: DENY
    reason: Test.
    match:
      actions: [prompt]
"""
    _, errors = validate_policy_yaml(conflicting)

    assert any("conflicting effects at priority 10" in error for error in errors)


def test_full_lifecycle_and_illegal_transition(session):
    policy_set, version = create_baseline_version(session)

    with pytest.raises(HTTPException) as error:
        service.approve_version(session, version.id, "approver")
    assert error.value.status_code == 409

    service.submit_for_review(session, version.id, "admin")
    with pytest.raises(HTTPException) as self_approval:
        service.approve_version(session, version.id, "admin")
    assert self_approval.value.status_code == 403

    service.approve_version(session, version.id, "approver")
    service.complete_shadow_run(session, version.id, "admin")
    service.publish_version(session, version.id, "admin")
    assert service.get_policy_version(session, version.id).state == "ACTIVE"

    transitions = session.scalars(
        select(PolicyVersionHistory.to_state)
        .where(PolicyVersionHistory.policy_version_id == version.id)
        .order_by(PolicyVersionHistory.changed_at, PolicyVersionHistory.id)
    ).all()
    assert transitions == ["DRAFT", "IN_REVIEW", "APPROVED", "SHADOW", "ACTIVE"]
    assert session.scalar(
        select(func.count()).select_from(PolicyVersion).where(
            PolicyVersion.policy_set_id == policy_set.id,
            PolicyVersion.state == "ACTIVE",
        )
    ) == 1


def test_publish_archives_previous_active_and_rollback_activates_copy(session):
    policy_set, first = create_baseline_version(session)
    approve_and_shadow(session, first)
    service.publish_version(session, first.id, "admin")

    second = service.create_version(session, policy_set.id, BASELINE, "admin")
    approve_and_shadow(session, second)
    service.publish_version(session, second.id, "admin")
    assert service.get_policy_version(session, first.id).state == "ARCHIVED"

    restored = service.rollback_version(
        session, first.id, "admin", "Restore the last known-good policy"
    )
    assert restored.version == "1.0.2"
    assert restored.state == "ACTIVE"
    assert restored.source_version_id == first.id
    assert restored.checksum == first.checksum
    assert session.scalar(
        select(func.count()).select_from(PolicyVersion).where(
            PolicyVersion.policy_set_id == policy_set.id,
            PolicyVersion.state == "ACTIVE",
        )
    ) == 1


def test_publish_requires_a_completed_shadow_run_or_logged_override(session):
    _, version = create_baseline_version(session)
    service.submit_for_review(session, version.id, "admin")
    service.approve_version(session, version.id, "approver")

    with pytest.raises(HTTPException) as exc_info:
        service.publish_version(session, version.id, "admin")
    assert exc_info.value.status_code == 409

    service.publish_version(
        session, version.id, "admin", "Urgent compliance release"
    )
    run = session.scalar(
        select(ShadowRun).where(
            ShadowRun.policy_version_id == version.id,
            ShadowRun.status == "OVERRIDDEN",
        )
    )
    assert run is not None
    assert run.override_reason == "Urgent compliance release"


def test_baseline_seed_activates_initial_version_idempotently(session, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    import backend.app.seed as seed

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    monkeypatch.setattr(seed, "SessionLocal", factory)
    monkeypatch.setattr(seed, "create_db", lambda: Base.metadata.create_all(session.get_bind()))

    seed.seed_baseline_policy()
    seed.seed_baseline_policy()

    versions = session.scalars(
        select(PolicyVersion).where(PolicyVersion.version == "1.0.0")
    ).all()
    assert len(versions) == 1
    assert versions[0].state == "ACTIVE"
    assert versions[0].author_id == "admin"
    assert versions[0].reviewer_id == "approver"


def test_diff_reports_added_removed_and_field_changes(session):
    policy_set, left = create_baseline_version(session)
    right_source = BASELINE.replace(
        "description: Block prompts identified as instruction or policy injection.",
        "description: Block detected prompt injection attempts.",
    ).replace("id: allow-approved-internal-model", "id: added-approved-internal-model")
    right_source = right_source.replace("id: allow-public-data", "id: removed-public-data")
    right = service.create_version(session, policy_set.id, right_source, "admin")

    result = service.diff_versions(session, left.id, right.id)

    assert "added-approved-internal-model" in result["added"]
    assert "allow-approved-internal-model" in result["removed"]
    assert "allow-public-data" in result["removed"]
    assert "removed-public-data" in result["added"]
    assert result["changed"]["deny-prompt-injection"]["description"]["after"] == (
        "Block detected prompt injection attempts."
    )
    assert "--- 1.0.0" in result["unified_diff"]
    assert "+++ 1.0.1" in result["unified_diff"]


@pytest.mark.parametrize(
    ("fail_mode", "expected_effect"),
    [("closed", "DENY"), ("open", "ALLOW")],
)
def test_detector_failure_obeys_configured_fail_mode(
    session, monkeypatch, fail_mode, expected_effect
):
    class FailedDetector:
        async def analyze(self, _: str) -> DetectorResult:
            return DetectorResult(errors=["regex detector failed"])

    class UnusedEvaluatorFactory:
        async def get_evaluator(self):
            raise AssertionError("evaluation must stop after detector failure")

    settings = get_settings()
    monkeypatch.setattr(settings, "fail_mode", fail_mode)
    user = session.get(User, "admin")
    assert user is not None
    request = DecisionRequest(
        user_id=user.id,
        role="policy_admin",
        department=None,
        action="prompt",
        content="test content",
    )

    result = asyncio.run(
        decide(
            session,
            request,
            user,
            FailedDetector(),
            UnusedEvaluatorFactory(),
        )
    )

    assert result.effect.value == expected_effect
    assert result.failure_mode_applied is True
    assert result.evaluator == "detector-error"


@pytest.mark.parametrize(
    ("fail_mode", "expected_effect"),
    [("closed", "DENY"), ("open", "ALLOW")],
)
def test_evaluator_failure_obeys_configured_fail_mode(
    session, monkeypatch, fail_mode, expected_effect
):
    class SuccessfulDetector:
        async def analyze(self, _: str) -> DetectorResult:
            return DetectorResult()

    class FailedEvaluator:
        name = "opa"

        async def evaluate(self, *_):
            raise httpx.TimeoutException("OPA request timed out")

    class FailedEvaluatorFactory:
        async def get_evaluator(self):
            return FailedEvaluator(), None

    settings = get_settings()
    monkeypatch.setattr(settings, "fail_mode", fail_mode)
    _, version = create_baseline_version(session)
    version.state = "ACTIVE"
    session.commit()
    user = session.get(User, "admin")
    assert user is not None
    request = DecisionRequest(
        user_id=user.id,
        role="policy_admin",
        action="prompt",
        content="test content",
    )

    result = asyncio.run(
        decide(
            session,
            request,
            user,
            SuccessfulDetector(),
            FailedEvaluatorFactory(),
        )
    )

    assert result.effect.value == expected_effect
    assert result.failure_mode_applied is True
    assert result.evaluator == "opa-error"
    assert "TimeoutException" in (result.evaluator_error or "")


def test_pdp_redacts_detected_pii_and_persists_decision(session, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "presidio_enabled", False)
    monkeypatch.setattr(settings, "groq_classifier_enabled", False)
    monkeypatch.setattr(settings, "opa_url", None)
    policy_set, version = create_baseline_version(session)
    version.state = "ACTIVE"
    user = User(
        id="marketing-user",
        email="marketing@novaretail.com",
        password_hash="hash",
        display_name="Marketing",
        department="Marketing",
        role="user",
    )
    session.add(user)
    session.commit()

    request = DecisionRequest(
        request_id="pii-decision",
        user_id=user.id,
        role="user",
        department="Marketing",
        action="prompt",
        model="external",
        content="Please review this contact: jane@example.com",
    )
    result = asyncio.run(
        decide(
            session,
            request,
            user,
            DetectorPipeline(),
            EvaluatorFactory(),
        )
    )

    assert result.effect.value == "REDACT"
    assert result.policy_version == version.version
    assert "jane@example.com" not in (result.redacted_content or "")
    assert "redact-marketing-pii" in result.matched_rule_ids
    assert result.evaluator == "python"
    assert session.query(PolicyVersion).filter_by(id=version.id).one().state == "ACTIVE"
    audit_row = session.query(Decision).filter_by(request_id="pii-decision").one()
    persisted_evidence = json.dumps(
        {
            column.name: getattr(audit_row, column.name)
            for column in Decision.__table__.columns
        },
        default=str,
    )
    assert "jane@example.com" not in persisted_evidence
    assert "jane@example.com" not in audit_row.redacted_preview
