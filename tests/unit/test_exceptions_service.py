import asyncio
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from backend.app.db import Base
from backend.app.decisions.service import DatabaseDecisionWriter, ensure_decision_schema
from backend.app.detectors.pipeline import DetectorResult
from backend.app.exceptions import service
from backend.app.models import (
    Decision,
    Escalation,
    ExceptionEvent,
    ExceptionRequest,
    Notification,
    PolicySet,
    PolicyVersion,
    User,
)
from backend.app.pdp.evaluator import EvaluatorFactory, PythonEvaluator
from backend.app.pdp.service import decide
from backend.app.policies.schema import parse_policy_yaml
from backend.app.schemas import DecisionEffect, DecisionRequest

BASELINE = (
    Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
).read_text(encoding="utf-8")


class EmptyDetectors:
    async def analyze(self, _: str) -> DetectorResult:
        return DetectorResult()


@pytest.fixture
def exception_db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'exceptions.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    ensure_decision_schema(engine)
    with Session(engine, expire_on_commit=False) as session:
        admin = User(
            id="policy-admin",
            email="admin@example.com",
            password_hash="hash",
            display_name="Policy Admin",
            role="policy_admin",
        )
        approver = User(
            id="approver",
            email="approver@example.com",
            password_hash="hash",
            display_name="Approver",
            role="approver",
        )
        self_approver = User(
            id="self-approver",
            email="self-approver@example.com",
            password_hash="hash",
            display_name="Self Approver",
            role="approver",
        )
        user = User(
            id="requester",
            email="requester@example.com",
            password_hash="hash",
            display_name="Requester",
            department="Customer Service",
            role="user",
        )
        finance_user = User(
            id="finance-user",
            email="finance@example.com",
            password_hash="hash",
            display_name="Finance User",
            department="Finance",
            role="user",
        )
        session.add_all([admin, approver, self_approver, user, finance_user])
        session.flush()
        policy_set = PolicySet(
            id="policy-set",
            name="Baseline",
            description="Test baseline",
            owner_id=admin.id,
        )
        version = PolicyVersion(
            id="active-version",
            policy_set_id=policy_set.id,
            version="1.0.0",
            state="ACTIVE",
            content=BASELINE,
            checksum=hashlib.sha256(BASELINE.encode("utf-8")).hexdigest(),
            author_id=admin.id,
        )
        session.add_all([policy_set, version])
        session.commit()
        yield engine, session
    engine.dispose()


def _export_exception_request(
    *,
    user_id: str = "requester",
    role: str = "user",
    department: str = "Customer Service",
    request_id: str = "export-request",
) -> DecisionRequest:
    return DecisionRequest(
        request_id=request_id,
        user_id=user_id,
        role=role,
        department=department,
        action="tool_call",
        tool="export_customer_db",
        content='{"limit": 1}',
    )


def _exception_request(session: Session, user: User, hours: int = 48):
    return service.create_exception_request(
        session,
        user,
        rule_id="block-customer-database-export",
        action="tool_call",
        model=None,
        tool="export_customer_db",
        justification="Need a temporary export for the approved support reconciliation task.",
        requested_duration_hours=hours,
        starts_at=None,
    )


def test_exception_approval_shortening_revoke_and_notifications(exception_db):
    _, session = exception_db
    requester = session.get(User, "requester")
    assert requester is not None
    exception = _exception_request(session, requester)
    requested_end = exception.expires_at
    shortened_end = requested_end - timedelta(hours=12)

    approved = service.approve_exception(
        session,
        exception.id,
        "approver",
        ends_at=shortened_end,
        note="Approved for the current support incident.",
    )
    assert approved.status == "APPROVED"
    assert approved.approved_at is not None
    assert approved.expires_at == shortened_end
    assert approved.requested_ends_at == requested_end

    revoked = service.revoke_exception(
        session, exception.id, "approver", "The support incident is complete."
    )
    assert revoked.status == "REVOKED"
    assert revoked.revoked_at is not None
    assert session.scalars(
        select(ExceptionEvent.event_type)
        .where(ExceptionEvent.exception_id == exception.id)
        .order_by(ExceptionEvent.created_at, ExceptionEvent.id)
    ).all() == ["REQUESTED", "APPROVED", "REVOKED"]
    assert session.query(Notification).filter_by(user_id=requester.id).count() == 2
    assert session.query(Notification).filter_by(user_id="approver").count() == 1
    no_longer_applies = service.apply_matching_exception(
        session,
        requester,
        _export_exception_request(),
        parse_policy_yaml(BASELINE),
        DecisionEffect.DENY,
        "Tool restricted",
        ["block-customer-database-export"],
        "fingerprint",
    )
    assert no_longer_applies is None


def test_requester_cannot_approve_own_exception(exception_db):
    _, session = exception_db
    requester = session.get(User, "self-approver")
    assert requester is not None
    exception = _exception_request(session, requester)

    with pytest.raises(HTTPException) as error:
        service.approve_exception(
            session,
            exception.id,
            requester.id,
            ends_at=None,
            note=None,
        )
    assert error.value.status_code == 403
    assert exception.status == "PENDING"


def test_approved_exception_turns_matching_deny_into_audited_allow(
    exception_db, monkeypatch
):
    engine, session = exception_db
    requester = session.get(User, "requester")
    assert requester is not None
    exception = _exception_request(session, requester)
    service.approve_exception(
        session, exception.id, "approver", ends_at=None, note="Approved."
    )

    result = asyncio.run(
        decide(
            session,
            _export_exception_request(),
            requester,
            EmptyDetectors(),
            EvaluatorFactory(python_evaluator=PythonEvaluator()),
            DatabaseDecisionWriter(),
        )
    )

    assert result.effect == DecisionEffect.ALLOW
    assert result.exception_id == exception.id
    assert "approver@example.com" in result.reason
    row = session.get(Decision, result.decision_id)
    assert row is not None
    assert row.exception_id == exception.id
    assert row.exception_approver_id == "approver"
    assert row.effect == "ALLOW"
    assert row.latency_ms >= 0


def test_non_overridable_credential_rule_ignores_existing_exception(exception_db):
    _, session = exception_db
    requester = session.get(User, "requester")
    assert requester is not None
    now = datetime.now(timezone.utc)
    session.add(
        ExceptionRequest(
            requester_id=requester.id,
            approver_id="approver",
            reason="Legacy test exception",
            scope={},
            rule_id="deny-credentials-external-models",
            action="prompt",
            model="external",
            status="APPROVED",
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            requested_ends_at=now + timedelta(hours=1),
            approved_at=now - timedelta(minutes=1),
            use_count=0,
        )
    )
    session.commit()
    request = DecisionRequest(
        request_id="credential-request",
        user_id=requester.id,
        role="user",
        department=requester.department,
        action="prompt",
        model="external",
        content="credential content",
        metadata={"data_classes": ["CREDENTIAL"]},
    )

    result = asyncio.run(
        decide(
            session,
            request,
            requester,
            EmptyDetectors(),
            EvaluatorFactory(python_evaluator=PythonEvaluator()),
            DatabaseDecisionWriter(),
        )
    )

    assert result.effect == DecisionEffect.DENY
    assert result.exception_id is None


def test_exception_boundaries_and_lazy_expiry(exception_db):
    _, session = exception_db
    requester = session.get(User, "requester")
    assert requester is not None
    policy = parse_policy_yaml(BASELINE)
    request = _export_exception_request()
    decision_hash = "semantic-request-fingerprint"
    now = datetime.now(timezone.utc)
    starts_at = now
    exception = ExceptionRequest(
        requester_id=requester.id,
        approver_id="approver",
        reason="Boundary check",
        scope={},
        rule_id="block-customer-database-export",
        action="tool_call",
        tool="export_customer_db",
        status="APPROVED",
        starts_at=starts_at,
        expires_at=now + timedelta(minutes=10),
        requested_ends_at=now + timedelta(minutes=10),
        approved_at=now,
        use_count=0,
    )
    session.add(exception)
    session.commit()

    applied = service.apply_matching_exception(
        session,
        requester,
        request,
        policy,
        DecisionEffect.DENY,
        "Tool restricted",
        ["block-customer-database-export"],
        decision_hash,
        now=starts_at,
    )
    assert applied is not None
    assert applied.effect == DecisionEffect.ALLOW

    exception.status = "APPROVED"
    exception.starts_at = now - timedelta(minutes=1)
    exception.expires_at = now
    exception.requested_ends_at = now
    session.commit()
    expired = service.apply_matching_exception(
        session,
        requester,
        request,
        policy,
        DecisionEffect.DENY,
        "Tool restricted",
        ["block-customer-database-export"],
        decision_hash,
        now=now,
    )
    session.refresh(exception)
    assert expired is None
    assert exception.status == "EXPIRED"
    assert exception.expired_at.replace(tzinfo=timezone.utc) == now


def test_expiring_soon_notification_is_persisted_once(exception_db):
    _, session = exception_db
    now = datetime.now(timezone.utc)
    session.add(
        ExceptionRequest(
            requester_id="requester",
            approver_id="approver",
            reason="Upcoming expiry",
            scope={},
            rule_id="block-customer-database-export",
            action="tool_call",
            tool="export_customer_db",
            status="APPROVED",
            starts_at=now - timedelta(hours=1),
            expires_at=now + timedelta(hours=12),
            requested_ends_at=now + timedelta(hours=12),
            approved_at=now - timedelta(hours=1),
            use_count=0,
        )
    )
    session.commit()

    assert service.notify_expiring_soon(session, now=now) == 1
    assert service.notify_expiring_soon(session, now=now) == 0
    assert (
        session.query(ExceptionEvent)
        .filter_by(event_type="EXPIRING_24H")
        .count()
        == 1
    )


def test_escalation_can_be_approved_once_for_same_request(exception_db):
    _, session = exception_db
    requester = session.get(User, "finance-user")
    assert requester is not None
    request = DecisionRequest(
        request_id="finance-escalation-1",
        user_id=requester.id,
        role="user",
        department="Finance",
        action="prompt",
        model="external",
        content="Review this customer record.",
        metadata={"data_classes": ["CUSTOMER_DATA"]},
    )
    evaluators = EvaluatorFactory(python_evaluator=PythonEvaluator())
    detectors = EmptyDetectors()
    writer = DatabaseDecisionWriter()
    first = asyncio.run(
        decide(session, request, requester, detectors, evaluators, writer)
    )
    assert first.effect == DecisionEffect.ESCALATE
    assert first.escalation_id is not None

    escalation = session.get(Escalation, first.escalation_id)
    assert escalation is not None
    resolved = service.resolve_escalation(
        session,
        escalation.id,
        "approver",
        action="approve_once",
        note="Approved for a single replay.",
    )
    assert resolved.status == "APPROVED_ONCE"
    assert resolved.exception_id is not None

    replay = request.model_copy(update={"request_id": "finance-escalation-replay"})
    second = asyncio.run(
        decide(session, replay, requester, detectors, evaluators, writer)
    )
    assert second.effect == DecisionEffect.ALLOW
    assert second.exception_id == resolved.exception_id
    assert second.exception_approver_id == "approver"

    repeated = request.model_copy(update={"request_id": "finance-escalation-again"})
    third = asyncio.run(
        decide(session, repeated, requester, detectors, evaluators, writer)
    )
    assert third.effect == DecisionEffect.ESCALATE
    used_exception = session.get(ExceptionRequest, resolved.exception_id)
    assert used_exception is not None
    assert used_exception.status == "CONSUMED"
    assert used_exception.use_count == 1
