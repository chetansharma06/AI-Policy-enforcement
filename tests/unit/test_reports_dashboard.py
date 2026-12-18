from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from backend.app.dashboard.service import dashboard_summary
from backend.app.db import Base
from backend.app.decisions.service import DatabaseDecisionWriter, ensure_decision_schema
from backend.app.models import (
    Decision,
    ExceptionRequest,
    PolicySet,
    PolicyVersion,
    PolicyVersionHistory,
    User,
)
from backend.app.reports.service import compliance_csv_rows, compliance_pack


@pytest.fixture
def report_db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'reports.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    ensure_decision_schema(engine)
    with Session(engine, expire_on_commit=False) as session:
        admin = User(
            id="report-admin",
            email="admin@report.test",
            password_hash="hash",
            display_name="Admin",
            role="policy_admin",
        )
        approver = User(
            id="report-approver",
            email="approver@report.test",
            password_hash="hash",
            display_name="Approver",
            role="approver",
        )
        requester = User(
            id="report-user",
            email="user@report.test",
            password_hash="hash",
            display_name="User",
            role="user",
            department="Marketing",
        )
        session.add_all([admin, approver, requester])
        session.flush()
        policy_set = PolicySet(
            id="report-set",
            name="Report policy",
            description="Report test",
            owner_id=admin.id,
        )
        version = PolicyVersion(
            id="report-version",
            policy_set_id=policy_set.id,
            version="2.1.0",
            state="ACTIVE",
            content="metadata: {}\n",
            checksum="",
            author_id=admin.id,
        )
        session.add_all([policy_set, version])
        session.flush()
        session.add(
            PolicyVersionHistory(
                policy_version_id=version.id,
                from_state="SHADOW",
                to_state="ACTIVE",
                changed_by_id=admin.id,
                changed_at=datetime.now(timezone.utc) - timedelta(hours=1),
            )
        )
        session.commit()
        yield session
    engine.dispose()


def _write(
    writer: DatabaseDecisionWriter,
    session: Session,
    user_id: str,
    policy_version_id: str,
    request_id: str,
    effect: str,
    rules: list[str],
    latency: float,
) -> None:
    writer.write(
        session,
        request_id=request_id,
        user_id=user_id,
        policy_version_id=policy_version_id,
        action="prompt",
        effect=effect,
        reason="Test decision",
        request_payload={},
        role="user",
        department="Marketing",
        matched_rule_ids=rules,
        latency_ms=latency,
    )


def test_dashboard_aggregates_match_decision_rows(report_db):
    session = report_db
    writer = DatabaseDecisionWriter()
    _write(
        writer,
        session,
        "report-user",
        "report-version",
        "report-deny-1",
        "DENY",
        ["rule-deny", "rule-common"],
        10,
    )
    _write(
        writer,
        session,
        "report-user",
        "report-version",
        "report-deny-2",
        "DENY",
        ["rule-deny"],
        100,
    )
    _write(
        writer,
        session,
        "report-user",
        "report-version",
        "report-allow",
        "ALLOW",
        ["rule-common"],
        25,
    )
    now = datetime.now(timezone.utc)
    session.add(
        ExceptionRequest(
            requester_id="report-user",
            approver_id="report-approver",
            reason="Active reporting exception",
            scope={},
            rule_id="rule-deny",
            action="prompt",
            status="APPROVED",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=1),
            requested_ends_at=now + timedelta(hours=1),
            approved_at=now - timedelta(minutes=1),
            use_count=0,
        )
    )
    session.commit()
    summary = dashboard_summary(
        session,
        now - timedelta(minutes=5),
        now + timedelta(minutes=5),
    )

    assert summary["decisions_per_effect"]["DENY"] == session.scalar(
        select(func.count()).select_from(Decision).where(Decision.effect == "DENY")
    )
    assert summary["decisions_per_effect"]["ALLOW"] == 1
    assert summary["top_triggered_rules"][0] == {
        "rule_id": "rule-deny",
        "count": 2,
    }
    assert summary["top_users_by_denials"][0]["user_id"] == "report-user"
    assert summary["active_exceptions"] == session.query(ExceptionRequest).filter_by(
        status="APPROVED"
    ).count()
    assert summary["decision_latency_ms"] == {"p50": 25.0, "p95": 100.0}
    assert summary["active_policy_version"]["version"] == "2.1.0"


def test_compliance_pack_contains_policy_exception_and_chain_evidence(report_db):
    session = report_db
    writer = DatabaseDecisionWriter()
    _write(
        writer,
        session,
        "report-user",
        "report-version",
        "compliance-deny",
        "DENY",
        ["rule-deny"],
        32,
    )
    now = datetime.now(timezone.utc)
    session.add(
        ExceptionRequest(
            requester_id="report-user",
            approver_id="report-approver",
            reason="Approved test exception",
            scope={},
            rule_id="rule-deny",
            action="prompt",
            status="APPROVED",
            starts_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=1),
            requested_ends_at=now + timedelta(hours=1),
            approved_at=now - timedelta(minutes=1),
        )
    )
    session.commit()

    pack = compliance_pack(
        session,
        now - timedelta(hours=2),
        now + timedelta(hours=1),
    )
    row_types = [record["record_type"] for record in compliance_csv_rows(pack)]

    assert pack["active_policy_versions"][0]["version"] == "2.1.0"
    assert pack["decision_totals"]["DENY"] == 1
    assert pack["exceptions_granted"][0]["approver_email"] == "approver@report.test"
    assert pack["chain_verification"]["valid"] is True, pack["chain_verification"]
    assert row_types.count("decision") == 1
    assert "exception_grant" in row_types
