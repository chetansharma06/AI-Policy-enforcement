import hashlib
import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from backend.app.db import Base
from backend.app.decisions.repository import (
    DecisionFilters,
    list_decisions,
    verify_decision_chain,
)
from backend.app.decisions.service import (
    DatabaseDecisionWriter,
    ensure_decision_schema,
)
from backend.app.models import (
    Decision,
    PolicySet,
    PolicyVersion,
    ShadowResult,
    ShadowRun,
    User,
)
from backend.app.shadow.engine import ShadowEngine
from backend.app.shadow.service import shadow_report

BASELINE = (
    Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
).read_text(encoding="utf-8")


@pytest.fixture
def audit_db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'audit.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    ensure_decision_schema(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield engine, session
    engine.dispose()


def _write_decision(
    writer: DatabaseDecisionWriter,
    session: Session,
    request_id: str,
    rule_ids: list[str],
) -> str:
    return writer.write(
        session,
        request_id=request_id,
        user_id=None,
        policy_version_id=None,
        action="prompt",
        effect="DENY",
        reason="Sensitive data is not allowed",
        request_payload={"sanitized_context": {"role": "user"}},
        matched_rule_ids=rule_ids,
        content_hash="content-digest",
        request_hash="request-digest",
        redacted_preview="[REDACTED:PII]",
    )


def test_hash_chain_verifies_and_database_rejects_mutation(audit_db):
    engine, session = audit_db
    writer = DatabaseDecisionWriter()
    first_id = _write_decision(writer, session, "request-1", ["rule-1"])
    second_id = _write_decision(writer, session, "request-2", ["rule-2"])

    assert verify_decision_chain(session) == {"valid": True, "checked_rows": 2}

    with pytest.raises(DBAPIError):
        session.execute(
            text("UPDATE decisions SET reason = 'tampered' WHERE id = :id"),
            {"id": first_id},
        )
    session.rollback()
    with pytest.raises(DBAPIError):
        session.execute(
            text("DELETE FROM decisions WHERE id = :id"),
            {"id": second_id},
        )
    session.rollback()

    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER decisions_no_update")
        connection.execute(
            text("UPDATE decisions SET reason = 'tampered' WHERE id = :id"),
            {"id": first_id},
        )
    broken = verify_decision_chain(session)
    assert broken["valid"] is False
    assert broken["first_broken_row"] == first_id


def test_search_filters_and_cursor_pages_are_stable(audit_db):
    _, session = audit_db
    writer = DatabaseDecisionWriter()
    _write_decision(writer, session, "request-1", ["rule-1"])
    _write_decision(writer, session, "request-2", ["rule-2"])
    _write_decision(writer, session, "request-3", ["rule-1"])

    filters = DecisionFilters(effect="DENY", rule_id="rule-1")
    first_page, total, cursor = list_decisions(
        session, filters, limit=1, cursor=None, sort_order="asc"
    )
    second_page, _, next_cursor = list_decisions(
        session, filters, limit=1, cursor=cursor, sort_order="asc"
    )

    assert total == 2
    assert len(first_page) == len(second_page) == 1
    assert first_page[0].id != second_page[0].id
    assert cursor is not None
    assert next_cursor is None


def test_decision_rows_contain_only_redacted_preview_and_safe_context(audit_db):
    _, session = audit_db
    writer = DatabaseDecisionWriter()
    raw_prompt = "Contact jane.private@example.com using card 4111111111111111"
    decision_id = writer.write(
        session,
        request_id="privacy-check",
        user_id=None,
        policy_version_id=None,
        action="prompt",
        effect="REDACT",
        reason="Sensitive content was redacted",
        request_payload={
            "sanitized_context": {
                "role": "user",
                "data_classes": ["PII", "PAYMENT"],
            }
        },
        content_hash="hashed-only",
        request_hash="hashed-only",
        redacted_preview="[REDACTED:PII] and [REDACTED:PAYMENT]",
    )
    row = session.get(Decision, decision_id)
    assert row is not None
    stored = json.dumps(
        {column.name: getattr(row, column.name) for column in Decision.__table__.columns},
        default=str,
    )
    assert raw_prompt not in stored
    assert "jane.private@example.com" not in stored
    assert "4111111111111111" not in stored
    assert len(row.redacted_preview) <= 200


def test_shadow_worker_persists_mirrors_and_report_matrix(audit_db):
    engine, session = audit_db
    actor = User(
        id="shadow-admin",
        email="shadow-admin@example.com",
        password_hash="hash",
        display_name="Shadow Admin",
        role="policy_admin",
    )
    policy_set = PolicySet(
        id="shadow-policy-set",
        name="Shadow policy",
        description="Shadow test",
        owner_id=actor.id,
    )
    version = PolicyVersion(
        id="shadow-candidate",
        policy_set_id=policy_set.id,
        version="1.0.0",
        state="SHADOW",
        content=BASELINE,
        checksum=hashlib.sha256(BASELINE.encode("utf-8")).hexdigest(),
        author_id=actor.id,
    )
    run = ShadowRun(
        id="shadow-run",
        policy_version_id=version.id,
        status="RUNNING",
        sample_rate=1.0,
        created_by_id=actor.id,
    )
    session.add_all([actor, policy_set, version, run])
    session.commit()

    writer = DatabaseDecisionWriter()
    decision_id = writer.write(
        session,
        request_id="shadow-request",
        user_id=actor.id,
        policy_version_id=None,
        action="prompt",
        effect="ALLOW",
        reason="Live policy allowed request",
        request_payload={"sanitized_context": {"role": "user"}},
        role="user",
        department="Finance",
        matched_rule_ids=[],
        request_hash="request-digest",
        content_hash="content-digest",
    )

    worker = ShadowEngine()
    worker.start(engine)
    try:
        elapsed_ms = worker.enqueue_live_decision(
            engine=engine,
            decision_id=decision_id,
            active_effect="ALLOW",
            active_reason="Live policy allowed request",
            active_rule_ids=[],
            context={
                "request_id": "shadow-request",
                "user_id": actor.id,
                "role": "user",
                "department": "Finance",
                "action": "prompt",
                "model": "external",
                "tool": None,
                "data_classes": [],
                "injection_detected": True,
                "time": "12:00",
                "weekday": 1,
            },
            request_hash="request-digest",
            content_hash="content-digest",
        )
        assert elapsed_ms < 5
        assert worker.wait_for_run(run.id, timeout=10)
        worker.flush()
    finally:
        worker.stop()

    result = session.query(ShadowResult).filter_by(shadow_run_id=run.id).one()
    assert result.candidate_effect == "DENY"
    assert result.differs is True
    report = shadow_report(session, run.id)
    assert report["total_mirrored"] == 1
    assert sum(
        count
        for candidates in report["transition_matrix"].values()
        for count in candidates.values()
    ) == 1
