from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from backend.app import models  # noqa: F401
from backend.app.db import Base
from backend.app.decisions.repository import verify_decision_chain
from backend.app.decisions.service import ensure_decision_schema


def test_create_all_builds_every_required_table():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)

    assert set(inspect(engine).get_table_names()) == {
        "users",
        "api_keys",
        "policy_sets",
        "policy_versions",
        "policy_version_history",
        "decisions",
        "shadow_runs",
        "shadow_results",
        "exception_requests",
        "exception_events",
        "notifications",
        "escalations",
    }

    engine.dispose()


def test_legacy_decision_table_is_upgraded_and_rehashed():
    engine = create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT, department TEXT)"
        )
        connection.exec_driver_sql(
            """
            CREATE TABLE decisions (
                id TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                user_id TEXT,
                policy_version_id TEXT,
                action TEXT NOT NULL,
                effect TEXT NOT NULL,
                reason TEXT NOT NULL,
                request_payload JSON NOT NULL,
                created_at DATETIME NOT NULL
            )
            """
        )
        connection.execute(
            text(
                """
                INSERT INTO decisions
                    (id, request_id, user_id, policy_version_id, action, effect,
                     reason, request_payload, created_at)
                VALUES
                    ('legacy-row', 'legacy-request', NULL, NULL, 'prompt',
                     'DENY', 'Legacy decision', '{}', '2026-12-14 10:00:00')
                """
            )
        )

    ensure_decision_schema(engine)
    with Session(engine) as session:
        report = verify_decision_chain(session)

    assert report == {"valid": True, "checked_rows": 1}
    assert "latency_ms" in {
        column["name"] for column in inspect(engine).get_columns("decisions")
    }
    engine.dispose()
