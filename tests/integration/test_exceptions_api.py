from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db import Base, get_db
from backend.app.decisions.service import ensure_decision_schema
from backend.app.main import app
from backend.app.models import PolicySet, PolicyVersion, User

BASELINE = (
    Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
).read_text(encoding="utf-8")


@pytest.fixture
def api_client():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(test_engine)
    ensure_decision_schema(test_engine)
    session_factory = sessionmaker(bind=test_engine, expire_on_commit=False)
    password_hash = bcrypt.hashpw(b"test-password", bcrypt.gensalt(rounds=4)).decode()
    with session_factory.begin() as session:
        admin = User(
            id="api-admin",
            email="admin@exceptions.test",
            password_hash=password_hash,
            display_name="Admin",
            role="policy_admin",
        )
        requester = User(
            id="api-user",
            email="user@exceptions.test",
            password_hash=password_hash,
            display_name="Requester",
            department="Customer Service",
            role="user",
        )
        approver = User(
            id="api-approver",
            email="approver@exceptions.test",
            password_hash=password_hash,
            display_name="Approver",
            role="approver",
        )
        auditor = User(
            id="api-auditor",
            email="auditor@exceptions.test",
            password_hash=password_hash,
            display_name="Auditor",
            role="auditor",
        )
        session.add_all([admin, requester, approver, auditor])
        session.flush()
        policy_set = PolicySet(
            id="api-policy-set",
            name="Exception API baseline",
            description="Integration fixture policy",
            owner_id=admin.id,
        )
        session.add(
            PolicyVersion(
                id="api-policy-version",
                policy_set_id=policy_set.id,
                version="1.0.0",
                state="ACTIVE",
                content=BASELINE,
                checksum="",
                author_id=admin.id,
            )
        )
        session.add(policy_set)

    def override_get_db():
        with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def _token(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "test-password"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def test_exception_api_lifecycle_notifications_and_report_download(api_client):
    user_headers = {
        "Authorization": f"Bearer {_token(api_client, 'user@exceptions.test')}"
    }
    approver_headers = {
        "Authorization": f"Bearer {_token(api_client, 'approver@exceptions.test')}"
    }
    auditor_headers = {
        "Authorization": f"Bearer {_token(api_client, 'auditor@exceptions.test')}"
    }
    created = api_client.post(
        "/api/v1/exceptions",
        headers=user_headers,
        json={
            "rule_id": "block-customer-database-export",
            "action": "tool_call",
            "tool": "export_customer_db",
            "justification": "Temporary export needed for a documented reconciliation case.",
            "requested_duration_hours": 24,
        },
    )
    assert created.status_code == 201
    exception = created.json()
    assert exception["status"] == "PENDING"

    pending = api_client.get(
        "/api/v1/exceptions?status=PENDING",
        headers=approver_headers,
    )
    assert pending.status_code == 200
    assert pending.json()["total"] == 1

    approval = api_client.post(
        f"/api/v1/exceptions/{exception['id']}/approve",
        headers=approver_headers,
        json={"note": "Approved for the current reconciliation."},
    )
    assert approval.status_code == 200
    assert approval.json()["status"] == "APPROVED"
    assert approval.json()["approved_at"] is not None

    events = api_client.get(
        f"/api/v1/exceptions/{exception['id']}/events",
        headers=user_headers,
    )
    assert [event["event_type"] for event in events.json()] == [
        "REQUESTED",
        "APPROVED",
    ]
    notifications = api_client.get(
        "/api/v1/notifications?unread_only=true",
        headers=user_headers,
    )
    assert notifications.json()["total"] == 1
    notification_id = notifications.json()["items"][0]["id"]
    read = api_client.post(
        f"/api/v1/notifications/{notification_id}/read",
        headers=user_headers,
    )
    assert read.status_code == 204

    now = datetime.now(timezone.utc)
    summary = api_client.get(
        "/api/v1/dashboard/summary",
        headers=auditor_headers,
        params={
            "date_from": (now - timedelta(days=1)).isoformat(),
            "date_to": (now + timedelta(days=1)).isoformat(),
        },
    )
    assert summary.status_code == 200
    assert summary.json()["active_policy_version"]["version"] == "1.0.0"
    assert summary.json()["decisions_per_effect"]["DENY"] == 0
    assert summary.json()["active_exceptions"] == 1

    revoked = api_client.post(
        f"/api/v1/exceptions/{exception['id']}/revoke",
        headers=approver_headers,
        json={"reason": "Reconciliation was completed."},
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "REVOKED"

    report = api_client.get(
        "/api/v1/reports/compliance",
        headers=auditor_headers,
        params={
            "date_from": (now - timedelta(days=1)).isoformat(),
            "date_to": (now + timedelta(days=1)).isoformat(),
            "format": "csv",
        },
    )
    assert report.status_code == 200
    assert report.headers["content-type"].startswith("text/csv")
    assert "exception_grant" in report.text


def test_exception_request_rejects_non_overridable_rule_and_wrong_role(api_client):
    user_headers = {
        "Authorization": f"Bearer {_token(api_client, 'user@exceptions.test')}"
    }
    request = {
        "rule_id": "deny-credentials-external-models",
        "action": "prompt",
        "model": "external",
        "justification": "Temporary credential sharing required for an approved task.",
        "requested_duration_hours": 24,
    }
    denied_rule = api_client.post(
        "/api/v1/exceptions", headers=user_headers, json=request
    )
    assert denied_rule.status_code == 422

    unauthenticated = api_client.get("/api/v1/escalations")
    assert unauthenticated.status_code == 401
