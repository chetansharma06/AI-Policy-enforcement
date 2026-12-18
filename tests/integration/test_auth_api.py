import bcrypt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.db import Base, get_db
from backend.app.main import app
from backend.app.models import User

USERS = (
    ("admin@novaretail.com", "policy_admin"),
    ("approver@novaretail.com", "approver"),
    ("auditor@novaretail.com", "auditor"),
    ("customer.service@novaretail.com", "user"),
    ("marketing@novaretail.com", "user"),
    ("finance@novaretail.com", "user"),
)


@pytest.fixture
def client():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(test_engine)
    test_session = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    password_hash = bcrypt.hashpw(b"test-password", bcrypt.gensalt(rounds=4)).decode()
    with test_session.begin() as session:
        for email, role in USERS:
            session.add(
                User(
                    email=email,
                    password_hash=password_hash,
                    display_name=email.split("@", maxsplit=1)[0],
                    department=None,
                    role=role,
                )
            )

    def override_get_db():
        with test_session() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def test_missing_token_returns_common_401_envelope(client):
    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthorized"
    assert response.json()["error"]["request_id"]


def test_health_and_console_are_served(client):
    assert client.get("/health").json() == {"status": "ok"}
    assert "NovaRetail AI Policy Console" in client.get("/console/").text
    assert client.get("/console/styles.css").status_code == 200
    assert client.get("/console/js/app.js").status_code == 200
    assert client.get("/console/js/components.js").status_code == 200
    assert client.get("/console/help.html").status_code == 200
    assert "Decision effects" in client.get("/console/help.html").text


def test_policy_set_write_requires_policy_admin(client):
    admin_token = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@novaretail.com", "password": "test-password"},
    ).json()["access_token"]
    auditor_token = client.post(
        "/api/v1/auth/login",
        json={"email": "auditor@novaretail.com", "password": "test-password"},
    ).json()["access_token"]

    created = client.post(
        "/api/v1/policy-sets",
        json={"name": "API test policy", "description": "Authorization check"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    denied = client.post(
        "/api/v1/policy-sets",
        json={"name": "Auditor policy", "description": "Must not be created"},
        headers={"Authorization": f"Bearer {auditor_token}"},
    )

    assert created.status_code == 201
    assert denied.status_code == 403
    assert denied.json()["error"]["request_id"]


def test_decide_endpoint_authenticates_actor_and_reports_fail_closed(client):
    token = client.post(
        "/api/v1/auth/login",
        json={
            "email": "customer.service@novaretail.com",
            "password": "test-password",
        },
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    current_user = client.get("/api/v1/auth/me", headers=headers).json()

    response = client.post(
        "/api/v1/decide",
        headers=headers,
        json={
            "request_id": "integration-decision-1",
            "user_id": current_user["id"],
            "role": current_user["role"],
            "department": current_user["department"],
            "action": "prompt",
            "model": "external",
            "tool": None,
            "content": "Please review this ordinary request.",
            "metadata": {},
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["request_id"] == "integration-decision-1"
    assert result["effect"] == "DENY"
    assert result["failure_mode_applied"] is True
    assert result["policy_version"] is None
    assert "unavailable" in result["reason"].lower()


@pytest.mark.parametrize(("email", "role"), USERS)
def test_seeded_roles_can_log_in_and_read_current_user(client, email, role):
    login_response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "test-password"},
    )
    assert login_response.status_code == 200
    token = login_response.json()["access_token"]

    user_response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert user_response.status_code == 200
    assert user_response.json()["role"] == role
