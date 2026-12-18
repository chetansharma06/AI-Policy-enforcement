import os
from collections.abc import Iterator

import bcrypt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("JWT_SECRET", "test-only-signing-key-that-is-at-least-32-bytes")
from backend.app.db import Base, get_db
from backend.app.main import app
from backend.app.models import User
from backend.app.security import create_access_token


def pytest_collection_modifyitems(items):
    """Assign a marker automatically from test location."""
    for item in items:
        path = str(item.fspath)
        if "/unit/" in path or "\\unit\\" in path:
            item.add_marker(pytest.mark.unit)
        elif "/integration/" in path or "\\integration\\" in path:
            item.add_marker(pytest.mark.integration)
        elif "/policy/" in path or "\\policy\\" in path:
            item.add_marker(pytest.mark.policy)
        elif "/security/" in path or "\\security\\" in path:
            item.add_marker(pytest.mark.security)


@pytest.fixture
def sqlite_engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db_session(sqlite_engine) -> Iterator[Session]:
    factory = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    with factory() as session:
        yield session


@pytest.fixture
def seeded_users(db_session) -> dict[str, User]:
    password_hash = bcrypt.hashpw(b"test-password", bcrypt.gensalt(rounds=4)).decode()
    users = {}
    for email, role, department in (
        ("admin@novaretail.com", "policy_admin", "Platform"),
        ("approver@novaretail.com", "approver", "Risk"),
        ("auditor@novaretail.com", "auditor", "Compliance"),
        ("customer.service@novaretail.com", "user", "Customer Service"),
        ("marketing@novaretail.com", "user", "Marketing"),
        ("finance@novaretail.com", "user", "Finance"),
    ):
        user = User(
            email=email,
            password_hash=password_hash,
            display_name=email.split("@", 1)[0],
            department=department,
            role=role,
        )
        db_session.add(user)
        users[role if role != "user" else email] = user
    db_session.commit()
    for user in users.values():
        db_session.refresh(user)
    return users


@pytest.fixture
def token_factory(seeded_users):
    def make(role: str) -> str:
        key = role
        user = seeded_users.get(key)
        if user is None:
            user = next(
                (item for item in seeded_users.values() if item.role == role),
                None,
            )
        if user is None:
            raise KeyError(role)
        return create_access_token(user)

    return make


@pytest.fixture
def api_client(sqlite_engine, seeded_users):
    factory = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)

    def override_get_db():
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)
