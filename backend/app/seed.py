"""Idempotent bootstrap for the six NovaRetail demo users."""

from pathlib import Path

import bcrypt
from sqlalchemy import select

from backend.app.config import get_settings
from backend.app.db import SessionLocal, create_db
from backend.app.models import PolicySet, PolicyVersion, User
from backend.app.policies import service as policy_service

SEED_USERS = (
    ("admin@novaretail.com", "Platform Admin", None, "policy_admin", "seed_admin_password"),
    ("approver@novaretail.com", "Policy Approver", None, "approver", "seed_approver_password"),
    ("auditor@novaretail.com", "Platform Auditor", None, "auditor", "seed_auditor_password"),
    (
        "customer.service@novaretail.com",
        "Customer Service User",
        "Customer Service",
        "user",
        "seed_customer_service_password",
    ),
    ("marketing@novaretail.com", "Marketing User", "Marketing", "user", "seed_marketing_password"),
    ("finance@novaretail.com", "Finance User", "Finance", "user", "seed_finance_password"),
)


def seed_users() -> None:
    """Create seeded users once; existing accounts and credentials are left unchanged."""
    settings = get_settings()
    passwords = {entry[0]: getattr(settings, entry[4]) for entry in SEED_USERS}
    missing = [
        "SEED_" + entry[4].removeprefix("seed_").upper()
        for entry in SEED_USERS
        if passwords[entry[0]] is None
    ]
    if missing:
        missing_names = ", ".join(missing)
        raise ValueError(
            f"Missing required seed password environment variables: {missing_names}"
        )

    create_db()
    with SessionLocal.begin() as session:
        for email, display_name, department, role, _ in SEED_USERS:
            if session.scalar(select(User).where(User.email == email)) is not None:
                continue
            password = passwords[email]
            if password is None:
                raise ValueError(f"Missing password for {email}")
            password_hash = bcrypt.hashpw(
                password.get_secret_value().encode("utf-8"), bcrypt.gensalt()
            ).decode("utf-8")
            session.add(
                User(
                    email=email,
                    password_hash=password_hash,
                    display_name=display_name,
                    department=department,
                    role=role,
                )
            )
    seed_baseline_policy()


def seed_baseline_policy() -> None:
    """Create and activate the baseline policy once after demo users exist."""
    create_db()
    with SessionLocal() as session:
        policy_set = session.scalar(
            select(PolicySet).where(PolicySet.name == "NovaRetail Baseline")
        )
        if policy_set is not None and session.scalar(
            select(PolicyVersion.id).where(
                PolicyVersion.policy_set_id == policy_set.id,
                PolicyVersion.version == "1.0.0",
            )
        ):
            return

        admin = session.scalar(select(User).where(User.email == "admin@novaretail.com"))
        approver = session.scalar(select(User).where(User.email == "approver@novaretail.com"))
        if admin is None or approver is None:
            raise ValueError("Baseline seeding requires admin and approver users")

        if policy_set is None:
            policy_set = policy_service.create_policy_set(
                session,
                "NovaRetail Baseline",
                "Default safeguards for employee use of AI systems.",
                admin.id,
            )
        source_path = Path(__file__).resolve().parents[2] / "policies" / "novaretail_baseline.yaml"
        yaml_source = source_path.read_text(encoding="utf-8")
        version = policy_service.create_version(
            session,
            policy_set.id,
            yaml_source,
            admin.id,
            bump="patch",
        )
        if version.version != "1.0.0":
            raise ValueError("Baseline policy must be the initial 1.0.0 version")
        policy_service.submit_for_review(session, version.id, admin.id)
        policy_service.approve_version(session, version.id, approver.id)
        policy_service.complete_shadow_run(session, version.id, admin.id)
        policy_service.publish_version(session, version.id, admin.id)


if __name__ == "__main__":
    seed_users()
    print("Seeded users successfully.")
