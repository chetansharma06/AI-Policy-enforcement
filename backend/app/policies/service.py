"""Policy set/version repository, validation, lifecycle, rollback, and diff operations."""

import hashlib
import re
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models import (
    PolicySet,
    PolicyVersion,
    PolicyVersionHistory,
    ShadowRun,
    User,
)
from backend.app.policies.schema import PolicyDocument, validate_policy_yaml
from backend.app.security import assert_not_author

VersionBump = Literal["major", "minor", "patch"]
_SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_TRANSITIONS = {
    "DRAFT": {"IN_REVIEW"},
    "IN_REVIEW": {"APPROVED", "DRAFT"},
    "APPROVED": {"SHADOW", "ACTIVE"},
    "SHADOW": {"ACTIVE"},
    "ACTIVE": {"ARCHIVED"},
    "ARCHIVED": set(),
}


def _not_found(entity: str) -> HTTPException:
    return HTTPException(status_code=404, detail=f"{entity} not found")


def _require_role(session: Session, user_id: str, role: str) -> None:
    user = session.get(User, user_id)
    if user is None:
        raise _not_found("User")
    if not user.is_active or user.role != role:
        raise HTTPException(status_code=403, detail=f"{role} role is required")


def _parse_semver(value: str) -> tuple[int, int, int]:
    match = _SEMVER.fullmatch(value)
    if match is None:
        raise ValueError(f"Invalid semantic version: {value}")
    return tuple(int(part) for part in match.groups())


def _next_version(versions: list[str], bump: VersionBump) -> str:
    if not versions:
        return "1.0.0"
    major, minor, patch = max(_parse_semver(version) for version in versions)
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def _history(
    session: Session,
    version: PolicyVersion,
    from_state: str | None,
    to_state: str,
    actor_id: str,
    note: str | None,
) -> None:
    session.add(
        PolicyVersionHistory(
            policy_version_id=version.id,
            from_state=from_state,
            to_state=to_state,
            changed_by_id=actor_id,
            note=note,
        )
    )


def _transition(
    session: Session,
    version: PolicyVersion,
    to_state: str,
    actor_id: str,
    note: str | None = None,
) -> None:
    from_state = version.state
    if to_state not in _TRANSITIONS.get(from_state, set()):
        raise HTTPException(
            status_code=409,
            detail=f"Illegal policy transition: {from_state} -> {to_state}",
        )
    version.state = to_state
    _history(session, version, from_state, to_state, actor_id, note)


def create_policy_set(
    session: Session, name: str, description: str | None, owner_id: str
) -> PolicySet:
    if session.scalar(select(User.id).where(User.id == owner_id)) is None:
        raise _not_found("User")
    policy_set = PolicySet(name=name, description=description, owner_id=owner_id)
    session.add(policy_set)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409, detail="A policy set with that name already exists"
        ) from exc
    session.refresh(policy_set)
    return policy_set


def get_policy_set(session: Session, policy_set_id: str) -> PolicySet:
    policy_set = session.get(PolicySet, policy_set_id)
    if policy_set is None:
        raise _not_found("Policy set")
    return policy_set


def list_policy_sets(session: Session, limit: int, offset: int) -> tuple[list[PolicySet], int]:
    total = session.query(PolicySet).count()
    rows = session.scalars(
        select(PolicySet).order_by(PolicySet.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total


def list_versions(
    session: Session, policy_set_id: str, limit: int, offset: int
) -> tuple[list[PolicyVersion], int]:
    get_policy_set(session, policy_set_id)
    query = select(PolicyVersion).where(PolicyVersion.policy_set_id == policy_set_id)
    total_count = session.scalar(
        select(func.count()).select_from(PolicyVersion).where(
            PolicyVersion.policy_set_id == policy_set_id
        )
    ) or 0
    rows = session.scalars(
        query.order_by(PolicyVersion.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return list(rows), total_count


def get_policy_version(session: Session, version_id: str) -> PolicyVersion:
    version = session.get(PolicyVersion, version_id)
    if version is None:
        raise _not_found("Policy version")
    return version


def create_version(
    session: Session,
    policy_set_id: str,
    yaml_source: str,
    author_id: str,
    bump: VersionBump = "patch",
    source_version_id: str | None = None,
    history_actor_id: str | None = None,
    change_note: str | None = None,
) -> PolicyVersion:
    get_policy_set(session, policy_set_id)
    if session.scalar(select(User.id).where(User.id == author_id)) is None:
        raise _not_found("User")
    versions = list(
        session.scalars(
            select(PolicyVersion.version).where(PolicyVersion.policy_set_id == policy_set_id)
        )
    )
    version_string = _next_version(versions, bump)
    if source_version_id is not None:
        source = get_policy_version(session, source_version_id)
        if source.policy_set_id != policy_set_id:
            raise HTTPException(
                status_code=400,
                detail="Source version belongs to another policy set",
            )

    version = PolicyVersion(
        policy_set_id=policy_set_id,
        version=version_string,
        state="DRAFT",
        content=yaml_source,
        checksum=hashlib.sha256(yaml_source.encode("utf-8")).hexdigest(),
        author_id=author_id,
        source_version_id=source_version_id,
    )
    session.add(version)
    session.flush()
    _history(
        session,
        version,
        None,
        "DRAFT",
        history_actor_id or author_id,
        change_note or "Version created",
    )
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=409, detail="Semantic version already exists") from exc
    session.refresh(version)
    return version


def validate_version(session: Session, version_id: str) -> tuple[PolicyDocument | None, list[str]]:
    version = get_policy_version(session, version_id)
    return validate_policy_yaml(version.content)


def submit_for_review(session: Session, version_id: str, actor_id: str) -> PolicyVersion:
    version = get_policy_version(session, version_id)
    _, errors = validate_policy_yaml(version.content)
    if errors:
        raise HTTPException(
            status_code=422,
            detail={"message": "Policy validation failed", "errors": errors},
        )
    _transition(session, version, "IN_REVIEW", actor_id)
    session.commit()
    session.refresh(version)
    return version


def approve_version(
    session: Session, version_id: str, approver_id: str
) -> PolicyVersion:
    version = get_policy_version(session, version_id)
    _require_role(session, approver_id, "approver")
    assert_not_author(version.author_id, approver_id)
    _transition(session, version, "APPROVED", approver_id)
    version.reviewer_id = approver_id
    session.commit()
    session.refresh(version)
    return version


def reject_version(
    session: Session, version_id: str, approver_id: str, reason: str
) -> PolicyVersion:
    version = get_policy_version(session, version_id)
    _require_role(session, approver_id, "approver")
    assert_not_author(version.author_id, approver_id)
    _transition(session, version, "DRAFT", approver_id, f"Rejected: {reason}")
    version.reviewer_id = approver_id
    session.commit()
    session.refresh(version)
    return version


def complete_shadow_run(
    session: Session, version_id: str, actor_id: str
) -> ShadowRun:
    """Compatibility helper that starts and immediately completes an empty run."""
    run = start_shadow_run(session, version_id, actor_id, sample_rate=1.0)
    from backend.app.shadow.service import stop_shadow_run

    return stop_shadow_run(session, run.id, actor_id)


def start_shadow_run(
    session: Session,
    version_id: str,
    actor_id: str,
    sample_rate: float,
) -> ShadowRun:
    """Transition an approved policy into SHADOW and register its live run."""
    _require_role(session, actor_id, "policy_admin")
    version = get_policy_version(session, version_id)
    if version.state != "APPROVED":
        raise HTTPException(status_code=409, detail="Only APPROVED versions can enter shadow mode")
    if not 0 <= sample_rate <= 1:
        raise HTTPException(status_code=422, detail="sample_rate must be between 0 and 1")
    _transition(session, version, "SHADOW", actor_id)
    run = ShadowRun(
        policy_version_id=version.id,
        status="RUNNING",
        sample_rate=sample_rate,
        started_at=datetime.now(timezone.utc),
        created_by_id=actor_id,
    )
    session.add(run)
    session.commit()
    session.refresh(run)
    from backend.app.shadow.engine import get_shadow_engine

    get_shadow_engine().register_run(run, version, session.get_bind())
    return run


def _write_active_rego(version: PolicyVersion) -> None:
    from backend.app.pdp.compiler import compile_policy_yaml

    try:
        rego = compile_policy_yaml(version.content)
        target = Path(__file__).resolve().parents[3] / "policies" / "novaretail.rego"
        target.write_text(rego, encoding="utf-8")
    except (OSError, ValueError):
        # Publishing remains database-authoritative if an external bundle is unavailable.
        return


def publish_version(
    session: Session,
    version_id: str,
    actor_id: str,
    override_reason: str | None = None,
) -> PolicyVersion:
    _require_role(session, actor_id, "policy_admin")
    version = get_policy_version(session, version_id)
    if version.state not in {"APPROVED", "SHADOW"}:
        raise HTTPException(
            status_code=409,
            detail=f"Only APPROVED or SHADOW versions can be published, got {version.state}",
        )
    completed_run = session.scalar(
        select(ShadowRun.id).where(
            ShadowRun.policy_version_id == version.id,
            ShadowRun.status == "COMPLETED",
        )
    )
    override = (override_reason or "").strip()
    if completed_run is None and not override:
        raise HTTPException(
            status_code=409,
            detail="Publishing requires a completed shadow run or an explicit override reason",
        )

    try:
        if completed_run is None:
            now = datetime.now(timezone.utc)
            session.add(
                ShadowRun(
                    policy_version_id=version.id,
                    status="OVERRIDDEN",
                    sample_rate=0,
                    started_at=now,
                    completed_at=now,
                    created_by_id=actor_id,
                    override_reason=override,
                )
            )
        active_versions = session.scalars(
            select(PolicyVersion).where(
                PolicyVersion.policy_set_id == version.policy_set_id,
                PolicyVersion.state == "ACTIVE",
            )
        ).all()
        for active in active_versions:
            _transition(session, active, "ARCHIVED", actor_id, "Replaced by published version")
        session.flush()
        transition_note = (
            f"Published with shadow override: {override}"
            if completed_run is None
            else "Published after completed shadow run"
        )
        _transition(session, version, "ACTIVE", actor_id, transition_note)
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="Could not atomically publish policy version",
        ) from exc
    session.refresh(version)
    _write_active_rego(version)
    return version


def rollback_version(
    session: Session,
    source_version_id: str,
    actor_id: str,
    override_reason: str,
) -> PolicyVersion:
    _require_role(session, actor_id, "policy_admin")
    override = override_reason.strip()
    if not override:
        raise HTTPException(status_code=422, detail="Rollback override reason is required")
    source = get_policy_version(session, source_version_id)
    if source.state != "ARCHIVED":
        raise HTTPException(status_code=409, detail="Rollback source must be ARCHIVED")
    if source.reviewer_id is None or source.reviewer_id == source.author_id:
        raise HTTPException(
            status_code=409,
            detail="Rollback requires a source version with an independent approver",
        )
    reviewer = session.get(User, source.reviewer_id)
    if reviewer is None or reviewer.role != "approver" or not reviewer.is_active:
        raise HTTPException(status_code=409, detail="Source approver is unavailable")

    if source.author_id == reviewer.id:
        raise HTTPException(status_code=409, detail="Rollback source has no independent approver")
    _, errors = validate_policy_yaml(source.content)
    if errors:
        raise HTTPException(status_code=422, detail="Rollback source contains invalid policy YAML")

    versions = list(
        session.scalars(
            select(PolicyVersion.version).where(
                PolicyVersion.policy_set_id == source.policy_set_id
            )
        )
    )
    rollback = PolicyVersion(
        policy_set_id=source.policy_set_id,
        version=_next_version(versions, "patch"),
        state="DRAFT",
        content=source.content,
        checksum=hashlib.sha256(source.content.encode("utf-8")).hexdigest(),
        author_id=source.author_id,
        source_version_id=source.id,
    )
    session.add(rollback)
    session.flush()
    _history(session, rollback, None, "DRAFT", actor_id, f"Rollback of {source.version}")
    _transition(session, rollback, "IN_REVIEW", actor_id, "Rollback submitted for review")
    _transition(session, rollback, "APPROVED", reviewer.id, "Rollback approved")
    rollback.reviewer_id = reviewer.id
    _transition(
        session,
        rollback,
        "SHADOW",
        actor_id,
        f"Rollback approved using explicit shadow override: {override}",
    )
    session.add(
        ShadowRun(
            policy_version_id=rollback.id,
            status="OVERRIDDEN",
            sample_rate=0,
            override_reason=override,
            created_by_id=actor_id,
        )
    )

    active_versions = session.scalars(
        select(PolicyVersion).where(
            PolicyVersion.policy_set_id == source.policy_set_id,
            PolicyVersion.state == "ACTIVE",
        )
    ).all()
    for active in active_versions:
        _transition(session, active, "ARCHIVED", actor_id, "Replaced by rollback")
    session.flush()
    _transition(
        session,
        rollback,
        "ACTIVE",
        actor_id,
        f"Rollback published using explicit shadow override: {override}",
    )
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409,
            detail="Could not atomically publish rollback",
        ) from exc
    session.refresh(rollback)
    _write_active_rego(rollback)
    return rollback


def diff_versions(
    session: Session, left_id: str, right_id: str
) -> dict[str, object]:
    left = get_policy_version(session, left_id)
    right = get_policy_version(session, right_id)
    left_doc, left_errors = validate_policy_yaml(left.content)
    right_doc, right_errors = validate_policy_yaml(right.content)
    if left_errors or right_errors or left_doc is None or right_doc is None:
        raise HTTPException(status_code=422, detail="Cannot diff invalid policy YAML")

    left_rules = {rule.id: rule.model_dump(mode="json") for rule in left_doc.rules}
    right_rules = {rule.id: rule.model_dump(mode="json") for rule in right_doc.rules}
    added = sorted(right_rules.keys() - left_rules.keys())
    removed = sorted(left_rules.keys() - right_rules.keys())
    changed: dict[str, dict[str, dict[str, object]]] = {}
    for rule_id in sorted(left_rules.keys() & right_rules.keys()):
        fields: dict[str, dict[str, object]] = {}
        for field in sorted(left_rules[rule_id]):
            before = left_rules[rule_id][field]
            after = right_rules[rule_id][field]
            if before != after:
                fields[field] = {"before": before, "after": after}
        if fields:
            changed[rule_id] = fields

    text_diff = "\n".join(
        unified_diff(
            left.content.splitlines(),
            right.content.splitlines(),
            fromfile=f"{left.version}",
            tofile=f"{right.version}",
            lineterm="",
        )
    )
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unified_diff": text_diff,
    }
