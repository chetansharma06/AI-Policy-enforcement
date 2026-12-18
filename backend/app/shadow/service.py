"""Shadow run lifecycle, replay ingestion, and drift-report aggregation."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.models import Decision, PolicyVersion, ShadowResult, ShadowRun, User
from backend.app.shadow.engine import get_shadow_engine

_EFFECTS = ("ALLOW", "REDACT", "DENY", "ESCALATE")


def _require_policy_admin(session: Session, actor_id: str) -> None:
    actor = session.get(User, actor_id)
    if actor is None or not actor.is_active or actor.role != "policy_admin":
        raise HTTPException(status_code=403, detail="policy_admin role is required")


def get_shadow_run(session: Session, run_id: str) -> ShadowRun:
    run = session.get(ShadowRun, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Shadow run not found")
    return run


def stop_shadow_run(session: Session, run_id: str, actor_id: str) -> ShadowRun:
    """Disable new mirrors, drain pending work, and mark the run completed."""
    _require_policy_admin(session, actor_id)
    run = get_shadow_run(session, run_id)
    if run.status == "COMPLETED":
        return run
    if run.status != "RUNNING":
        raise HTTPException(status_code=409, detail=f"Cannot stop run in state {run.status}")
    worker = get_shadow_engine()
    worker.unregister_run(run.id)
    if not worker.wait_for_run(run.id, timeout=60):
        raise HTTPException(status_code=503, detail="Shadow run is still processing queued work")
    try:
        worker.flush()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail="Shadow worker failed to persist results",
        ) from exc
    run.dropped_count = worker.unregister_run(run.id)
    run.status = "COMPLETED"
    run.completed_at = datetime.now(timezone.utc)
    session.commit()
    session.refresh(run)
    return run


def replay_window(
    session: Session,
    run_id: str,
    actor_id: str,
    date_from: datetime,
    date_to: datetime,
    limit: int,
) -> dict[str, Any]:
    """Replay stored sanitized decision contexts against the run's candidate policy."""
    _require_policy_admin(session, actor_id)
    if date_from > date_to:
        raise HTTPException(status_code=422, detail="date_from must not be after date_to")
    run = get_shadow_run(session, run_id)
    if run.status not in {"RUNNING", "COMPLETED"}:
        raise HTTPException(status_code=409, detail=f"Cannot replay run in state {run.status}")
    version = session.get(PolicyVersion, run.policy_version_id)
    if version is None:
        raise HTTPException(status_code=409, detail="Shadow candidate version is missing")

    worker = get_shadow_engine()
    worker.unregister_run(run.id)
    if not worker.wait_for_run(run.id, timeout=60):
        raise HTTPException(status_code=503, detail="Shadow run is still processing queued work")
    previous_dropped = worker.unregister_run(run.id)
    run.status = "REPLAYING"
    run.replay_start = date_from
    run.replay_end = date_to
    run.completed_at = None
    session.commit()
    worker.register_run(run, version, session.get_bind(), live_enabled=False)

    decisions = session.scalars(
        select(Decision)
        .where(Decision.created_at >= date_from, Decision.created_at <= date_to)
        .order_by(Decision.chain_position.asc())
        .limit(limit)
    ).all()
    queued = 0
    skipped = 0
    for decision in decisions:
        payload = decision.request_payload or {}
        context = payload.get("sanitized_context")
        if not isinstance(context, dict) or not decision.request_hash:
            skipped += 1
            continue
        accepted = worker.enqueue_replay_decision(
            run_id=run.id,
            version=version,
            engine=session.get_bind(),
            decision_id=decision.id,
            active_effect=decision.effect,
            active_reason=decision.reason,
            active_rule_ids=decision.matched_rule_ids or [],
            context=context,
            request_hash=decision.request_hash,
            content_hash=decision.content_hash,
        )
        queued += int(accepted)
    dropped = len(decisions) - skipped - queued

    if not worker.wait_for_run(run.id, timeout=120):
        raise HTTPException(status_code=503, detail="Shadow replay is still processing")
    try:
        worker.flush()
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail="Shadow worker failed to persist replay",
        ) from exc
    run = get_shadow_run(session, run.id)
    run.status = "COMPLETED"
    run.completed_at = datetime.now(timezone.utc)
    run.dropped_count += worker.unregister_run(run.id) - previous_dropped
    session.commit()
    return {
        "run_id": run.id,
        "queued": queued,
        "dropped": dropped,
        "skipped_without_sanitized_context": skipped,
    }


def shadow_report(session: Session, run_id: str) -> dict[str, Any]:
    """Aggregate drift, transitions, affected populations, and publication guidance."""
    worker = get_shadow_engine()
    worker.flush()
    run = get_shadow_run(session, run_id)
    results = session.scalars(
        select(ShadowResult)
        .where(ShadowResult.shadow_run_id == run.id)
        .order_by(ShadowResult.created_at, ShadowResult.id)
    ).all()
    matrix = {
        active: {candidate: 0 for candidate in _EFFECTS}
        for active in _EFFECTS
    }
    drift_rules: Counter[str] = Counter()
    affected_users: Counter[str] = Counter()
    affected_departments: Counter[str] = Counter()
    samples: dict[str, list[str]] = defaultdict(list)
    critical_allow_to_deny = False
    drift_total = 0
    for result in results:
        active = result.baseline_effect
        candidate = result.candidate_effect
        if active in matrix and candidate in matrix[active]:
            matrix[active][candidate] += 1
        transition = f"{active}->{candidate}"
        if len(samples[transition]) < 5 and result.decision_id:
            samples[transition].append(result.decision_id)
        if not result.differs:
            continue
        drift_total += 1
        for rule_id in set(result.active_rule_ids + result.candidate_rule_ids):
            drift_rules[rule_id] += 1
        context = result.details.get("context", {})
        user_id = context.get("user_id")
        department = context.get("department")
        role = context.get("role")
        if user_id:
            affected_users[str(user_id)] += 1
        if department:
            affected_departments[str(department)] += 1
        if active == "ALLOW" and candidate == "DENY" and role in get_settings().critical_roles:
            critical_allow_to_deny = True

    total = len(results)
    drift_rate = drift_total / total if total else 0.0
    safe = (
        total > 0
        and drift_rate < get_settings().shadow_drift_threshold
        and not critical_allow_to_deny
    )
    return {
        "run_id": run.id,
        "policy_version_id": run.policy_version_id,
        "status": run.status,
        "total_mirrored": total,
        "total_drift": drift_total,
        "drift_rate": drift_rate,
        "transition_matrix": matrix,
        "top_rules_causing_drift": [
            {"rule_id": rule_id, "count": count}
            for rule_id, count in drift_rules.most_common(10)
        ],
        "affected_users": [
            {"user_id": user_id, "count": count}
            for user_id, count in affected_users.most_common(20)
        ],
        "affected_departments": [
            {"department": department, "count": count}
            for department, count in affected_departments.most_common(20)
        ],
        "sample_decisions_per_transition": dict(samples),
        "dropped_count": (
            run.dropped_count + worker.dropped_for_run(run.id)
            if run.status in {"RUNNING", "REPLAYING"}
            else run.dropped_count
        ),
        "enqueue_max_latency_ms": worker.max_enqueue_ms,
        "recommendation": "safe to publish" if safe else "review required",
    }
