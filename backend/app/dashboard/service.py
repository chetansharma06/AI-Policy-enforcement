"""Operational dashboard aggregates over auditable platform records."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from math import ceil
from typing import Any

from sqlalchemy import Integer, func, select
from sqlalchemy.orm import Session

from backend.app.models import (
    Decision,
    Escalation,
    ExceptionRequest,
    PolicyVersion,
    ShadowResult,
    ShadowRun,
    User,
)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, ceil(len(ordered) * percentile) - 1))
    return round(ordered[index], 3)


def dashboard_summary(
    session: Session,
    date_from: datetime | None,
    date_to: datetime | None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    if date_from is None and date_to is None:
        start, end = now - timedelta(hours=24), now
    elif date_from is None or date_to is None:
        raise ValueError("date_from and date_to must be supplied together")
    else:
        start, end = _utc(date_from), _utc(date_to)
    if start > end:
        raise ValueError("date_from must not be after date_to")

    date_filter = (Decision.created_at >= start, Decision.created_at <= end)
    effect_counts = {
        effect: 0 for effect in ("ALLOW", "REDACT", "DENY", "ESCALATE")
    }
    effect_counts.update({
        effect: count
        for effect, count in session.execute(
            select(Decision.effect, func.count())
            .where(*date_filter)
            .group_by(Decision.effect)
        )
    })

    rule_counts: Counter[str] = Counter()
    for (rule_ids,) in session.execute(
        select(Decision.matched_rule_ids).where(*date_filter)
    ):
        rule_counts.update(rule_ids or [])

    denial_rows = session.execute(
        select(Decision.user_id, User.email, func.count())
        .outerjoin(User, Decision.user_id == User.id)
        .where(*date_filter, Decision.effect == "DENY")
        .group_by(Decision.user_id, User.email)
        .order_by(func.count().desc())
        .limit(10)
    )
    top_users_by_denials = [
        {"user_id": user_id, "email": email, "denials": count}
        for user_id, email, count in denial_rows
    ]

    active_exceptions = list(
        session.scalars(
            select(ExceptionRequest).where(ExceptionRequest.status == "APPROVED")
        )
    )
    active_exceptions = [
        item
        for item in active_exceptions
        if _utc(item.starts_at or item.created_at) <= now
        and _utc(item.expires_at) > now
        and (item.use_limit is None or item.use_count < item.use_limit)
    ]
    soonest_exception = min(
        active_exceptions,
        key=lambda item: _utc(item.expires_at),
        default=None,
    )

    active_version = session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.state == "ACTIVE")
        .order_by(PolicyVersion.updated_at.desc(), PolicyVersion.created_at.desc())
        .limit(1)
    )
    running_shadow = session.scalar(
        select(ShadowRun)
        .where(ShadowRun.status == "RUNNING")
        .order_by(ShadowRun.started_at.desc(), ShadowRun.created_at.desc())
        .limit(1)
    )
    shadow_summary = None
    if running_shadow is not None:
        mirrored, drift = session.execute(
            select(
                func.count(ShadowResult.id),
                func.coalesce(func.sum(ShadowResult.differs.cast(Integer)), 0),
            ).where(ShadowResult.shadow_run_id == running_shadow.id)
        ).one()
        shadow_summary = {
            "id": running_shadow.id,
            "policy_version_id": running_shadow.policy_version_id,
            "mirrored": mirrored,
            "drift_rate": drift / mirrored if mirrored else 0.0,
        }

    latencies = list(
        session.scalars(
            select(Decision.latency_ms).where(*date_filter)
        )
    )
    pending_escalations = session.scalar(
        select(func.count()).select_from(Escalation).where(
            Escalation.status == "PENDING"
        )
    ) or 0

    return {
        "date_from": start,
        "date_to": end,
        "decisions_per_effect": effect_counts,
        "top_triggered_rules": [
            {"rule_id": rule_id, "count": count}
            for rule_id, count in rule_counts.most_common(10)
        ],
        "top_users_by_denials": top_users_by_denials,
        "active_exceptions": len(active_exceptions),
        "soonest_exception_expiry": (
            _utc(soonest_exception.expires_at) if soonest_exception else None
        ),
        "active_policy_version": (
            {
                "id": active_version.id,
                "version": active_version.version,
                "policy_set_id": active_version.policy_set_id,
            }
            if active_version
            else None
        ),
        "running_shadow_run": shadow_summary,
        "escalations_awaiting_action": pending_escalations,
        "decision_latency_ms": {
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
        },
    }
