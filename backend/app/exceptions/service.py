"""Exception lifecycle, matching, escalation resolution, and notifications."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session

from backend.app.clock import now as app_now
from backend.app.config import get_settings
from backend.app.models import (
    Escalation,
    ExceptionEvent,
    ExceptionRequest,
    Notification,
    PolicyVersion,
    User,
)
from backend.app.policies.schema import (
    PolicyDocument,
    PolicyEffect,
    PolicyRule,
    parse_policy_yaml,
)
from backend.app.schemas import DecisionEffect, DecisionRequest

_PRECEDENCE = {
    DecisionEffect.DENY: 4,
    DecisionEffect.ESCALATE: 3,
    DecisionEffect.REDACT: 2,
    DecisionEffect.ALLOW: 1,
}


@dataclass(frozen=True)
class AppliedException:
    exception_id: str
    approver_id: str | None
    effect: DecisionEffect
    reason: str


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _require_approver(session: Session, actor_id: str) -> User:
    actor = session.get(User, actor_id)
    if actor is None or not actor.is_active or actor.role != "approver":
        raise HTTPException(status_code=403, detail="approver role is required")
    return actor


def _active_policy(session: Session) -> PolicyVersion:
    version = session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.state == "ACTIVE")
        .order_by(PolicyVersion.updated_at.desc(), PolicyVersion.created_at.desc())
        .limit(1)
    )
    if version is None:
        raise HTTPException(status_code=409, detail="No active policy is available")
    return version


def _matching_rule_scope(
    rule: PolicyRule, user: User, action: str, model: str | None, tool: str | None
) -> bool:
    conditions = rule.match
    if conditions.roles is not None and user.role not in {
        role.value for role in conditions.roles
    }:
        return False
    if conditions.departments is not None and user.department not in conditions.departments:
        return False
    if conditions.actions is not None and action not in {
        item.value for item in conditions.actions
    }:
        return False
    if conditions.models is not None and model not in conditions.models:
        return False
    if conditions.tools is not None and tool not in conditions.tools:
        return False
    return True


def _approver_ids(session: Session) -> list[str]:
    return list(
        session.scalars(
            select(User.id).where(User.role == "approver", User.is_active.is_(True))
        )
    )


def _add_event(
    session: Session,
    exception: ExceptionRequest,
    event_type: str,
    actor_id: str | None,
    note: str | None,
    recipients: list[str],
) -> ExceptionEvent:
    event = ExceptionEvent(
        exception_id=exception.id,
        event_type=event_type,
        actor_id=actor_id,
        note=note,
        payload={
            "rule_id": exception.rule_id,
            "action": exception.action,
            "status": exception.status,
            "expires_at": _utc(exception.expires_at).isoformat(),
        },
    )
    session.add(event)
    session.flush()
    for recipient_id in set(recipients):
        session.add(Notification(user_id=recipient_id, event_id=event.id))
    return event


def create_exception_request(
    session: Session,
    requester: User,
    *,
    rule_id: str,
    action: str,
    model: str | None,
    tool: str | None,
    justification: str,
    requested_duration_hours: int,
    starts_at: datetime | None,
) -> ExceptionRequest:
    """Create a pending, user/rule/action-scoped request after validating the policy."""
    settings = get_settings()
    if requested_duration_hours > settings.exception_max_duration_hours:
        raise HTTPException(
            status_code=422,
            detail=(
                "Requested duration exceeds the configured maximum of "
                f"{settings.exception_max_duration_hours} hours"
            ),
        )
    now = app_now()
    start = _utc(starts_at) if starts_at is not None else now
    if start < now:
        raise HTTPException(status_code=422, detail="starts_at cannot be in the past")
    policy = parse_policy_yaml(_active_policy(session).content)
    rule = next((item for item in policy.rules if item.id == rule_id), None)
    if rule is None:
        raise HTTPException(status_code=422, detail="rule_id is not in the active policy")
    if rule.effect not in {PolicyEffect.DENY, PolicyEffect.ESCALATE}:
        raise HTTPException(
            status_code=422,
            detail="Exceptions can only be requested for DENY or ESCALATE rules",
        )
    if not rule.exceptions_allowed:
        raise HTTPException(
            status_code=422,
            detail="This policy rule does not allow exceptions",
        )
    if not _matching_rule_scope(rule, requester, action, model, tool):
        raise HTTPException(
            status_code=422,
            detail="The requested scope does not match the active policy rule",
        )

    requested_end = start + timedelta(hours=requested_duration_hours)
    exception = ExceptionRequest(
        requester_id=requester.id,
        reason=justification,
        scope={"requested_duration_hours": requested_duration_hours},
        rule_id=rule_id,
        action=action,
        model=model,
        tool=tool,
        starts_at=start,
        status="PENDING",
        expires_at=requested_end,
        requested_ends_at=requested_end,
        use_count=0,
    )
    session.add(exception)
    session.flush()
    _add_event(
        session,
        exception,
        "REQUESTED",
        requester.id,
        justification,
        _approver_ids(session),
    )
    session.commit()
    session.refresh(exception)
    return exception


def list_exceptions(
    session: Session,
    actor: User,
    *,
    status: str | None,
    limit: int,
    offset: int,
) -> tuple[list[ExceptionRequest], int]:
    expire_due(session)
    query = select(ExceptionRequest)
    if actor.role != "approver":
        query = query.where(ExceptionRequest.requester_id == actor.id)
    if status is not None:
        query = query.where(ExceptionRequest.status == status.upper())
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = list(
        session.scalars(
            query.order_by(ExceptionRequest.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    return items, total


def get_exception(session: Session, exception_id: str) -> ExceptionRequest:
    exception = session.get(ExceptionRequest, exception_id)
    if exception is None:
        raise HTTPException(status_code=404, detail="Exception request not found")
    return exception


def approve_exception(
    session: Session,
    exception_id: str,
    approver_id: str,
    *,
    ends_at: datetime | None,
    note: str | None,
) -> ExceptionRequest:
    approver = _require_approver(session, approver_id)
    exception = get_exception(session, exception_id)
    if exception.status != "PENDING":
        raise HTTPException(status_code=409, detail="Only pending requests can be approved")
    if exception.requester_id == approver_id:
        raise HTTPException(status_code=403, detail="Requesters cannot approve their own request")

    now = app_now()
    start = _utc(exception.starts_at or exception.created_at)
    requested_end = _utc(exception.requested_ends_at or exception.expires_at)
    approved_end = _utc(ends_at) if ends_at is not None else requested_end
    if approved_end > requested_end:
        raise HTTPException(
            status_code=422,
            detail="Approval may shorten but cannot extend the requested window",
        )
    if approved_end <= start:
        raise HTTPException(status_code=422, detail="ends_at must be after starts_at")
    if approved_end <= now:
        expire_due(session, now=now)
        raise HTTPException(status_code=409, detail="The requested exception window has expired")

    result = session.execute(
        update(ExceptionRequest)
        .where(
            ExceptionRequest.id == exception.id,
            ExceptionRequest.status == "PENDING",
        )
        .values(
            status="APPROVED",
            approver_id=approver.id,
            approved_at=now,
            decided_at=now,
            starts_at=start,
            expires_at=approved_end,
            approval_note=note,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail="Exception request was already resolved")
    session.refresh(exception)
    _add_event(
        session,
        exception,
        "APPROVED",
        approver.id,
        note,
        [exception.requester_id],
    )
    session.commit()
    session.refresh(exception)
    return exception


def reject_exception(
    session: Session, exception_id: str, approver_id: str, note: str
) -> ExceptionRequest:
    approver = _require_approver(session, approver_id)
    now = app_now()
    expire_due(session, now=now)
    exception = get_exception(session, exception_id)
    if exception.status != "PENDING":
        raise HTTPException(status_code=409, detail="Only pending requests can be rejected")
    if exception.requester_id == approver_id:
        raise HTTPException(status_code=403, detail="Requesters cannot reject their own request")
    result = session.execute(
        update(ExceptionRequest)
        .where(
            ExceptionRequest.id == exception.id,
            ExceptionRequest.status == "PENDING",
        )
        .values(
            status="REJECTED",
            approver_id=approver.id,
            rejected_at=now,
            decided_at=now,
            rejection_note=note,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail="Exception request was already resolved")
    session.refresh(exception)
    _add_event(
        session,
        exception,
        "REJECTED",
        approver.id,
        note,
        [exception.requester_id],
    )
    session.commit()
    session.refresh(exception)
    return exception


def revoke_exception(
    session: Session, exception_id: str, approver_id: str, reason: str
) -> ExceptionRequest:
    approver = _require_approver(session, approver_id)
    now = app_now()
    expire_due(session, now=now)
    exception = get_exception(session, exception_id)
    if exception.status != "APPROVED":
        raise HTTPException(status_code=409, detail="Only approved exceptions can be revoked")
    result = session.execute(
        update(ExceptionRequest)
        .where(
            ExceptionRequest.id == exception.id,
            ExceptionRequest.status == "APPROVED",
        )
        .values(
            status="REVOKED",
            revoked_at=now,
            decided_at=now,
            revocation_note=reason,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise HTTPException(status_code=409, detail="Exception is no longer active")
    session.refresh(exception)
    _add_event(
        session,
        exception,
        "REVOKED",
        approver.id,
        reason,
        [exception.requester_id],
    )
    session.commit()
    session.refresh(exception)
    return exception


def expire_due(session: Session, *, now: datetime | None = None) -> int:
    """Persist expiry transitions for pending and approved requests that have ended."""
    current = _utc(now or app_now())
    expired = list(
        session.scalars(
            select(ExceptionRequest).where(
                ExceptionRequest.status.in_(("PENDING", "APPROVED")),
                ExceptionRequest.expires_at <= current,
            )
        )
    )
    changed = 0
    for exception in expired:
        result = session.execute(
            update(ExceptionRequest)
            .where(
                ExceptionRequest.id == exception.id,
                ExceptionRequest.status.in_(("PENDING", "APPROVED")),
                ExceptionRequest.expires_at <= current,
            )
            .values(
                status="EXPIRED",
                expired_at=current,
                decided_at=func.coalesce(ExceptionRequest.decided_at, current),
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount != 1:
            continue
        session.refresh(exception)
        recipients = [exception.requester_id]
        if exception.approver_id:
            recipients.append(exception.approver_id)
        _add_event(
            session,
            exception,
            "EXPIRED",
            None,
            "The requested exception window ended.",
            recipients,
        )
        changed += 1
    if changed:
        session.commit()
    return changed


def notify_expiring_soon(session: Session, *, now: datetime | None = None) -> int:
    current = _utc(now or app_now())
    cutoff = current + timedelta(hours=get_settings().exception_expiring_soon_hours)
    candidates = session.scalars(
        select(ExceptionRequest).where(
            ExceptionRequest.status == "APPROVED",
            ExceptionRequest.starts_at <= current,
            ExceptionRequest.expires_at > current,
            ExceptionRequest.expires_at <= cutoff,
        )
    )
    count = 0
    for exception in candidates:
        already_notified = session.scalar(
            select(ExceptionEvent.id).where(
                ExceptionEvent.exception_id == exception.id,
                ExceptionEvent.event_type == "EXPIRING_24H",
            )
        )
        if already_notified:
            continue
        recipients = [exception.requester_id]
        if exception.approver_id:
            recipients.append(exception.approver_id)
        _add_event(
            session,
            exception,
            "EXPIRING_24H",
            None,
            (
                "This approved exception expires within "
                f"{get_settings().exception_expiring_soon_hours} hours."
            ),
            recipients,
        )
        count += 1
    if count:
        session.commit()
    return count


def run_maintenance(session_factory: Callable[[], Session]) -> None:
    with session_factory() as session:
        expire_due(session)
        notify_expiring_soon(session)


def _winning_rule(
    policy: PolicyDocument, matched_rule_ids: list[str], effect: DecisionEffect
) -> PolicyRule | None:
    matched = [rule for rule in policy.rules if rule.id in set(matched_rule_ids)]
    matched.sort(
        key=lambda rule: (
            -_PRECEDENCE[DecisionEffect(rule.effect.value)],
            -rule.priority,
            rule.id,
        )
    )
    if not matched or matched[0].effect.value != effect.value:
        return None
    return matched[0]


def decisive_rule(
    policy: PolicyDocument,
    matched_rule_ids: list[str],
    effect: DecisionEffect,
) -> PolicyRule | None:
    """Return the rule whose effect wins under the evaluator precedence contract."""
    return _winning_rule(policy, matched_rule_ids, effect)


def _consume_exception(
    session: Session, exception: ExceptionRequest, now: datetime
) -> bool:
    next_status = case(
        (
            ExceptionRequest.use_limit.is_not(None)
            & (ExceptionRequest.use_count + 1 >= ExceptionRequest.use_limit),
            "CONSUMED",
        ),
        else_="APPROVED",
    )
    result = session.execute(
        update(ExceptionRequest)
        .where(
            ExceptionRequest.id == exception.id,
            ExceptionRequest.status == "APPROVED",
            ExceptionRequest.starts_at <= now,
            ExceptionRequest.expires_at > now,
            or_(
                ExceptionRequest.use_limit.is_(None),
                ExceptionRequest.use_count < ExceptionRequest.use_limit,
            ),
        )
        .values(
            use_count=ExceptionRequest.use_count + 1,
            last_used_at=now,
            status=next_status,
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        session.expire(exception)
        return False
    session.refresh(exception)
    if exception.status == "CONSUMED":
        _add_event(
            session,
            exception,
            "CONSUMED",
            None,
            "The one-time escalation approval was used.",
            [exception.requester_id],
        )
    return True


def apply_matching_exception(
    session: Session,
    user: User,
    request: DecisionRequest,
    policy: PolicyDocument,
    effect: DecisionEffect,
    reason: str,
    matched_rule_ids: list[str],
    request_hash: str,
    *,
    now: datetime | None = None,
) -> AppliedException | None:
    """Apply one matching exception without bypassing any remaining restrictive rule."""
    if effect not in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
        return None
    current = _utc(now or app_now())
    expire_due(session, now=current)
    rule = _winning_rule(policy, matched_rule_ids, effect)
    if (
        rule is None
        and not matched_rule_ids
        and policy.default_effect.value == effect.value
    ):
        rule = PolicyRule(
            id="__default__",
            description="Configured default policy effect.",
            priority=0,
            effect=effect,
            reason=reason,
        )
    if rule is None or not rule.exceptions_allowed:
        return None

    candidates = list(
        session.scalars(
            select(ExceptionRequest).where(
                ExceptionRequest.requester_id == user.id,
                ExceptionRequest.rule_id == rule.id,
                ExceptionRequest.action == request.action.value,
                ExceptionRequest.status == "APPROVED",
            )
        )
    )
    candidates = [
        item
        for item in candidates
        if _utc(item.starts_at or item.created_at) <= current
        and _utc(item.expires_at) > current
        and (item.model is None or item.model == request.model)
        and (item.tool is None or item.tool == request.tool)
        and (item.request_hash is None or item.request_hash == request_hash)
        and (item.use_limit is None or item.use_count < item.use_limit)
    ]
    candidates.sort(
        key=lambda item: (
            item.model is not None,
            item.tool is not None,
            _utc(item.approved_at or item.created_at),
        ),
        reverse=True,
    )
    if not candidates:
        return None

    override_effect = DecisionEffect(rule.override_effect or "ALLOW")
    other_rules = [
        item for item in policy.rules
        if item.id in set(matched_rule_ids) and item.id != rule.id
    ]
    other_rules.sort(
        key=lambda item: (
            -_PRECEDENCE[DecisionEffect(item.effect.value)],
            -item.priority,
            item.id,
        )
    )
    remaining_effect = (
        DecisionEffect(other_rules[0].effect.value)
        if other_rules
        else DecisionEffect.ALLOW
    )
    final_effect = max(
        (override_effect, remaining_effect),
        key=lambda item: _PRECEDENCE[item],
    )
    if final_effect == effect:
        return None

    requester_fingerprint = request_hash
    selected: ExceptionRequest | None = None
    for candidate in candidates:
        if candidate.request_hash is not None and candidate.request_hash != requester_fingerprint:
            continue
        if _consume_exception(session, candidate, current):
            selected = candidate
            break
    if selected is None:
        return None
    approver = session.get(User, selected.approver_id) if selected.approver_id else None
    approver_email = approver.email if approver is not None else "an authorized approver"
    until = _utc(selected.expires_at).date().isoformat()
    if final_effect == DecisionEffect.ALLOW:
        message = (
            f"Allowed by exception #{selected.id[:8]} approved by {approver_email} "
            f"until {until}."
        )
    elif final_effect == DecisionEffect.REDACT:
        message = (
            f"Exception #{selected.id[:8]} approved by {approver_email} permits "
            f"redaction-only access until {until}."
        )
    else:
        message = (
            f"Exception #{selected.id[:8]} was applied, but another matching rule "
            f"still requires {final_effect.value}: {reason}"
        )
    applied = AppliedException(
        exception_id=selected.id,
        approver_id=selected.approver_id,
        effect=final_effect,
        reason=message,
    )
    session.commit()
    return applied


def create_escalation(
    session: Session,
    *,
    decision_id: str,
    requester: User,
    policy_version_id: str | None,
    rule_id: str | None,
    request: DecisionRequest,
    request_hash: str,
    content_hash: str,
    sanitized_context: dict[str, Any],
) -> Escalation:
    escalation = Escalation(
        decision_id=decision_id,
        requester_id=requester.id,
        policy_version_id=policy_version_id,
        rule_id=rule_id,
        action=request.action.value,
        model=request.model,
        tool=request.tool,
        request_hash=request_hash,
        content_hash=content_hash,
        sanitized_context=sanitized_context,
        status="PENDING",
    )
    session.add(escalation)
    session.commit()
    session.refresh(escalation)
    return escalation


def list_escalations(
    session: Session, *, status: str = "PENDING", limit: int = 100
) -> tuple[list[Escalation], int]:
    query = select(Escalation).where(Escalation.status == status.upper())
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = list(
        session.scalars(query.order_by(Escalation.created_at).limit(limit))
    )
    return items, total


def get_escalation(session: Session, escalation_id: str) -> Escalation:
    escalation = session.get(Escalation, escalation_id)
    if escalation is None:
        raise HTTPException(status_code=404, detail="Escalation not found")
    return escalation


def can_view_escalation(escalation: Escalation, actor: User) -> bool:
    return actor.role == "approver" or escalation.requester_id == actor.id


def resolve_escalation(
    session: Session,
    escalation_id: str,
    approver_id: str,
    *,
    action: str,
    note: str | None,
) -> Escalation:
    approver = _require_approver(session, approver_id)
    escalation = get_escalation(session, escalation_id)
    if escalation.status != "PENDING":
        raise HTTPException(status_code=409, detail="Escalation is already resolved")
    if escalation.requester_id == approver_id:
        raise HTTPException(
            status_code=403,
            detail="Requesters cannot resolve their own escalation",
        )

    now = app_now()
    claimed = session.execute(
        update(Escalation)
        .where(
            Escalation.id == escalation.id,
            Escalation.status == "PENDING",
        )
        .values(
            status="RESOLVING",
            resolved_by_id=approver.id,
            resolution_note=note,
            resolved_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    if claimed.rowcount != 1:
        raise HTTPException(status_code=409, detail="Escalation is already resolved")
    session.refresh(escalation)

    if action == "approve_once":
        if escalation.policy_version_id is None:
            raise HTTPException(
                status_code=409,
                detail="Escalation policy version is missing",
            )
        version = session.get(PolicyVersion, escalation.policy_version_id)
        if version is None:
            raise HTTPException(status_code=409, detail="Escalation policy version is missing")
        policy = parse_policy_yaml(version.content)
        if escalation.rule_id is None:
            if policy.default_effect.value != "ESCALATE":
                raise HTTPException(
                    status_code=409,
                    detail="Default policy escalations cannot be overridden",
                )
            rule_id = "__default__"
            exceptions_allowed = True
        else:
            rule = next(
                (item for item in policy.rules if item.id == escalation.rule_id),
                None,
            )
            rule_id = escalation.rule_id
            exceptions_allowed = rule is not None and rule.exceptions_allowed
        if not exceptions_allowed:
            raise HTTPException(status_code=409, detail="This rule does not allow overrides")
        expires = now + timedelta(
            minutes=get_settings().escalation_exception_duration_minutes
        )
        exception = ExceptionRequest(
            requester_id=escalation.requester_id,
            approver_id=approver.id,
            reason=f"One-time approval of escalation {escalation.id}",
            scope={"escalation_id": escalation.id},
            rule_id=rule_id,
            action=escalation.action,
            model=escalation.model,
            tool=escalation.tool,
            starts_at=now,
            status="APPROVED",
            expires_at=expires,
            requested_ends_at=expires,
            approved_at=now,
            decided_at=now,
            approval_note=note,
            use_limit=1,
            use_count=0,
            request_hash=escalation.request_hash,
            escalation_id=escalation.id,
        )
        session.add(exception)
        session.flush()
        _add_event(
            session,
            exception,
            "REQUESTED",
            escalation.requester_id,
            "Requested through escalation resolution.",
            [],
        )
        _add_event(
            session,
            exception,
            "APPROVED",
            approver.id,
            note or "Approved once for replay of the escalated request.",
            [escalation.requester_id],
        )
        escalation.exception_id = exception.id
        escalation.status = "APPROVED_ONCE"
    else:
        escalation.status = "DENIED"
    session.commit()
    session.refresh(escalation)
    return escalation


def list_notifications(
    session: Session, user_id: str, *, unread_only: bool, limit: int
) -> tuple[list[tuple[Notification, ExceptionEvent]], int]:
    query = (
        select(Notification, ExceptionEvent)
        .join(ExceptionEvent, Notification.event_id == ExceptionEvent.id)
        .where(Notification.user_id == user_id)
    )
    if unread_only:
        query = query.where(Notification.read_at.is_(None))
    total = session.scalar(
        select(func.count()).select_from(query.subquery())
    ) or 0
    rows = list(
        session.execute(
            query.order_by(Notification.created_at.desc()).limit(limit)
        )
    )
    return rows, total


def mark_notification_read(
    session: Session, notification_id: str, user_id: str
) -> Notification:
    notification = session.get(Notification, notification_id)
    if notification is None or notification.user_id != user_id:
        raise HTTPException(status_code=404, detail="Notification not found")
    notification.read_at = app_now()
    session.commit()
    session.refresh(notification)
    return notification


def list_exception_events(
    session: Session, exception_id: str, actor: User
) -> list[ExceptionEvent]:
    exception = get_exception(session, exception_id)
    if actor.role != "approver" and exception.requester_id != actor.id:
        raise HTTPException(status_code=403, detail="Cannot view this exception history")
    return list(
        session.scalars(
            select(ExceptionEvent)
            .where(ExceptionEvent.exception_id == exception.id)
            .order_by(ExceptionEvent.created_at, ExceptionEvent.id)
        )
    )
