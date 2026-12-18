"""Date-bounded compliance evidence pack assembly."""

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.decisions.repository import evidence_dict, verify_decision_chain
from backend.app.models import (
    Decision,
    ExceptionRequest,
    PolicyVersion,
    PolicyVersionHistory,
    User,
)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def compliance_pack(
    session: Session, date_from: datetime, date_to: datetime
) -> dict[str, Any]:
    start, end = _utc(date_from), _utc(date_to)
    if start > end:
        raise ValueError("date_from must not be after date_to")

    histories = session.scalars(
        select(PolicyVersionHistory)
        .where(PolicyVersionHistory.to_state.in_(("ACTIVE", "ARCHIVED")))
        .order_by(PolicyVersionHistory.changed_at, PolicyVersionHistory.id)
    ).all()
    version_periods: dict[str, dict[str, datetime | None]] = {}
    for history in histories:
        period = version_periods.setdefault(
            history.policy_version_id, {"active_from": None, "active_until": None}
        )
        if history.to_state == "ACTIVE":
            period["active_from"] = _utc(history.changed_at)
        elif history.to_state == "ARCHIVED" and period["active_from"] is not None:
            period["active_until"] = _utc(history.changed_at)

    versions = list(session.scalars(select(PolicyVersion)))
    active_versions = []
    for version in versions:
        period = version_periods.get(version.id)
        active_from = period["active_from"] if period else None
        active_until = period["active_until"] if period else None
        if active_from is None and version.state == "ACTIVE":
            active_from = _utc(version.created_at)
        if active_from is None:
            continue
        if active_from <= end and (active_until is None or active_until >= start):
            active_versions.append(
                {
                    "id": version.id,
                    "policy_set_id": version.policy_set_id,
                    "version": version.version,
                    "active_from": active_from,
                    "active_until": active_until,
                }
            )

    decision_query = (
        select(Decision)
        .where(Decision.created_at >= start, Decision.created_at <= end)
        .order_by(Decision.chain_position)
    )
    decisions = list(session.scalars(decision_query))
    totals: Counter[str] = Counter(row.effect for row in decisions)
    grants = session.execute(
        select(ExceptionRequest, User.email)
        .outerjoin(User, ExceptionRequest.approver_id == User.id)
        .where(
            ExceptionRequest.approved_at >= start,
            ExceptionRequest.approved_at <= end,
        )
        .order_by(ExceptionRequest.approved_at, ExceptionRequest.id)
    )
    exception_grants = [
        {
            "exception_id": exception.id,
            "rule_id": exception.rule_id,
            "requester_id": exception.requester_id,
            "approver_id": exception.approver_id,
            "approver_email": approver_email,
            "approved_at": exception.approved_at,
            "expires_at": exception.expires_at,
            "status": exception.status,
            "use_limit": exception.use_limit,
            "use_count": exception.use_count,
        }
        for exception, approver_email in grants
    ]

    return {
        "date_from": start,
        "date_to": end,
        "active_policy_versions": active_versions,
        "decision_totals": {
            effect: totals.get(effect, 0)
            for effect in ("ALLOW", "REDACT", "DENY", "ESCALATE")
        },
        "exceptions_granted": exception_grants,
        "chain_verification": verify_decision_chain(session),
        "decisions": [evidence_dict(row) for row in decisions],
    }


def compliance_csv_rows(pack: dict[str, Any]) -> list[dict[str, str]]:
    """Flatten heterogeneous evidence records into an exportable typed CSV."""
    records: list[dict[str, str]] = []
    for effect, count in pack["decision_totals"].items():
        records.append(
            {
                "record_type": "decision_total",
                "record_id": effect,
                "details": json.dumps({"effect": effect, "count": count}, default=str),
            }
        )
    for version in pack["active_policy_versions"]:
        records.append(
            {
                "record_type": "active_policy_version",
                "record_id": version["id"],
                "details": json.dumps(version, default=str),
            }
        )
    for exception in pack["exceptions_granted"]:
        records.append(
            {
                "record_type": "exception_grant",
                "record_id": exception["exception_id"],
                "details": json.dumps(exception, default=str),
            }
        )
    records.append(
        {
            "record_type": "chain_verification",
            "record_id": "decision-chain",
            "details": json.dumps(pack["chain_verification"], default=str),
        }
    )
    records.extend(
        {
            "record_type": "decision",
            "record_id": decision["id"],
            "details": json.dumps(decision, default=str, ensure_ascii=False),
        }
        for decision in pack["decisions"]
    )
    return records
