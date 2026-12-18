"""Canonical decision-row serialization and hash-chain verification helpers."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from backend.app.models import Decision

GENESIS_HASH = "0" * 64


def _canonical_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def canonical_decision_fields(row: Decision | dict[str, Any]) -> dict[str, Any]:
    """Return all immutable decision fields except the row's own hash."""
    get = row.get if isinstance(row, dict) else lambda key: getattr(row, key)
    created_at = get("created_at")
    return {
        "id": get("id"),
        "chain_position": get("chain_position"),
        "request_id": get("request_id"),
        "user_id": get("user_id"),
        "policy_version_id": get("policy_version_id"),
        "exception_id": get("exception_id"),
        "exception_approver_id": get("exception_approver_id"),
        "action": get("action"),
        "effect": get("effect"),
        "role": get("role"),
        "department": get("department"),
        "model": get("model"),
        "tool": get("tool"),
        "reason": get("reason"),
        "matched_rule_ids": get("matched_rule_ids") or [],
        "request_payload": get("request_payload") or {},
        "content_hash": get("content_hash") or "",
        "request_hash": get("request_hash") or "",
        "redacted_preview": get("redacted_preview") or "",
        "latency_ms": float(get("latency_ms") or 0.0),
        "prev_hash": get("prev_hash") or "",
        "created_at": _canonical_datetime(created_at),
    }


def canonical_json(row: Decision | dict[str, Any]) -> str:
    """Serialize a decision consistently across processes and database reloads."""
    return json.dumps(
        canonical_decision_fields(row),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def content_digest(content: str) -> str:
    """Hash request content without persisting its original value."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def request_digest(request_data: dict[str, Any]) -> str:
    """Hash a JSON-mode request mapping using canonical JSON."""
    encoded = json.dumps(
        request_data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def request_fingerprint(request_data: dict[str, Any]) -> str:
    """Hash request semantics while excluding transport-generated request IDs."""
    stable_request = dict(request_data)
    stable_request.pop("request_id", None)
    return request_digest(stable_request)


def compute_row_hash(row: Decision | dict[str, Any], prev_hash: str) -> str:
    """Hash the predecessor digest followed by canonical JSON for the current row."""
    return hashlib.sha256(
        (prev_hash + canonical_json(row)).encode("utf-8")
    ).hexdigest()
