"""PDP orchestration: detectors, active policy, evaluator, and decision audit."""

import time
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

import httpx
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.decisions.chain import (
    content_digest,
    request_digest,
    request_fingerprint,
)
from backend.app.decisions.service import DecisionWriter, get_decision_writer
from backend.app.detectors.pipeline import DetectorPipeline, redact, redact_json
from backend.app.exceptions.service import (
    apply_matching_exception,
    create_escalation,
    decisive_rule,
)
from backend.app.models import PolicyVersion, User
from backend.app.pdp.evaluator import EvaluatorFactory
from backend.app.policies.schema import DataClass, PolicyDocument, parse_policy_yaml
from backend.app.schemas import (
    DecisionEffect,
    DecisionRequest,
    DecisionResponse,
    RequestAction,
)


def _failure_effect() -> tuple[DecisionEffect, str]:
    settings = get_settings()
    if settings.fail_mode == "open":
        return (
            DecisionEffect.ALLOW,
            "Policy evaluation was unavailable; the request was allowed by fail-open mode.",
        )
    return (
        DecisionEffect.DENY,
        "Policy evaluation was unavailable; the request was denied by fail-closed mode.",
    )


def _request_data_classes(metadata: dict[str, Any]) -> set[DataClass]:
    values = metadata.get("data_classes", [])
    if not isinstance(values, list):
        raise HTTPException(
            status_code=422,
            detail="metadata.data_classes must be a list of supported data classes",
        )
    try:
        return {DataClass(value) for value in values}
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail="metadata.data_classes contains an unsupported data class",
        ) from exc


def _normalized_input(
    request: DecisionRequest,
    data_classes: set[DataClass],
    injection_detected: bool,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "request_id": request.request_id or str(uuid4()),
        "user_id": request.user_id,
        "role": request.role.value,
        "department": request.department,
        "action": request.action.value,
        "model": request.model,
        "tool": request.tool,
        "data_classes": sorted(item.value for item in data_classes),
        "injection_detected": injection_detected,
        "time": now.strftime("%H:%M"),
        "weekday": now.weekday(),
    }


async def decide(
    session: Session,
    request: DecisionRequest,
    user: User,
    detectors: DetectorPipeline,
    evaluators: EvaluatorFactory,
    decision_writer: DecisionWriter | None = None,
) -> DecisionResponse:
    """Evaluate one authenticated request, apply fail mode, and persist the outcome."""
    started = time.perf_counter()
    if request.user_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="Request user_id must match the authenticated user",
        )
    if request.role.value != user.role or request.department != user.department:
        raise HTTPException(
            status_code=403,
            detail="Request role and department must match the authenticated user",
        )

    detector_result = await detectors.analyze(request.content)
    data_classes = detector_result.data_classes | _request_data_classes(request.metadata)
    normalized = _normalized_input(
        request,
        data_classes,
        detector_result.injection_detected,
    )
    request_id = normalized["request_id"]
    original_request = request.model_dump(mode="json")
    original_request["request_id"] = request_id
    content_hash = content_digest(request.content)
    request_hash = request_digest(original_request)
    request_fingerprint_value = request_fingerprint(original_request)

    active_version = session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.state == "ACTIVE")
        .order_by(PolicyVersion.updated_at.desc(), PolicyVersion.created_at.desc())
        .limit(1)
    )
    effect: DecisionEffect
    reason: str
    matched_rule_ids: list[str] = []
    evaluator_name = "none"
    evaluator_error: str | None = None
    failure_mode_applied = False
    exception_id: str | None = None
    exception_approver_id: str | None = None
    escalation_id: str | None = None
    policy_document: PolicyDocument | None = None

    if detector_result.errors:
        effect, reason = _failure_effect()
        evaluator_error = "; ".join(detector_result.errors)
        evaluator_name = "detector-error"
        failure_mode_applied = True
    elif active_version is None:
        effect, reason = _failure_effect()
        evaluator_error = "No active policy version is available."
        evaluator_name = "fail-mode"
        failure_mode_applied = True
    else:
        evaluator, fallback_reason = await evaluators.get_evaluator()
        try:
            decision = await evaluator.evaluate(normalized, active_version)
            effect = decision.effect
            reason = decision.reason
            matched_rule_ids = decision.matched_rule_ids
            evaluator_name = (
                "python-fallback" if fallback_reason else evaluator.name
            )
            evaluator_error = fallback_reason
            if effect in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
                policy_document = parse_policy_yaml(active_version.content)
                applied_exception = apply_matching_exception(
                    session,
                    user,
                    request,
                    policy_document,
                    effect,
                    reason,
                    matched_rule_ids,
                    request_fingerprint_value,
                )
                if applied_exception is not None:
                    effect = applied_exception.effect
                    reason = applied_exception.reason
                    exception_id = applied_exception.exception_id
                    exception_approver_id = applied_exception.approver_id
        except (httpx.HTTPError, OSError, RuntimeError, ValueError, TimeoutError) as exc:
            effect, reason = _failure_effect()
            evaluator_name = f"{evaluator.name}-error"
            evaluator_error = f"Policy evaluation failed ({type(exc).__name__})."
            failure_mode_applied = True

    redacted_content = (
        (
            redact_json(request.content, detector_result.findings)
            if request.action == RequestAction.TOOL_CALL
            else redact(request.content, detector_result.findings)
        )
        if effect == DecisionEffect.REDACT
        else None
    )
    redacted_preview = redact(request.content, detector_result.findings)[:200]
    sanitized_context = {
        **normalized,
        "request_hash": request_hash,
        "content_hash": content_hash,
    }
    audit_marker = (
        "PEP_FAIL_OPEN"
        if failure_mode_applied and get_settings().fail_mode == "open"
        else None
    )
    latency_ms = round((time.perf_counter() - started) * 1000, 3)
    decision_id = (decision_writer or get_decision_writer()).write(
        session,
        request_id=request_id,
        user_id=user.id,
        policy_version_id=active_version.id if active_version else None,
        action=request.action.value,
        effect=effect.value,
        reason=reason,
        request_payload={
            "model": request.model,
            "tool": request.tool,
            "data_classes": sorted(item.value for item in data_classes),
            "matched_rule_ids": matched_rule_ids,
            "policy_version": active_version.version if active_version else None,
            "evaluator": evaluator_name,
            "failure_mode_applied": failure_mode_applied,
            "audit_marker": audit_marker,
            "sanitized_context": sanitized_context,
        },
        role=user.role,
        department=user.department,
        model=request.model,
        tool=request.tool,
        matched_rule_ids=matched_rule_ids,
        exception_id=exception_id,
        exception_approver_id=exception_approver_id,
        content_hash=content_hash,
        request_hash=request_hash,
        redacted_preview=redacted_preview,
        latency_ms=latency_ms,
    )
    if (
        effect == DecisionEffect.ESCALATE
        and active_version is not None
        and policy_document is not None
    ):
        rule = decisive_rule(policy_document, matched_rule_ids, effect)
        escalation = create_escalation(
            session,
            decision_id=decision_id,
            requester=user,
            policy_version_id=active_version.id,
            rule_id=rule.id if rule is not None else None,
            request=request,
            request_hash=request_fingerprint_value,
            content_hash=content_hash,
            sanitized_context=sanitized_context,
        )
        escalation_id = escalation.id
    if active_version is not None and not failure_mode_applied:
        from backend.app.shadow.engine import get_shadow_engine

        get_shadow_engine().enqueue_live_decision(
            engine=session.get_bind(),
            decision_id=decision_id,
            active_effect=effect.value,
            active_reason=reason,
            active_rule_ids=matched_rule_ids,
            context=normalized,
            request_hash=request_hash,
            content_hash=content_hash,
        )
    return DecisionResponse(
        decision_id=decision_id,
        request_id=request_id,
        effect=effect,
        reason=reason,
        matched_rule_ids=matched_rule_ids,
        policy_version=active_version.version if active_version else None,
        policy_version_id=active_version.id if active_version else None,
        redacted_content=redacted_content,
        latency_ms=latency_ms,
        evaluator=evaluator_name,
        data_classes=sorted(item.value for item in data_classes),
        failure_mode_applied=failure_mode_applied,
        evaluator_error=evaluator_error,
        exception_id=exception_id,
        exception_approver_id=exception_approver_id,
        escalation_id=escalation_id,
        warnings=detector_result.warnings
        + ([audit_marker] if audit_marker is not None else []),
    )
