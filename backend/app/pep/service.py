"""Prompt and response enforcement orchestration for the model gateway."""

import asyncio
import json
import logging
import re
import time
from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import httpx
from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.decisions.chain import content_digest, request_digest
from backend.app.decisions.service import DecisionWriter
from backend.app.detectors.pipeline import DetectorPipeline
from backend.app.models import User
from backend.app.pdp.evaluator import EvaluatorFactory
from backend.app.pdp.service import decide
from backend.app.pep.providers import ModelProvider, get_model_provider
from backend.app.pep.schemas import ChatCompletionRequest, ChatMessage
from backend.app.schemas import (
    DecisionEffect,
    DecisionRequest,
    DecisionResponse,
    RequestAction,
)

logger = logging.getLogger(__name__)
_SENTENCE_BOUNDARY = re.compile(r"(?<=[.!?])\s+|\n+")


def _decision_request(
    request_id: str,
    user: User,
    action: RequestAction,
    content: str,
    model: str | None,
    tool: str | None,
    metadata: dict[str, Any] | None = None,
) -> DecisionRequest:
    return DecisionRequest(
        request_id=request_id,
        user_id=user.id,
        role=user.role,
        department=user.department,
        action=action,
        model=model,
        tool=tool,
        content=content,
        metadata=metadata or {},
    )


async def _pdp_decision(
    session: Session,
    payload: DecisionRequest,
    user: User,
    detectors: DetectorPipeline,
    evaluators: EvaluatorFactory,
    decision_writer: DecisionWriter,
) -> DecisionResponse:
    settings = get_settings()
    request_id = payload.request_id or str(uuid4())
    started = time.perf_counter()
    try:
        decision = await asyncio.wait_for(
            decide(session, payload, user, detectors, evaluators, decision_writer),
            timeout=settings.pdp_timeout_ms / 1000,
        )
        if decision.failure_mode_applied:
            log_method = logger.critical if settings.fail_mode == "open" else logger.error
            log_method(
                "PEP policy decision used configured fail mode",
                extra={
                    "request_id": request_id,
                    "decision_id": decision.decision_id,
                    "fail_mode": settings.fail_mode,
                },
            )
        return decision
    except (TimeoutError, httpx.HTTPError, OSError) as exc:
        is_open = settings.fail_mode == "open"
        effect = DecisionEffect.ALLOW if is_open else DecisionEffect.DENY
        reason = (
            "Policy service timed out or was unavailable; fail-open mode allowed the request."
            if is_open
            else "Policy service timed out or was unavailable; request denied by fail-closed mode."
        )
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        decision_id = decision_writer.write(
            session,
            request_id=request_id,
            user_id=user.id,
            policy_version_id=None,
            action=payload.action.value,
            effect=effect.value,
            reason=reason,
            request_payload={
                "model": payload.model,
                "tool": payload.tool,
                "evaluator": "pep-fail-mode",
                "failure_mode_applied": True,
                "audit_marker": "PEP_FAIL_OPEN" if is_open else "PEP_FAIL_CLOSED",
                "error_type": type(exc).__name__,
            },
            role=user.role,
            department=user.department,
            model=payload.model,
            tool=payload.tool,
            content_hash=content_digest(payload.content),
            request_hash=request_digest(payload.model_dump(mode="json")),
            latency_ms=latency_ms,
        )
        if is_open:
            logger.critical(
                "PEP fail-open allowed request after PDP failure",
                extra={"request_id": request_id, "decision_id": decision_id},
            )
        return DecisionResponse(
            decision_id=decision_id,
            request_id=request_id,
            effect=effect,
            reason=reason,
            latency_ms=latency_ms,
            evaluator="pep-fail-mode",
            failure_mode_applied=True,
            evaluator_error=f"Policy service failure ({type(exc).__name__})",
            warnings=["PEP fail-open audit marker applied"] if is_open else [],
        )


def _redact_user_messages(
    messages: list[dict[str, Any]],
    combined_redacted: str | None,
    separator: str,
) -> list[dict[str, Any]]:
    if combined_redacted is None:
        return messages
    redacted_parts = combined_redacted.split(separator)
    user_indexes = [index for index, message in enumerate(messages) if message["role"] == "user"]
    if len(redacted_parts) != len(user_indexes):
        raise HTTPException(status_code=500, detail="Unable to map redacted prompt segments")
    updated = [dict(message) for message in messages]
    for index, content in zip(user_indexes, redacted_parts, strict=True):
        updated[index]["content"] = content
    return updated


def _policy_error(
    decision: DecisionResponse,
    request_id: str,
    code: str,
    status_code: int,
) -> tuple[int, dict[str, Any]]:
    return status_code, {
        "error": {
            "code": code,
            "reason": decision.reason,
            "decision_id": decision.decision_id,
            "rule_ids": decision.matched_rule_ids,
            "request_id": request_id,
        }
    }


async def _enforce_model_text(
    text: str,
    *,
    request_id: str,
    model: str,
    user: User,
    session: Session,
    detectors: DetectorPipeline,
    evaluators: EvaluatorFactory,
    decision_writer: DecisionWriter,
) -> DecisionResponse:
    request = _decision_request(
        request_id,
        user,
        RequestAction.RESPONSE,
        text,
        model,
        None,
    )
    return await _pdp_decision(
        session, request, user, detectors, evaluators, decision_writer
    )


async def _provider_fragments(
    provider: ModelProvider, payload: ChatCompletionRequest
) -> AsyncIterator[tuple[str | None, Exception | None]]:
    try:
        async for piece in provider.stream(payload):
            yield piece, None
    except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
        yield None, exc


def _sse_data(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


async def stream_enforced_response(
    provider: ModelProvider,
    payload: ChatCompletionRequest,
    *,
    request_id: str,
    user: User,
    session: Session,
    detectors: DetectorPipeline,
    evaluators: EvaluatorFactory,
    decision_writer: DecisionWriter,
) -> AsyncIterator[str]:
    """Buffer provider fragments by sentence and release only PDP-approved text."""
    stream_id = f"chatcmpl-{uuid4().hex}"
    created = int(time.time())
    buffer = ""
    stopped = False
    response_checked = False

    def content_chunk(content: str, finish_reason: str | None = None) -> str:
        return _sse_data(
            {
                "id": stream_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": payload.model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": content} if content else {},
                        "finish_reason": finish_reason,
                    }
                ],
            }
        )

    async for piece, error in _provider_fragments(provider, payload):
        if error is not None:
            logger.error(
                "model provider failed during streaming",
                extra={"request_id": request_id, "error_type": type(error).__name__},
            )
            yield _sse_data(
                {
                    "error": {
                        "code": "model_provider_error",
                        "message": "Model provider failed while streaming",
                    }
                }
            )
            stopped = True
            break
        if piece is None:
            continue
        buffer += piece
        while True:
            boundary = _SENTENCE_BOUNDARY.search(buffer)
            if boundary is None:
                break
            sentence = buffer[: boundary.end()]
            buffer = buffer[boundary.end() :]
            decision = await _enforce_model_text(
                sentence,
                request_id=request_id,
                model=payload.model,
                user=user,
                session=session,
                detectors=detectors,
                evaluators=evaluators,
                decision_writer=decision_writer,
            )
            response_checked = True
            if decision.failure_mode_applied and get_settings().fail_mode == "closed":
                stopped = True
            elif decision.effect in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
                stopped = True
            if stopped:
                code = (
                    "policy_escalated"
                    if decision.effect == DecisionEffect.ESCALATE
                    else "policy_denied"
                )
                _, error_payload = _policy_error(decision, request_id, code, 403)
                yield _sse_data(error_payload)
                break
            if decision.failure_mode_applied and get_settings().fail_mode == "open":
                yield _sse_data({"warning": {"code": "PEP_FAIL_OPEN"}})
            content = (
                decision.redacted_content
                if decision.effect == DecisionEffect.REDACT
                else sentence
            )
            yield content_chunk(content or "")
        if stopped:
            break

    if not stopped and buffer:
        decision = await _enforce_model_text(
            buffer,
            request_id=request_id,
            model=payload.model,
            user=user,
            session=session,
            detectors=detectors,
            evaluators=evaluators,
            decision_writer=decision_writer,
        )
        response_checked = True
        if (
            decision.failure_mode_applied
            and get_settings().fail_mode == "closed"
        ) or decision.effect in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
            code = (
                "policy_escalated"
                if decision.effect == DecisionEffect.ESCALATE
                else "policy_denied"
            )
            _, error_payload = _policy_error(decision, request_id, code, 403)
            yield _sse_data(error_payload)
            stopped = True
        else:
            if decision.failure_mode_applied and get_settings().fail_mode == "open":
                yield _sse_data({"warning": {"code": "PEP_FAIL_OPEN"}})
            content = (
                decision.redacted_content
                if decision.effect == DecisionEffect.REDACT
                else buffer
            )
            yield content_chunk(content or "")
    if not stopped and not response_checked:
        decision = await _enforce_model_text(
            "",
            request_id=request_id,
            model=payload.model,
            user=user,
            session=session,
            detectors=detectors,
            evaluators=evaluators,
            decision_writer=decision_writer,
        )
        if (
            decision.failure_mode_applied
            and get_settings().fail_mode == "closed"
        ) or decision.effect in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
            code = (
                "policy_escalated"
                if decision.effect == DecisionEffect.ESCALATE
                else "policy_denied"
            )
            _, error_payload = _policy_error(decision, request_id, code, 403)
            yield _sse_data(error_payload)
            stopped = True
        elif decision.failure_mode_applied and get_settings().fail_mode == "open":
            yield _sse_data({"warning": {"code": "PEP_FAIL_OPEN"}})
    if not stopped:
        yield content_chunk("", "stop")
    yield "data: [DONE]\n\n"


async def run_chat_completion(
    request: Request,
    payload: ChatCompletionRequest,
    user: User,
    session: Session,
    detectors: DetectorPipeline,
    evaluators: EvaluatorFactory,
    decision_writer: DecisionWriter,
    provider: ModelProvider | None = None,
) -> tuple[int, dict[str, Any] | AsyncIterator[str], dict[str, str]]:
    """Enforce prompt and response policies around a model provider invocation."""
    request_id = request.state.request_id
    selected_provider = provider or get_model_provider(payload.model)
    messages = [message.model_dump(exclude_none=True) for message in payload.messages]
    user_texts = [message["content"] for message in messages if message["role"] == "user"]
    separator = f"\n<|POLICY_BOUNDARY_{uuid4().hex}|>\n"
    combined_text = separator.join(user_texts)
    prompt = _decision_request(
        request_id,
        user,
        RequestAction.PROMPT,
        combined_text,
        payload.model,
        None,
        payload.metadata,
    )
    prompt_decision = await _pdp_decision(
        session, prompt, user, detectors, evaluators, decision_writer
    )
    response_headers = {
        "X-Request-ID": request_id,
        "X-Decision-ID": prompt_decision.decision_id,
    }

    if prompt_decision.failure_mode_applied and get_settings().fail_mode == "closed":
        status_code, body = _policy_error(
            prompt_decision, request_id, "policy_denied", 403
        )
        return status_code, body, response_headers
    if prompt_decision.effect == DecisionEffect.DENY:
        status_code, body = _policy_error(
            prompt_decision, request_id, "policy_denied", 403
        )
        return status_code, body, response_headers
    if prompt_decision.effect == DecisionEffect.ESCALATE:
        status_code, body = _policy_error(
            prompt_decision, request_id, "policy_escalated", 202
        )
        body["escalation_id"] = prompt_decision.escalation_id
        body["escalation_url"] = (
            f"/api/v1/escalations/{prompt_decision.escalation_id}"
            if prompt_decision.escalation_id
            else None
        )
        body["exception_request_url"] = "/api/v1/exceptions"
        return status_code, body, response_headers

    if prompt_decision.effect == DecisionEffect.REDACT:
        messages = _redact_user_messages(
            messages, prompt_decision.redacted_content, separator
        )
        payload = payload.model_copy(
            update={"messages": [ChatMessage.model_validate(message) for message in messages]}
        )

    if prompt_decision.failure_mode_applied and get_settings().fail_mode == "open":
        response_headers["X-Policy-Audit-Marker"] = "PEP_FAIL_OPEN"

    if payload.stream:
        stream = stream_enforced_response(
            selected_provider,
            payload,
            request_id=request_id,
            user=user,
            session=session,
            detectors=detectors,
            evaluators=evaluators,
            decision_writer=decision_writer,
        )
        return 200, stream, response_headers

    try:
        provider_response = await selected_provider.complete(payload)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        logger.error(
            "model provider request failed",
            extra={"request_id": request_id, "error_type": type(exc).__name__},
        )
        raise HTTPException(
            status_code=502,
            detail="Model provider is unavailable",
        ) from exc
    try:
        output_text = provider_response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise HTTPException(
            status_code=502,
            detail="Model provider returned an invalid response",
        ) from exc
    if not isinstance(output_text, str):
        raise HTTPException(status_code=502, detail="Model provider returned non-text content")

    output_decision = await _enforce_model_text(
        output_text,
        request_id=request_id,
        model=payload.model,
        user=user,
        session=session,
        detectors=detectors,
        evaluators=evaluators,
        decision_writer=decision_writer,
    )
    if output_decision.failure_mode_applied and get_settings().fail_mode == "closed":
        status_code, body = _policy_error(
            output_decision, request_id, "policy_denied", 403
        )
        response_headers["X-Decision-ID"] = output_decision.decision_id
        return status_code, body, response_headers
    if output_decision.effect in {DecisionEffect.DENY, DecisionEffect.ESCALATE}:
        code = (
            "policy_escalated"
            if output_decision.effect == DecisionEffect.ESCALATE
            else "policy_denied"
        )
        status_code = 202 if output_decision.effect == DecisionEffect.ESCALATE else 403
        status_code, body = _policy_error(
            output_decision, request_id, code, status_code
        )
        if status_code == 202:
            body["escalation_id"] = output_decision.escalation_id
            body["escalation_url"] = (
                f"/api/v1/escalations/{output_decision.escalation_id}"
                if output_decision.escalation_id
                else None
            )
            body["exception_request_url"] = "/api/v1/exceptions"
        response_headers["X-Decision-ID"] = output_decision.decision_id
        return status_code, body, response_headers

    if output_decision.effect == DecisionEffect.REDACT:
        provider_response["choices"][0]["message"]["content"] = (
            output_decision.redacted_content or output_text
        )
    if output_decision.failure_mode_applied:
        response_headers["X-Policy-Audit-Marker"] = "PEP_FAIL_OPEN"
    response_headers["X-Decision-ID"] = output_decision.decision_id
    return 200, provider_response, response_headers
