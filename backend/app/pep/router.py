"""Authenticated chat-completions gateway and agent tool-call checks."""

import json
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.db import get_db
from backend.app.decisions.service import DecisionWriter, get_decision_writer
from backend.app.detectors.pipeline import DetectorPipeline
from backend.app.models import User
from backend.app.pdp.evaluator import EvaluatorFactory
from backend.app.pep.limits import TokenBucketLimiter
from backend.app.pep.providers import get_model_provider
from backend.app.pep.schemas import (
    ChatCompletionRequest,
    ToolCallCheckRequest,
    ToolCallCheckResponse,
)
from backend.app.pep.service import (
    _decision_request,
    _pdp_decision,
    _policy_error,
    run_chat_completion,
)
from backend.app.schemas import DecisionEffect, RequestAction
from backend.app.security import get_gateway_user

logger = logging.getLogger(__name__)
router = APIRouter(tags=["policy-enforcement"])
_detectors = DetectorPipeline()
_evaluators = EvaluatorFactory()
_decision_writer: DecisionWriter = get_decision_writer()
_limiter = TokenBucketLimiter()


async def _check_rate_limit(user: User) -> None:
    await _limiter.acquire(user.id)


@router.post("/v1/chat/completions")
async def chat_completions(
    payload: ChatCompletionRequest,
    request: Request,
    session: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_gateway_user)],
) -> Any:
    await _check_rate_limit(user)
    if payload.model not in get_settings().allowed_models:
        raise HTTPException(
            status_code=400, detail="Model is not present in the model registry"
        )
    provider = get_model_provider(payload.model)
    status_code, body, headers = await run_chat_completion(
        request,
        payload,
        user,
        session,
        _detectors,
        _evaluators,
        _decision_writer,
        provider,
    )
    if payload.stream and status_code == 200:
        return StreamingResponse(
            body,
            status_code=status_code,
            media_type="text/event-stream",
            headers={
                **headers,
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )
    return JSONResponse(status_code=status_code, content=body, headers=headers)


@router.post("/api/v1/tool-calls/check", response_model=ToolCallCheckResponse)
async def check_tool_call(
    payload: ToolCallCheckRequest,
    request: Request,
    response: Response,
    session: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_gateway_user)],
) -> Any:
    await _check_rate_limit(user)
    if payload.user_id != user.id:
        raise HTTPException(status_code=403, detail="user_id must match authenticated user")
    serialized_arguments = json.dumps(
        payload.arguments,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    decision_request = _decision_request(
        request.state.request_id,
        user,
        RequestAction.TOOL_CALL,
        serialized_arguments,
        None,
        payload.tool_name,
        {"agent_id": payload.agent_id},
    )
    decision = await _pdp_decision(
        session,
        decision_request,
        user,
        _detectors,
        _evaluators,
        _decision_writer,
    )
    headers = {
        "X-Request-ID": request.state.request_id,
        "X-Decision-ID": decision.decision_id,
    }
    if decision.failure_mode_applied and decision.effect == DecisionEffect.DENY:
        _, body = _policy_error(decision, request.state.request_id, "policy_denied", 403)
        return JSONResponse(status_code=403, content=body, headers=headers)
    if decision.effect == DecisionEffect.DENY:
        _, body = _policy_error(decision, request.state.request_id, "policy_denied", 403)
        return JSONResponse(status_code=403, content=body, headers=headers)
    if decision.effect == DecisionEffect.ESCALATE:
        _, body = _policy_error(decision, request.state.request_id, "policy_escalated", 202)
        body["escalation_id"] = decision.escalation_id
        body["escalation_url"] = (
            f"/api/v1/escalations/{decision.escalation_id}"
            if decision.escalation_id
            else None
        )
        body["exception_request_url"] = "/api/v1/exceptions"
        return JSONResponse(status_code=202, content=body, headers=headers)

    redacted_arguments = None
    if decision.effect == DecisionEffect.REDACT:
        try:
            redacted_arguments = json.loads(decision.redacted_content or serialized_arguments)
        except json.JSONDecodeError as exc:
            logger.error(
                "could not safely reconstruct redacted tool arguments",
                extra={
                    "request_id": request.state.request_id,
                    "decision_id": decision.decision_id,
                },
            )
            raise HTTPException(
                status_code=500,
                detail="Could not safely reconstruct redacted tool arguments",
            ) from exc
    audit_marker = None
    if decision.failure_mode_applied and get_settings().fail_mode == "open":
        audit_marker = "PEP_FAIL_OPEN"
        response.headers["X-Policy-Audit-Marker"] = audit_marker
    return ToolCallCheckResponse(
        decision=decision,
        allowed=True,
        redacted_arguments=redacted_arguments,
        audit_marker=audit_marker,
    )
