"""FastAPI application entry point."""

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend.app.clock import configure as configure_clock
from backend.app.config import get_settings
from backend.app.dashboard.router import router as dashboard_router
from backend.app.db import SessionLocal, create_db, engine
from backend.app.decisions.router import router as audit_router
from backend.app.decisions.service import get_decision_writer
from backend.app.exceptions.router import router as exceptions_router
from backend.app.exceptions.scheduler import exception_scheduler
from backend.app.pdp.router import router as decisions_router
from backend.app.pep.router import router as pep_router
from backend.app.policies.router import router as policies_router
from backend.app.reports.router import router as reports_router
from backend.app.security import router as auth_router
from backend.app.shadow.engine import get_shadow_engine
from backend.app.shadow.router import router as shadow_router

settings = get_settings()
configure_clock(settings.test_clock_enabled)


class JSONFormatter(logging.Formatter):
    """Emit log records as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in (
            "request_id",
            "decision_id",
            "status_code",
            "duration_ms",
            "fail_mode",
            "error_type",
        ):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True)


root_logger = logging.getLogger()
if not any(getattr(handler, "_policy_json_handler", False) for handler in root_logger.handlers):
    log_handler = logging.StreamHandler()
    log_handler.setFormatter(JSONFormatter())
    log_handler._policy_json_handler = True  # type: ignore[attr-defined]
    root_logger.addHandler(log_handler)
root_logger.setLevel(logging.INFO)
logger = logging.getLogger("backend.app")


@asynccontextmanager
async def lifespan(_: FastAPI):
    create_db()
    decision_writer = get_decision_writer()
    shadow_engine = get_shadow_engine()
    decision_writer.start()
    shadow_engine.start(engine)
    expiry_task = asyncio.create_task(exception_scheduler(SessionLocal))
    try:
        yield
    finally:
        expiry_task.cancel()
        try:
            await expiry_task
        except asyncio.CancelledError:
            pass
        finally:
            try:
                shadow_engine.stop()
            finally:
                decision_writer.stop()


app = FastAPI(title="AI Policy Enforcement Platform", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth_router)
app.include_router(policies_router)
app.include_router(decisions_router)
app.include_router(audit_router)
app.include_router(pep_router)
app.include_router(shadow_router)
app.include_router(exceptions_router)
app.include_router(dashboard_router)
app.include_router(reports_router)


def request_id_for(request: Request) -> str:
    return getattr(request.state, "request_id", str(uuid4()))


def error_response(
    request: Request,
    code: str,
    message: str,
    status_code: int,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    response_headers = dict(headers or {})
    response_headers["X-Request-ID"] = request_id_for(request)
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id_for(request),
            }
        },
        headers=response_headers,
    )


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = str(uuid4())
    request.state.request_id = request_id
    started = time.perf_counter()
    limited_paths = {"/v1/chat/completions", "/api/v1/tool-calls/check"}
    if request.method == "POST" and request.url.path in limited_paths:
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit():
            if int(content_length) > settings.max_request_body_bytes:
                return error_response(
                    request,
                    "request_too_large",
                    "Request body exceeds the configured size limit",
                    413,
                )
        body = await request.body()
        if len(body) > settings.max_request_body_bytes:
            return error_response(
                request,
                "request_too_large",
                "Request body exceeds the configured size limit",
                413,
            )
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    logger.info(
        "request completed",
        extra={
            "request_id": request_id,
            "status_code": response.status_code,
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        },
    )
    return response


@app.exception_handler(HTTPException)
async def handle_http_error(request: Request, exc: HTTPException) -> JSONResponse:
    if exc.status_code == 401:
        code = "unauthorized"
    elif exc.status_code == 403:
        code = "forbidden"
    else:
        code = "http_error"
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    return error_response(
        request,
        code,
        message,
        exc.status_code,
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def handle_validation_error(
    request: Request, _: RequestValidationError
) -> JSONResponse:
    return error_response(request, "validation_error", "Request validation failed", 422)


@app.exception_handler(Exception)
async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled application error", extra={"request_id": request_id_for(request)})
    return error_response(request, "internal_error", "Internal server error", 500)


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready", tags=["system"])
async def ready() -> dict[str, str]:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database is not ready") from exc

    if settings.opa_url:
        try:
            async with httpx.AsyncClient(
                timeout=settings.pdp_timeout_ms / 1000
            ) as client:
                response = await client.get(f"{settings.opa_url.rstrip('/')}/health")
                response.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="OPA is not ready") from exc
    return {"status": "ready"}


@app.post("/api/v1/test-clock", tags=["testing"], include_in_schema=False)
def set_test_clock(payload: dict[str, str]) -> dict[str, str]:
    """Set the test clock; no-op unless TEST_CLOCK_ENABLED=true."""
    if not settings.test_clock_enabled:
        raise HTTPException(status_code=404, detail="Test clock is disabled")
    now_text = payload.get("now")
    if not now_text:
        raise HTTPException(status_code=422, detail="now is required")
    try:
        parsed = datetime.fromisoformat(now_text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid ISO-8601 clock value") from exc
    configure_clock(True, parsed)
    from backend.app.clock import now

    return {"now": now().isoformat()}


frontend_dir = Path(__file__).resolve().parents[2] / "frontend"
app.mount("/console", StaticFiles(directory=frontend_dir, html=True), name="console")
