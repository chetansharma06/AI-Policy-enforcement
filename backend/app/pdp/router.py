"""Authenticated policy-decision API."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.detectors.pipeline import DetectorPipeline
from backend.app.models import User
from backend.app.pdp.evaluator import EvaluatorFactory
from backend.app.pdp.service import decide
from backend.app.schemas import DecisionRequest, DecisionResponse
from backend.app.security import get_current_user

router = APIRouter(prefix="/api/v1", tags=["policy decisions"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]

_detectors = DetectorPipeline()
_evaluators = EvaluatorFactory()


@router.post("/decide", response_model=DecisionResponse)
async def make_decision(
    payload: DecisionRequest,
    session: DbSession,
    user: CurrentUser,
) -> DecisionResponse:
    return await decide(session, payload, user, _detectors, _evaluators)
