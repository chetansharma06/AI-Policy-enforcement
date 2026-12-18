"""Downloadable compliance evidence report endpoints."""

import csv
import json
from datetime import datetime
from io import StringIO
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from backend.app.db import get_db
from backend.app.decisions.service import get_decision_writer
from backend.app.models import User
from backend.app.reports.service import compliance_csv_rows, compliance_pack
from backend.app.security import require_role

router = APIRouter(prefix="/api/v1/reports", tags=["compliance reports"])
DbSession = Annotated[Session, Depends(get_db)]
Reader = Annotated[
    User,
    Depends(require_role("policy_admin", "approver", "auditor")),
]


@router.get("/compliance")
def compliance_report(
    session: DbSession,
    _: Reader,
    date_from: datetime,
    date_to: datetime,
    export_format: Literal["json", "csv"] = Query(default="json", alias="format"),
) -> Response:
    get_decision_writer().flush()
    try:
        pack = compliance_pack(session, date_from, date_to)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if export_format == "json":
        return Response(
            content=json.dumps(pack, default=str, ensure_ascii=False),
            media_type="application/json",
            headers={
                "Content-Disposition": 'attachment; filename="compliance-evidence.json"'
            },
        )

    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=("record_type", "record_id", "details"))
    writer.writeheader()
    writer.writerows(compliance_csv_rows(pack))
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="compliance-evidence.csv"'
        },
    )
