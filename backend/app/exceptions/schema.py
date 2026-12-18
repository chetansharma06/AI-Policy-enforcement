"""SQLite upgrades for the exception lifecycle fields."""

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine


def ensure_exception_schema(engine: Engine) -> None:
    """Add lifecycle columns to databases created before exception workflows."""
    if engine.dialect.name != "sqlite":
        return
    columns = {
        column["name"]
        for column in inspect(engine).get_columns("exception_requests")
    }
    additions = {
        "rule_id": "VARCHAR(100)",
        "action": "VARCHAR(32)",
        "model": "VARCHAR(160)",
        "tool": "VARCHAR(160)",
        "starts_at": "DATETIME",
        "requested_ends_at": "DATETIME",
        "approved_at": "DATETIME",
        "rejected_at": "DATETIME",
        "revoked_at": "DATETIME",
        "expired_at": "DATETIME",
        "approval_note": "TEXT",
        "rejection_note": "TEXT",
        "revocation_note": "TEXT",
        "use_limit": "INTEGER",
        "use_count": "INTEGER NOT NULL DEFAULT 0",
        "request_hash": "VARCHAR(64)",
        "last_used_at": "DATETIME",
        "escalation_id": "VARCHAR(36)",
    }
    with engine.begin() as connection:
        for column, definition in additions.items():
            if column not in columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE exception_requests ADD COLUMN {column} {definition}"
                )
        connection.execute(
            text(
                """
                UPDATE exception_requests
                SET starts_at = COALESCE(starts_at, created_at),
                    requested_ends_at = COALESCE(requested_ends_at, expires_at),
                    approved_at = CASE
                        WHEN status = 'APPROVED'
                        THEN COALESCE(approved_at, decided_at)
                        ELSE approved_at
                    END,
                    rejected_at = CASE
                        WHEN status = 'REJECTED'
                        THEN COALESCE(rejected_at, decided_at)
                        ELSE rejected_at
                    END,
                    revoked_at = CASE
                        WHEN status = 'REVOKED'
                        THEN COALESCE(revoked_at, decided_at)
                        ELSE revoked_at
                    END,
                    expired_at = CASE
                        WHEN status = 'EXPIRED'
                        THEN COALESCE(expired_at, decided_at)
                        ELSE expired_at
                    END
                """
            )
        )
        connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_exception_requests_rule_id "
            "ON exception_requests (rule_id)"
        )
        connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_exception_requests_escalation_id "
            "ON exception_requests (escalation_id)"
        )
