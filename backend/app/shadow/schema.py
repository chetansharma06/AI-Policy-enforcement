"""SQLite schema upgrades for shadow-run lifecycle and result fields."""

from sqlalchemy import inspect
from sqlalchemy.engine import Engine


def ensure_shadow_schema(engine: Engine) -> None:
    """Add shadow replay/report columns to databases created by earlier stages."""
    if engine.dialect.name != "sqlite":
        return
    table_additions = {
        "shadow_runs": {
            "sample_rate": "FLOAT NOT NULL DEFAULT 1.0",
            "override_reason": "TEXT",
            "replay_start": "DATETIME",
            "replay_end": "DATETIME",
            "dropped_count": "INTEGER NOT NULL DEFAULT 0",
        },
        "shadow_results": {
            "differs": "BOOLEAN NOT NULL DEFAULT 0",
            "diff_type": "VARCHAR(64)",
            "candidate_rule_ids": "JSON NOT NULL DEFAULT '[]'",
            "active_rule_ids": "JSON NOT NULL DEFAULT '[]'",
            "decision_request_hash": "VARCHAR(64) NOT NULL DEFAULT ''",
        },
    }
    with engine.begin() as connection:
        for table_name, additions in table_additions.items():
            columns = {
                column["name"]
                for column in inspect(connection).get_columns(table_name)
            }
            for name, definition in additions.items():
                if name not in columns:
                    connection.exec_driver_sql(
                        f"ALTER TABLE {table_name} ADD COLUMN {name} {definition}"
                    )
