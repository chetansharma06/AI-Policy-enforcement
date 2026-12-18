"""Periodic expiry and expiring-soon notification task."""

import asyncio

from sqlalchemy.orm import sessionmaker

from backend.app.config import get_settings
from backend.app.exceptions.service import run_maintenance


async def exception_scheduler(session_factory: sessionmaker) -> None:
    """Run exception maintenance off the event loop until application shutdown."""
    interval = get_settings().exception_scheduler_interval_seconds
    while True:
        await asyncio.to_thread(run_maintenance, session_factory)
        await asyncio.sleep(interval)
