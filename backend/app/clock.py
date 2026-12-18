"""Test-only application clock used to exercise expiry boundaries."""

from datetime import datetime, timedelta, timezone

_offset = timedelta(0)
_enabled = False


def configure(enabled: bool, now: datetime | None = None) -> None:
    global _offset, _enabled
    _enabled = enabled
    if enabled and now is not None:
        real_now = datetime.now(timezone.utc)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        _offset = now.astimezone(timezone.utc) - real_now
    elif not enabled:
        _offset = timedelta(0)


def now() -> datetime:
    return datetime.now(timezone.utc) + (_offset if _enabled else timedelta(0))

