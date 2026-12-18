"""Per-user in-process token-bucket rate limiter."""

import asyncio
import math
import time
from dataclasses import dataclass

from fastapi import HTTPException

from backend.app.config import get_settings


@dataclass
class _Bucket:
    tokens: float
    updated_at: float


class TokenBucketLimiter:
    """Limit request frequency per authenticated user, with a configurable burst."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self._buckets: dict[str, _Bucket] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, user_id: str) -> None:
        now = time.monotonic()
        capacity = float(self.settings.rate_limit_burst)
        refill_rate = self.settings.rate_limit_per_minute / 60
        async with self._lock:
            bucket = self._buckets.get(user_id, _Bucket(capacity, now))
            bucket.tokens = min(
                capacity,
                bucket.tokens + (now - bucket.updated_at) * refill_rate,
            )
            bucket.updated_at = now
            if bucket.tokens < 1:
                retry_after = max(1, math.ceil((1 - bucket.tokens) / refill_rate))
                self._buckets[user_id] = bucket
                raise HTTPException(
                    status_code=429,
                    detail="Per-user request rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.tokens -= 1
            self._buckets[user_id] = bucket
            if len(self._buckets) > 4096:
                cutoff = now - 3600
                self._buckets = {
                    key: value
                    for key, value in self._buckets.items()
                    if value.updated_at >= cutoff
                }

