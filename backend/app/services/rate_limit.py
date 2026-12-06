"""Per-agent write limits in Redis, as fixed one-minute windows.

The limit fails closed. If Redis cannot count a request, the request is refused with 503.
An unlimited write path is worse than a short outage for a security monitor.
"""


from __future__ import annotations

import logging
import time
from typing import Any, Final

from redis.exceptions import RedisError

from app.core.errors import RateLimitedError, ServiceUnavailableError

WINDOW_SECONDS: Final = 60
_COUNTER_TTL_SECONDS: Final = 2 * WINDOW_SECONDS
logger = logging.getLogger("voxguard.ratelimit")


def _now() -> float:
    return time.time()


async def enforce_rate_limit(
    redis: Any,
    *,
    scope: str,
    subject_id: int,
    limit: int,
    now: float | None = None,
) -> None:
    """Count one request for `subject_id` in `scope`. Raises 429 above the limit, 503 on failure."""
    moment = _now() if now is None else now
    window = int(moment // WINDOW_SECONDS)
    key = f"rl:{scope}:{subject_id}:{window}"
    try:
        async with redis.pipeline(transaction=True) as pipe:
            pipe.incr(key)
            pipe.expire(key, _COUNTER_TTL_SECONDS, nx=True)
            count, _ = await pipe.execute()
    except (RedisError, OSError) as exc:
        logger.warning("rate limit store unavailable", extra={"event": {"error_type": type(exc).__name__}})
        raise ServiceUnavailableError() from None
    if int(count) > limit:
        retry_after = WINDOW_SECONDS - int(moment % WINDOW_SECONDS)
        raise RateLimitedError(headers={"Retry-After": str(retry_after)})
