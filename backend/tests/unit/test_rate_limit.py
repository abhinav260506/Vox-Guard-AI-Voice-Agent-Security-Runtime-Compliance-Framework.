"""Per-agent write limit: counting, Retry-After and fail-closed behaviour."""

from __future__ import annotations

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.errors import RateLimitedError, ServiceUnavailableError
from app.services.rate_limit import WINDOW_SECONDS, enforce_rate_limit

START_OF_WINDOW = 1_800_000_000.0  # a multiple of 60, so `now % 60` is the seconds into the window


class _FakePipeline:
    def __init__(self, redis: _FakeRedis) -> None:
        self._redis = redis
        self._key: str | None = None

    async def __aenter__(self) -> _FakePipeline:
        return self

    async def __aexit__(self, *exc_info: object) -> bool:
        return False

    def incr(self, key: str) -> _FakePipeline:
        self._key = key
        return self

    def expire(self, key: str, seconds: int, nx: bool = False) -> _FakePipeline:
        return self

    async def execute(self) -> list[object]:
        if self._redis.down:
            raise RedisConnectionError("socket 127.0.0.1:6380 unreachable")
        assert self._key is not None
        self._redis.counts[self._key] = self._redis.counts.get(self._key, 0) + 1
        return [self._redis.counts[self._key], True]


class _FakeRedis:
    def __init__(self, *, down: bool = False) -> None:
        self.down = down
        self.counts: dict[str, int] = {}

    def pipeline(self, transaction: bool = True) -> _FakePipeline:
        return _FakePipeline(self)


async def test_requests_up_to_the_limit_pass_and_the_next_is_refused_with_retry_after():
    redis = _FakeRedis()
    moment = START_OF_WINDOW + 10
    for _ in range(3):
        await enforce_rate_limit(redis, scope="ingest", subject_id=7, limit=3, now=moment)
    with pytest.raises(RateLimitedError) as caught:
        await enforce_rate_limit(redis, scope="ingest", subject_id=7, limit=3, now=moment)
    assert caught.value.status_code == 429
    assert caught.value.headers == {"Retry-After": str(WINDOW_SECONDS - 10)}


async def test_a_new_window_starts_a_new_count():
    redis = _FakeRedis()
    for _ in range(2):
        await enforce_rate_limit(redis, scope="ingest", subject_id=1, limit=2, now=START_OF_WINDOW)
    later = START_OF_WINDOW + WINDOW_SECONDS
    await enforce_rate_limit(redis, scope="ingest", subject_id=1, limit=2, now=later)


async def test_each_agent_has_its_own_budget():
    redis = _FakeRedis()
    await enforce_rate_limit(redis, scope="ingest", subject_id=1, limit=1, now=START_OF_WINDOW)
    await enforce_rate_limit(redis, scope="ingest", subject_id=2, limit=1, now=START_OF_WINDOW)
    with pytest.raises(RateLimitedError):
        await enforce_rate_limit(redis, scope="ingest", subject_id=1, limit=1, now=START_OF_WINDOW)


async def test_the_counter_key_names_the_scope_agent_and_window():
    redis = _FakeRedis()
    await enforce_rate_limit(redis, scope="ingest", subject_id=7, limit=5, now=START_OF_WINDOW)
    assert list(redis.counts) == [f"rl:ingest:7:{int(START_OF_WINDOW // WINDOW_SECONDS)}"]


async def test_a_redis_failure_refuses_the_request_without_exposing_the_driver_message():
    redis = _FakeRedis(down=True)
    with pytest.raises(ServiceUnavailableError) as caught:
        await enforce_rate_limit(redis, scope="ingest", subject_id=1, limit=10, now=START_OF_WINDOW)
    assert caught.value.status_code == 503
    assert "127.0.0.1" not in caught.value.message
    assert "unreachable" not in caught.value.message
    assert caught.value.__cause__ is None
