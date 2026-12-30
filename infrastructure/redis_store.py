from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from domain.entities import PipelineCheckpoint
from domain.exceptions import ConfigurationError, ValidationError

_REDIS_STAN_LUA = """
local current = redis.call('INCR', KEYS[1])
if current > 999999 then
    redis.call('SET', KEYS[1], 1)
    return 1
end
return current
"""


def _build_redis_client(redis_url: str) -> Any:
    if not redis_url or not redis_url.strip():
        raise ConfigurationError("REDIS_URL cannot be empty when STATE_BACKEND=redis.")
    try:
        import redis
    except ImportError as exc:
        raise ConfigurationError(
            "Redis backend requires optional dependency 'redis'. Install with: pip install -r requirements-ai.txt"
        ) from exc
    return redis.Redis.from_url(redis_url, decode_responses=True)


class RedisAtomicStanGenerator:
    """Atomic Redis Lua-backed DE11 STAN generator with wrap-around at 999999."""

    def __init__(self, redis_url: str, key_prefix: str = "qa_lab:stan") -> None:
        self._client = _build_redis_client(redis_url)
        self._key_prefix = key_prefix
        self._script = self._client.register_script(_REDIS_STAN_LUA)

    def next_stan(self, terminal_id: str) -> str:
        normalized = terminal_id.strip().upper()
        if not normalized or len(normalized) > 8:
            raise ValidationError("terminal_id must be between 1 and 8 characters.")
        value = int(self._script(keys=[f"{self._key_prefix}:{normalized}"]))
        return f"{value:06d}"


class RedisCheckpointStore:
    """Redis-backed checkpoint store with sorted-set ordering."""

    def __init__(self, redis_url: str, key_prefix: str = "qa_lab:checkpoint") -> None:
        self._client = _build_redis_client(redis_url)
        self._key_prefix = key_prefix
        self._index_key = f"{key_prefix}:index"

    def _item_key(self, thread_id: str) -> str:
        return f"{self._key_prefix}:{thread_id}"

    def save(self, checkpoint: PipelineCheckpoint) -> None:
        score = datetime.now(timezone.utc).timestamp()
        pipe = self._client.pipeline()
        pipe.set(self._item_key(checkpoint.thread_id), checkpoint.model_dump_json())
        pipe.zadd(self._index_key, {checkpoint.thread_id: score})
        pipe.execute()

    def get(self, thread_id: str) -> PipelineCheckpoint | None:
        if not thread_id or not thread_id.strip():
            raise ValidationError("thread_id cannot be empty.")
        raw = self._client.get(self._item_key(thread_id.strip()))
        if raw is None:
            return None
        return PipelineCheckpoint.model_validate_json(raw)

    def list_recent(self, limit: int = 50) -> list[PipelineCheckpoint]:
        if limit < 1 or limit > 500:
            raise ValidationError("limit must be between 1 and 500.")
        thread_ids = self._client.zrevrange(self._index_key, 0, limit - 1)
        if not thread_ids:
            return []
        raw_items = self._client.mget([self._item_key(tid) for tid in thread_ids])
        return [
            PipelineCheckpoint.model_validate_json(item)
            for item in raw_items
            if item is not None
        ]

    def health_check(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False
