"""Permission cache, keyed per (provider_name, provider_key, tenant_id)."""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Collection
from typing import Any


class PermissionCache(ABC):
    """Caches grant decisions (``True``/``False``) of one provider key in one tenant."""

    @abstractmethod
    async def get_many(
        self, provider_name: str, provider_key: str, tenant_id: str | None, names: Collection[str]
    ) -> dict[str, bool]:
        """Return the cached subset of ``names`` (misses are absent)."""

    @abstractmethod
    async def set_many(
        self,
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
        values: dict[str, bool],
    ) -> None: ...

    @abstractmethod
    async def invalidate(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> None:
        """Drop everything cached for one provider key in one tenant."""


class InMemoryPermissionCache(PermissionCache):
    """Process-local cache with a TTL in seconds."""

    def __init__(self, ttl: float = 300, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._ttl = ttl
        self._clock = clock
        self._data: dict[tuple[str, str, str | None], dict[str, tuple[bool, float]]] = {}

    async def get_many(
        self, provider_name: str, provider_key: str, tenant_id: str | None, names: Collection[str]
    ) -> dict[str, bool]:
        entry = self._data.get((provider_name, provider_key, tenant_id))
        if not entry:
            return {}
        now = self._clock()
        result: dict[str, bool] = {}
        for name in names:
            item = entry.get(name)
            if item is None:
                continue
            if item[1] <= now:
                del entry[name]
            else:
                result[name] = item[0]
        return result

    async def set_many(
        self,
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
        values: dict[str, bool],
    ) -> None:
        expires = self._clock() + self._ttl
        entry = self._data.setdefault((provider_name, provider_key, tenant_id), {})
        for name, granted in values.items():
            entry[name] = (granted, expires)

    async def invalidate(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> None:
        self._data.pop((provider_name, provider_key, tenant_id), None)


class RedisPermissionCache(PermissionCache):
    """Redis-backed cache (``pip install fastapi-permission-management[redis]``).

    One hash per (provider_name, provider_key, tenant_id); the TTL is set on the hash,
    not on individual entries. Every ``set_many`` refreshes the hash's TTL, so a later
    write extends the lifetime of entries cached earlier in the same hash. Entries can
    therefore outlive ``ttl`` until the hash goes idle or is invalidated (every
    ``PermissionManager`` write invalidates it).
    """

    def __init__(self, client: Any, ttl: int = 300, *, prefix: str = "perm") -> None:
        """``client`` is a ``redis.asyncio.Redis`` instance."""
        self._client = client
        self._ttl = ttl
        self._prefix = prefix

    @classmethod
    def from_url(cls, url: str, ttl: int = 300, *, prefix: str = "perm") -> RedisPermissionCache:
        try:
            from redis.asyncio import Redis
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise ImportError(
                "RedisPermissionCache requires the 'redis' extra: "
                "pip install fastapi-permission-management[redis]"
            ) from exc
        return cls(Redis.from_url(url), ttl, prefix=prefix)

    def _key(self, provider_name: str, provider_key: str, tenant_id: str | None) -> str:
        return f"{self._prefix}:{json.dumps([provider_name, provider_key, tenant_id])}"

    async def get_many(
        self, provider_name: str, provider_key: str, tenant_id: str | None, names: Collection[str]
    ) -> dict[str, bool]:
        ordered = list(names)
        if not ordered:
            return {}
        key = self._key(provider_name, provider_key, tenant_id)
        values = await self._client.hmget(key, ordered)
        result: dict[str, bool] = {}
        for name, raw in zip(ordered, values, strict=True):
            if raw is None:
                continue
            text = raw.decode() if isinstance(raw, bytes) else raw
            result[name] = text == "1"
        return result

    async def set_many(
        self,
        provider_name: str,
        provider_key: str,
        tenant_id: str | None,
        values: dict[str, bool],
    ) -> None:
        if not values:
            return
        key = self._key(provider_name, provider_key, tenant_id)
        async with self._client.pipeline(transaction=True) as pipe:
            pipe.hset(key, mapping={n: "1" if g else "0" for n, g in values.items()})
            pipe.expire(key, self._ttl)
            await pipe.execute()

    async def invalidate(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> None:
        await self._client.delete(self._key(provider_name, provider_key, tenant_id))
