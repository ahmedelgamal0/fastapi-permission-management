# Caching

Grant decisions are cached per `(provider_name, provider_key, tenant_id)` and invalidated by every write through `PermissionManager` and the management API.

```python
from fastapi_permission_management import InMemoryPermissionCache, RedisPermissionCache

setup_permissions(..., cache=InMemoryPermissionCache(ttl=300))
setup_permissions(..., cache=RedisPermissionCache.from_url("redis://localhost:6379/0", ttl=300))
```

`RedisPermissionCache` needs the extra: `pip install "fastapi-permission-management[redis]"`.

Without `cache`, every check reads the database. If you write grants with the stores directly (bypassing the manager), invalidate the cache yourself; the seeder invalidates for you.

## Multiple workers and processes

`InMemoryPermissionCache` lives in the process that created it. `PermissionManager` and the management API invalidate the cache in the process that handled the write, and nowhere else. With more than one worker (`uvicorn --workers 4`, gunicorn, several replicas) the other workers keep serving their cached decisions until the entries expire: a revoke takes effect in one worker immediately and in the rest after up to `ttl` seconds (300 by default).

If you run more than one worker or replica, use `RedisPermissionCache`. All workers then share one cache, and every write invalidates it for all of them:

```python
setup_permissions(..., cache=RedisPermissionCache.from_url("redis://localhost:6379/0", ttl=300))
```

If you keep the in-memory cache, treat `ttl` as the maximum time a revoked grant can stay in force and set it accordingly.

One nuance for Redis: the TTL is set on the hash and refreshed on every write, so entries can outlive `ttl` until the hash goes idle. That does not change invalidation through `PermissionManager` or the management API, which drop the hash explicitly; it only matters if you write grants straight to a store and rely on the TTL alone.
