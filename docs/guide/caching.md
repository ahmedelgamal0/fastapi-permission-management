# Caching

Grant decisions are cached per `(provider_name, provider_key, tenant_id)` and invalidated by every write through `PermissionManager` and the management API.

```python
from fastapi_permission_management import InMemoryPermissionCache, RedisPermissionCache

setup_permissions(..., cache=InMemoryPermissionCache(ttl=300))
setup_permissions(..., cache=RedisPermissionCache.from_url("redis://localhost:6379/0", ttl=300))
```

`RedisPermissionCache` needs the extra: `pip install "fastapi-permission-management[redis]"`.

Without `cache`, every check reads the database. If you write grants with the stores directly (bypassing the manager), invalidate the cache yourself; the seeder invalidates for you.
