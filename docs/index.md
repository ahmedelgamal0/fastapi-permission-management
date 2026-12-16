# fastapi-permission-management

**ABP-style roles and permissions for FastAPI: define permissions in code, grant them to roles, users or clients, and protect routes with one line.**

```python
class ReportPermissions(PermissionDefinitionProvider):  # 1. define it in code
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])  # 2. protect it
async def reports() -> dict[str, str]:
    return {"report": "ok"}


# 3. no grant? -> 403 {"detail": "Permission denied."}   (no login? -> 401)
```

```bash
pip install "fastapi-permission-management[sqlalchemy]"
```

A plain `pip install fastapi-permission-management` installs the core only, without SQLAlchemy.

Continue with [Getting started](getting-started.md) for a complete runnable app.

## Features

<div class="grid cards" markdown>

- **Bring your own auth and DB session**

    One dependency adapts your user, including [fastapi-users](guide/fastapi-users.md) in one line.

- **Permission tree**

    `Books` → `Books.Create`: a child needs its parent granted too. See [Defining permissions](guide/defining-permissions.md).

- **Roles, users and clients**

    Grants live per provider; any prohibition denies, any grant allows. See [API keys](guide/api-keys.md).

- **Multi-tenant**

    Host vs tenant data is isolated, and permissions can be host-only or tenant-only. See [Multi-tenancy](guide/multi-tenancy.md).

- **Management API included**

    List, grant and revoke permissions, manage roles, and `GET /permissions/me` for frontends. See [Management API](guide/management-api.md).

- **Cached, with exact invalidation**

    In-memory or Redis; every write invalidates just the affected entries. See [Caching](guide/caching.md).

- **Pluggable storage**

    SQLAlchemy, SQLModel, Tortoise, Piccolo, Beanie or your own. See [Storage backends](guide/storage-backends.md).

- **Fully typed and async**

    `mypy --strict` clean, no sync DB calls. See the [API reference](api.md).

</div>

Coming from the ABP Framework? See [Coming from ABP](abp.md).
