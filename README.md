# fastapi-permission-management

**ABP-style roles & permissions for FastAPI: define permissions in code, grant them to roles or users, protect routes with one line.**

[![PyPI](https://img.shields.io/pypi/v/fastapi-permission-management)](https://pypi.org/project/fastapi-permission-management/)
[![Python](https://img.shields.io/pypi/pyversions/fastapi-permission-management)](https://pypi.org/project/fastapi-permission-management/)
[![Documentation](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://ahmedelgamal0.github.io/fastapi-permission-management/)
[![CI](https://github.com/ahmedelgamal0/fastapi-permission-management/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedelgamal0/fastapi-permission-management/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/LICENSE)
[![Typed: mypy strict](https://img.shields.io/badge/typed-mypy%20strict-blue.svg)](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/pyproject.toml)

```python
class ReportPermissions(PermissionDefinitionProvider):  # 1. define it in code
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])  # 2. protect it
async def reports() -> dict[str, str]:
    return {"report": "ok"}


# 3. no grant? -> 403 {"detail": "Permission denied."}   (no login? -> 401)
```

## Why this package?

- **Bring your own auth and DB session.** One dependency adapts your user, including [fastapi-users](https://github.com/fastapi-users/fastapi-users) in one line.
- **Permission tree.** `Books` → `Books.Create`: a child needs its parent granted too.
- **Roles, users and clients.** Grants live per provider; any prohibition denies, any grant allows.
- **Multi-tenant.** Host vs tenant data is isolated, and permissions can be host-only or tenant-only.
- **Management API included.** An optional router to list, grant and revoke permissions and manage roles, plus `GET /permissions/me` so a frontend can show or hide UI.
- **Cached, with exact invalidation.** In-memory or Redis; every write invalidates just the affected entries.
- **Fully typed and async.** `mypy --strict` clean, no sync DB calls.

## Install

```bash
pip install "fastapi-permission-management[sqlalchemy]"      # SQL backend (the default)
pip install fastapi-permission-management                    # core only (no SQLAlchemy; use with InMemory, Beanie, Tortoise or Piccolo)
pip install "fastapi-permission-management[redis]"           # optional Redis cache
pip install "fastapi-permission-management[fastapi-users]"   # optional fastapi-users integration
pip install "fastapi-permission-management[auditlog-fastapi]"   # optional auditlog-fastapi adapter (Python 3.11+)
```

You also need an async SQLAlchemy driver (for example `aiosqlite` or `asyncpg`). Python 3.10+.

**Upgrading from 0.x:** SQLAlchemy is no longer a core dependency. SQL users run `pip install "fastapi-permission-management[sqlalchemy]"`; without it, the SQLAlchemy backend (including as the default) raises `ImportError: SqlAlchemyBackend needs SQLAlchemy: pip install "fastapi-permission-management[sqlalchemy]"`. See [Storage backends](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/storage-backends.md#upgrading-from-0x).

## Quick start

A complete app on SQLite. Save it as `main.py`, run `pip install "fastapi-permission-management[sqlalchemy]" aiosqlite uvicorn`, then `uvicorn main:app`.

```python
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite:///./app.db")
sessions = async_sessionmaker(engine, expire_on_commit=False)


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def current_principal(x_roles: str | None = Header(default=None)) -> CurrentPrincipal | None:
    if x_roles is None:  # fake auth: trust the header. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id="demo", roles=[r.strip() for r in x_roles.split(",")])


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)  # use Alembic in production
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # the "admin" role gets every permission
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",  # roles come from the principal (here: the X-Roles header)
)


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
async def reports() -> dict[str, str]:
    return {"report": "ok"}
```

Run it and try it:

```bash
uvicorn main:app
curl -i localhost:8000/reports                        # 401 {"detail":"Not authenticated."}
curl -i -H "X-Roles: viewer" localhost:8000/reports   # 403 {"detail":"Permission denied."}
curl -i -H "X-Roles: admin" localhost:8000/reports    # 200 {"report":"ok"}
```

## Using fastapi-users?

```python
from fastapi_permission_management.contrib.fastapi_users import (
    PermissionsUserManagerMixin,
    principal_dependency,
)

perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=principal_dependency(fastapi_users, superuser_role="admin"),
    session_dependency=get_async_session,
    role_source="both",
)


class UserManager(PermissionsUserManagerMixin, UUIDIDMixin, BaseUserManager[User, uuid.UUID]): ...
```

The mixin assigns default roles on register and cleans up on delete. See
[example 08](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/08_fastapi_users.py)
and the [fastapi-users guide](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/fastapi-users.md).

## Examples

Each one is a single runnable file, tested in CI. Header auth in them is for demos only.

| Example | What it shows |
|---|---|
| [`01_minimal.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/01_minimal.py) | The smallest app: one permission, roles from the principal, one protected route |
| [`02_bookstore.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/02_bookstore.py) | A permission tree, roles in the DB, a seeded admin, the management API and a cache |
| [`03_existing_app_jwt.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/03_existing_app_jwt.py) | Dropping permissions into an app that already uses JWTs |
| [`04_multi_tenant.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/04_multi_tenant.py) | Host vs tenants: HOST-only and TENANT-only permissions, per-tenant isolation |
| [`05_user_grants.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/05_user_grants.py) | Granting to one user on top of role grants, and revoking |
| [`06_ui_flags.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/06_ui_flags.py) | Permission flags for a frontend, and checks inside a route |
| [`07_decorators_and_any.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/07_decorators_and_any.py) | `@permission_required`, `require_any_permission`, `require_all=False` |
| [`08_fastapi_users.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/08_fastapi_users.py) | Roles on top of fastapi-users: register, 403, an admin assigns a role, 200 |
| [`13_existing_api_keys.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/13_existing_api_keys.py) | API keys you already have, plugged in as clients ([guide](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/api-keys.md)) |
| [`14_api_keys.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/14_api_keys.py) | Built-in API keys: create, grant, use, revoke |
| [`15_audit_log.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/15_audit_log.py) | Permission events in auditlog-fastapi's audit log (Python 3.11+, [guide](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/events-and-audit.md)) |

## How it works

```text
request -> require_permission -> checker -> value providers (User, Role, Client)
                                               -> grants store + cache -> allow / deny
```

- A permission must be defined and enabled, and its multi-tenancy side must match the context.
- Its parent must also be granted.
- Any prohibition denies, otherwise any grant allows.
- The provider chain order is User, Role, Client. Unknown names raise `PermissionNotDefinedError`.

The full design is in [ARCHITECTURE.md](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/ARCHITECTURE.md).

## Coming from ABP?

| ABP | This package |
|---|---|
| `PermissionDefinitionProvider` | `PermissionDefinitionProvider` subclass with `define(ctx)` |
| `PermissionGroupDefinition` / `PermissionDefinition` (children, `MultiTenancySides`, `IsEnabled`) | `PermissionGroup` / `PermissionDefinition` with `add_child()`, `multi_tenancy_side`, `is_enabled` |
| `IPermissionDefinitionManager` | `PermissionDefinitionManager` |
| `PermissionGrant` (Name, ProviderName, ProviderKey, TenantId) | `PermissionGrant` / `perm_grants` table |
| `Role`/`User`/`ClientPermissionValueProvider` | Same-named value providers in a chain |
| `IPermissionChecker.IsGrantedAsync` | `PermissionChecker.is_granted()` / `is_granted_many()` |
| `[Authorize("X")]` | `Depends(require_permission("X"))` / `@permission_required("X")` |
| `IPermissionManager` | `PermissionManager` (`get_all`, `set`, `grant`, `revoke`) |
| `IdentityRole` (IsStatic, IsDefault, IsPublic) | `Role` / `perm_roles` with `is_static`, `is_default`, `is_public` |
| `ICurrentUser` / `ICurrentTenant` | `CurrentPrincipal`, returned by your own dependency |
| Permission cache | `InMemoryPermissionCache`, `RedisPermissionCache` |
| `PermissionManagementAppService` | The router from `perms.router` |
| Data seed contributor | `PermissionDataSeeder` |

## Documentation

Read the full documentation site: <https://ahmedelgamal0.github.io/fastapi-permission-management/>
- [Defining permissions](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/defining-permissions.md)
- [Protecting routes](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/protecting-routes.md): decorators, service checks, startup scan, mounted sub-apps
- [Existing apps](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/existing-apps.md): `role_source`
- [Seeding](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/seeding.md)
- [Management API](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/management-api.md): endpoints and a security note
- [Multi-tenancy](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/multi-tenancy.md)
- [Storage backends](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/storage-backends.md): SQLAlchemy, in-memory, writing your own
- [Database and Alembic](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/database-and-alembic.md)
- [Caching](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/caching.md)
- [fastapi-users](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/fastapi-users.md)
- [Events and audit log](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/guide/events-and-audit.md): handlers for every change, optional auditlog-fastapi adapter

## Contributing

```bash
uv sync --all-extras
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

`pytest` enforces a coverage floor, set with `--cov-fail-under` in `pyproject.toml`, so a run that drops coverage fails; a run over a subset of the suite needs `--cov-fail-under=0`.

Work flows through an agent pipeline on GitHub Actions; see
[PIPELINE.md](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/docs/PIPELINE.md).
Only humans merge pull requests and push release tags.

## License

[MIT](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/LICENSE)
