# fastapi-permission-management

Roles and permissions for FastAPI in the style of the [ABP Framework](https://abp.io). Permissions are defined in code as groups and trees, and grants are stored per role, user or client, with optional multi-tenancy. Endpoints are protected with a dependency, and an optional router provides the management API. Plug in your existing auth through a single dependency.

The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Install

```bash
pip install fastapi-permission-management
pip install "fastapi-permission-management[redis]"   # optional Redis cache
```

You also need an async SQLAlchemy driver (for example `aiosqlite` or `asyncpg`). Python 3.10+.

## Quick start

A complete app on SQLite. Save it as `main.py` and run `pip install fastapi-permission-management aiosqlite uvicorn`, then `uvicorn main:app`. Send `X-User: admin` for the seeded admin and `X-User: alice` for a user without grants.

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
from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyUserRoleStore, create_all

engine = create_async_engine("sqlite+aiosqlite:///./app.db")
sessions = async_sessionmaker(engine, expire_on_commit=False)


class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("BookStore", display_name="Book Store")
        books = group.add_permission("BookStore.Books", display_name="Books")
        books.add_child("BookStore.Books.Create", display_name="Create books")


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


async def current_principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    # Demo auth: trust a header. Return your real authenticated user here.
    return CurrentPrincipal(user_id=x_user) if x_user else None


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)  # use Alembic in production
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # "admin" role gets every permission
        await SqlAlchemyUserRoleStore(session).set_roles("admin", None, ["admin"])
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="store",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/books", dependencies=[Depends(require_permission("BookStore.Books"))])
async def list_books() -> list[str]:
    return ["Dune"]


@app.post("/books", dependencies=[Depends(require_permission("BookStore.Books.Create"))])
async def create_book(title: str) -> dict[str, str]:
    return {"title": title}
```

Open `/docs` to call the management endpoints. Runnable, tested examples live in the [`examples/`](examples) gallery (see its [README](examples/README.md)): start with `01_minimal.py`, then `02_bookstore.py` (a new app, SQLite) and `03_existing_app_jwt.py` (drop-in for an app with JWT auth).

## Defining permissions

Subclass `PermissionDefinitionProvider`, as ABP's `PermissionDefinitionProvider`. Names are dotted strings (`Group.Entity.Action`); an undefined name raises `PermissionNotDefinedError`.

```python
from fastapi_permission_management import MultiTenancySide, PermissionDefinitionProvider


class Perms:  # constants avoid typos
    BOOKS = "BookStore.Books"
    BOOKS_CREATE = "BookStore.Books.Create"
    BOOKS_DELETE = "BookStore.Books.Delete"


class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx):
        group = ctx.add_group("BookStore", display_name="Book Store")
        books = group.add_permission(Perms.BOOKS)
        books.add_child(Perms.BOOKS_CREATE)
        books.add_child(Perms.BOOKS_DELETE, multi_tenancy_side=MultiTenancySide.HOST)
```

Rules (as in ABP): a permission must be defined and enabled (`is_enabled`), its side must match the context, and its parent must also be granted. Any prohibition denies, otherwise any grant allows; the chain order is User, Role, Client.

## Protecting routes

```python
@app.post("/books", dependencies=[Depends(require_permission(Perms.BOOKS_CREATE))])
async def create_book(): ...


@app.get("/books/export")  # decorator form, placed below the route decorator
@permission_required(Perms.BOOKS, Perms.BOOKS_CREATE, require_all=False)
async def export(): ...
```

`require_permission` returns the principal, so it can also be used as a parameter dependency. It answers 401 without an authenticated principal and 403 when the check fails. In service code use the checker:

```python
async def view(principal=Depends(current_principal), checker=Depends(get_permission_checker)):
    can_create = await checker.is_granted(principal, Perms.BOOKS_CREATE)
```

**Startup scan.** Routes are scanned for undefined permission names in the app lifespan. If you run with `lifespan="off"`, or use a `TestClient` without a `with` block (no lifespan runs), call it yourself:

```python
perms.validate_routes(app)  # raises RoutePermissionError naming every bad route
```

**Mounted sub-apps.** A sub-app mounted with `app.mount(...)` does not inherit `dependency_overrides` or `app.state`. Call `setup_permissions` on the sub-app too (with its own or the same providers).

## Existing apps

Keep your own auth and database session. Adapt your user to a `CurrentPrincipal` and hand over both dependencies:

```python
async def current_principal(user=Depends(get_current_user)) -> CurrentPrincipal:
    return CurrentPrincipal(user_id=str(user.id), roles=user.role_names, tenant_id=user.tenant_id)


perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
)
```

`role_source` chooses where roles come from: `"principal"` (the principal's `roles`, for example a JWT claim; default), `"store"` (the package's `perm_user_roles` table) or `"both"`. See `examples/03_existing_app_jwt.py`.

## Seeding

`PermissionDataSeeder` creates the static roles (`admin` by default) and grants admin every permission whose multi-tenancy side matches the seeded context. It is idempotent: a second run changes nothing, so call it on every startup or after adding permissions. It only flushes; you commit.

```python
async with sessions() as session:
    result = await perms.create_seeder(session, static_roles=["auditor"]).seed()  # host
    await perms.create_seeder(session).seed(tenant_id="acme")  # one tenant
    await session.commit()
```

Without a `PermissionsModule` build it directly: `PermissionDataSeeder(definitions, role_store, grant_store, cache)`.

## Management API

`include_router(perms.router, prefix=...)` adds (each endpoint is protected by the built-in `PermissionManagement.*` permissions):

| Endpoint | Needs | |
|---|---|---|
| `GET /permissions?provider_name=R&provider_key=admin` | `PermissionManagement.Grants` | Permission tree with `is_granted` and `granted_providers`; 422 for an unknown provider |
| `PUT /permissions?provider_name=R&provider_key=admin` | `PermissionManagement.Grants` | Body `[{name, is_granted}]`, all or nothing |
| `GET /roles`, `POST /roles`, `PUT /roles/{id}`, `DELETE /roles/{id}` | `PermissionManagement.Roles[.Create/.Update/.Delete]` | Static roles cannot be renamed or deleted |
| `GET /users/{id}/roles`, `PUT /users/{id}/roles` | `Roles` / `Roles.Update` | Only when `role_source` is `"store"` or `"both"` |

Provider names are `U` (user), `R` (role) and `C` (client). The permission tree hides disabled and side-mismatched permissions together with their children.

> **Security:** `PUT /users/{id}/roles` only needs `PermissionManagement.Roles.Update`. Anyone holding it can assign any role, including `admin`, to anyone, themselves included. This matches ABP. Grant it only to admins.

## Multi-tenancy

`tenant_id: str | None` is on every principal, grant and role; `None` is the host. Host and tenant data are isolated, and the management API only sees the calling principal's tenant. Each permission declares `multi_tenancy_side` (`HOST`, `TENANT` or `BOTH`): a host-only permission is denied inside a tenant, cannot be granted there, and is hidden from the tenant's permission tree. Seed each tenant with `seed(tenant_id=...)`.

## Alembic

Tables `perm_roles`, `perm_user_roles` and `perm_grants` live in their own `MetaData`. Merge them into yours before autogenerate runs (`migrations/env.py`):

```python
from fastapi_permission_management.stores.sqlalchemy import merge_metadata

merge_metadata(Base.metadata)
target_metadata = Base.metadata
```

`create_all(engine)` is available for quick starts and tests. The stores take an `AsyncSession`, only `flush`, and leave commit to you.

`tenant_id` is NULL for the host. NULLs are not equal in unique indexes, so each uniqueness rule has a partial unique index (`WHERE tenant_id IS NULL`) next to the regular constraint. This works on SQLite and PostgreSQL. MySQL/MariaDB have no partial indexes, so there the database does not enforce host-row uniqueness (the stores still check first).

## Caching

Grant decisions are cached per `(provider_name, provider_key, tenant_id)` and invalidated by every write through `PermissionManager` and the management API.

```python
from fastapi_permission_management import InMemoryPermissionCache, RedisPermissionCache

setup_permissions(..., cache=InMemoryPermissionCache(ttl=300))
setup_permissions(..., cache=RedisPermissionCache.from_url("redis://localhost:6379/0", ttl=300))
```

Without `cache`, every check reads the database. If you write grants with the stores directly (bypassing the manager), invalidate the cache yourself; the seeder invalidates for you.

## ABP concepts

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
| Permission cache | `PermissionCache`: `InMemoryPermissionCache`, `RedisPermissionCache` |
| `PermissionManagementAppService` | The router from `perms.router` |
| Data seed contributor (admin gets every permission) | `PermissionDataSeeder` |

## Development

```bash
uv sync --all-extras
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

Work flows through an agent pipeline on GitHub Actions; see [docs/PIPELINE.md](docs/PIPELINE.md).
