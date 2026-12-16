# Architecture: `fastapi-permission-management` — ABP-style roles & permissions for FastAPI

## Context
You want a reusable Python package that adds roles and permissions to new or existing FastAPI apps and works the way ABP Framework does:
- Permissions are **defined in code** as groups and a parent/child tree.
- **Grants** are stored in the database for a *provider*: a role (`R`), a user (`U`) or a client (`C`).
- A **chain of value providers** decides whether a permission is granted.
- Endpoints are protected declaratively.
- An optional **management API** handles grants and roles.

Decisions made:
- Storage: SQLAlchemy 2.0 async (optional `[sqlalchemy]` extra, the lazy default backend), behind abstract store interfaces.
- Multi-tenancy: optional `tenant_id`, with each permission declaring its side (host, tenant or both).
- Current user: supplied by the app through its own dependency, so the package works with any auth.
- Management API: an optional, includable router.

There is no existing code, so this is a new project, distributed as `fastapi-permission-management` (import name `fastapi_permission_management`; `fastapi-permissions` is taken on PyPI).

## ABP concepts and how they map
| ABP | This package |
|---|---|
| `PermissionDefinitionProvider` | `PermissionDefinitionProvider` subclass with `define(ctx)` |
| `PermissionGroupDefinition` / `PermissionDefinition` (children, `MultiTenancySides`, `IsEnabled`) | `PermissionGroup` / `PermissionDefinition` dataclasses, with `add_child()`, `multi_tenancy_side`, `is_enabled` |
| `IPermissionDefinitionManager` | `PermissionDefinitionManager` registry |
| `PermissionGrant` (Name, ProviderName, ProviderKey, TenantId) | `PermissionGrantModel` table |
| `RolePermissionValueProvider`, `UserPermissionValueProvider`, `ClientPermissionValueProvider` | Same-named classes in a pluggable chain |
| `IPermissionChecker.IsGrantedAsync` | `PermissionChecker.is_granted()` / `is_granted_many()` |
| `[Authorize("X")]` | `Depends(require_permission("X"))` and the `@permission_required("X")` decorator |
| `IPermissionManager` (Get/Set for a provider) | `PermissionManager.get_all()`, `.set()`, `.grant()`, `.revoke()` |
| `IdentityRole` (IsStatic, IsDefault, IsPublic) | `RoleModel` with `is_static`, `is_default`, `is_public` |
| `ICurrentUser` / `ICurrentTenant` | `CurrentPrincipal` dataclass returned by the app's dependency |
| Permission cache | `PermissionCache` interface: in-memory default, optional Redis |
| Data seed (admin gets every permission) | `PermissionDataSeeder` |

## Package layout
```
fastapi-permission-management/
  pyproject.toml            # hatchling; deps: fastapi, pydantic>=2; extras: [sqlalchemy], [redis], [fastapi-users], ...
  README.md
  src/fastapi_permission_management/
    __init__.py             # public API re-exports
    definitions.py          # PermissionGroup, PermissionDefinition, MultiTenancySide, PermissionDefinitionProvider
    definition_manager.py   # registry: collects providers, flattens the tree, validates duplicate names
    principal.py            # CurrentPrincipal(user_id, roles, tenant_id, client_id, extra claims)
    value_providers.py      # PermissionValueProvider ABC; Role/User/Client providers; PermissionGrantResult (Granted/Prohibited/Undefined)
    checker.py              # PermissionChecker: walks the chain, checks parent permission, side and is_enabled; batch check
    manager.py              # PermissionManager: grant/revoke/set per (provider_name, provider_key, tenant_id); invalidates cache
    stores/
      base.py               # PermissionGrantStore, RoleStore, UserRoleStore protocols
      sqlalchemy/
        models.py           # tables: perm_roles, perm_user_roles, perm_grants (unique on name+provider_name+provider_key+tenant_id)
        stores.py           # async implementations taking an AsyncSession
        backend.py          # SqlAlchemyBackend: the default StorageBackend
      backend.py            # StorageBackend protocol (stores + commit/rollback) and InMemoryBackend
      memory.py             # in-memory stores for tests and prototypes
    cache.py                # PermissionCache ABC, InMemoryPermissionCache (TTL), RedisPermissionCache (extra)
    dependencies.py         # require_permission(*names, require_all=True), require_any_permission, get_permission_checker
    decorators.py           # @permission_required for routes that prefer decorators
    setup.py                # PermissionsModule / setup_permissions(app, ...) wiring everything to app.state
    seed.py                 # seed static roles and grant all permissions to admin
    api/
      router.py             # get_permissions_router(): the management endpoints below
      schemas.py            # Pydantic DTOs, shaped like ABP's GetPermissionListResultDto
    events.py               # typed events, EventBuffer (flushed only after commit), EventDispatcher (handler errors are logged)
    contrib/fastapi_users.py  # optional [fastapi-users] extra: principal_dependency, PermissionsUserManagerMixin
    contrib/auditlog_fastapi.py  # optional [auditlog-fastapi] extra (Python 3.11+): event handler enriching the request's audit entry
    exceptions.py           # PermissionNotDefinedError, AuthorizationError mapped to 403
  tests/
  examples/
    01_minimal.py ... 08_fastapi_users.py   # numbered gallery, see examples/README.md
    02_bookstore.py         # new-app example
    03_existing_app_jwt.py  # drop-in example for an app with existing JWT auth
```

## Core design

**1. Definitions in code, like ABP**
```python
class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx):
        g = ctx.add_group("BookStore", display_name="Book Store")
        books = g.add_permission("BookStore.Books", display_name="Books")
        books.add_child("BookStore.Books.Create")
        books.add_child("BookStore.Books.Delete", multi_tenancy_side=MultiTenancySide.HOST)
```
Constants classes (`class Perms: BOOKS_CREATE = "BookStore.Books.Create"`) are recommended in the README.

**2. Integration with an existing app (about 5 lines)**
```python
async def current_principal(user=Depends(get_current_user)) -> CurrentPrincipal:
    return CurrentPrincipal(user_id=str(user.id), roles=user.role_names, tenant_id=user.tenant_id)

perms = setup_permissions(app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,          # the app's own AsyncSession dependency
    cache=InMemoryPermissionCache(ttl=300))
app.include_router(perms.router, prefix="/api/permission-management")   # optional

@app.post("/books", dependencies=[Depends(require_permission("BookStore.Books.Create"))])
```
- Roles come from **either** the principal's roles (from a JWT claim) **or** the package's `perm_user_roles` table. This is chosen with `role_source="principal" | "store" | "both"`, so apps that already have roles keep them. Role names read from the store only count if a role of that name exists in the principal's tenant (one batched `RoleStore.get_existing_names` per check), so a half-finished rename or delete on a backend without transactions grants nothing. Principal roles are not checked.
- `checker.is_granted()` can be used inside service code for conditional UI flags or data filtering.

**3. Evaluation rules (match ABP)**
- The permission must be defined and enabled. An undefined name raises an error at startup when routes are scanned, and also at runtime.
- The permission's multi-tenancy side must match the current context (whether `tenant_id` is set).
- If a permission has a parent, the parent must also be granted.
- Providers are evaluated in chain order. Any `Prohibited` result denies access, otherwise any `Granted` result grants it. The default order is User, then Role, then Client.
- Results are cached per (provider_name, provider_key, tenant_id, permission) and invalidated on every write through `PermissionManager`.

**4. Management router endpoints (each one protected)**
- `GET  /permissions?provider_name=R&provider_key=admin`: the permission tree for that provider with `is_granted` and `granted_providers` (the same shape as ABP's UI).
- `PUT  /permissions?provider_name=R&provider_key=admin`: body `[{name, is_granted}]`.
- `GET/POST/PUT/DELETE /roles`: static roles cannot be renamed or deleted.
- `GET/PUT /users/{user_id}/roles`: only when `role_source` includes the store.
- The router's own permissions are defined by a built-in provider: `PermissionManagement.Roles.*` and `PermissionManagement.Grants`.

**5. Migrations**
Models use a separate `MetaData`, which can also be merged into the app's `Base.metadata`. The README shows how to include them in Alembic autogenerate, and `create_all` is provided for quick starts.

## Implementation order
1. Scaffold the project, `pyproject.toml` and tooling (ruff, mypy, pytest, pytest-asyncio).
2. `definitions.py` and `definition_manager.py`, with tests.
3. Store protocols, the in-memory store, then the SQLAlchemy models and stores.
4. Value providers, `checker.py` and the cache, with tests covering the parent rule, prohibition, tenant side and caching.
5. `manager.py` (grant/revoke/set, plus cache invalidation).
6. `dependencies.py`, `decorators.py` and `setup.py`.
7. The management router and schemas.
8. The seeder, the examples and the README.

## Verification
- `pytest` with SQLite (aiosqlite) for the store tests, plus in-memory tests for the checker logic.
- Integration tests use `httpx.AsyncClient` against the examples (`examples/02_bookstore.py` and the rest of the gallery, loaded with `importlib`). They check that a user without a grant gets 403, that granting through the management API returns 200, that revoking returns 403 again (proving the cache was invalidated), that a child is denied while its parent is not granted, and that a host-only permission is denied inside a tenant.
- Run `uvicorn examples.02_bookstore:app` and use `/docs` to call the management endpoints manually.
- `ruff check` and `mypy --strict src/` pass.
