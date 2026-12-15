# Storage backends

Where grants, roles and user-role assignments live is a pluggable **backend**. The checker,
manager, seeder and management router only talk to the `StorageBackend` protocol, never to an
ORM.

## Choosing a backend

| Backend | Use it for | `session_dependency` |
|---|---|---|
| `SqlAlchemyBackend()` (default) | Production with SQLAlchemy 2.0 async | required, yields the app's `AsyncSession` |
| `BeanieBackend()` | MongoDB via Beanie ([guide](beanie-mongodb.md)) | optional: a client session for transactions |
| `TortoiseBackend()` | Tortoise ORM ([guide](tortoise.md)) | optional: `transaction_session` for atomic requests |
| `PiccoloBackend()` | Piccolo ORM ([guide](piccolo.md)) | optional: `transaction_session` for atomic requests |
| `InMemoryBackend()` | Tests and prototypes | optional |

```python
from fastapi_permission_management import InMemoryBackend, SqlAlchemyBackend, setup_permissions

# Default: existing apps do not change.
setup_permissions(
    app, providers=[...], principal_dependency=current_principal, session_dependency=get_db
)

# Explicit, no session needed:
perms = setup_permissions(
    app, providers=[...], principal_dependency=current_principal, backend=InMemoryBackend()
)
```

`session_dependency` yields the backend **context** (`ctx`): an `AsyncSession` for SQLAlchemy,
`None` (the default) or a transaction handle for backends with a global connection.
Everything that took a session (`create_checker`, `create_manager`, `create_seeder`,
`create_role_store`, `create_user_role_store`) takes that `ctx`.

`InMemoryBackend` keeps data on the instance. `commit` snapshots it and `rollback` restores the
last snapshot, so the router's all-or-nothing updates work. After seeding or granting outside
the router, call `await perms.backend.commit(None)`; otherwise a later rollback discards it. It
has no isolation between concurrent requests.

## Writing a custom backend

Implement the three store protocols from `fastapi_permission_management.stores.base`
(`PermissionGrantStore`, `RoleStore`, `UserRoleStore`) and a backend that hands them out:

```python
from fastapi_permission_management import StorageBackend


class MyBackend:  # structurally a StorageBackend[MyCtx]
    #: True if setup_permissions must be given a session_dependency (it raises ValueError
    #: at setup otherwise). SqlAlchemyBackend is True, InMemoryBackend is False.
    requires_session = True

    def grant_store(self, ctx: MyCtx) -> PermissionGrantStore:
        return MyGrantStore(ctx)

    def role_store(self, ctx: MyCtx) -> RoleStore:
        return MyRoleStore(ctx)

    def user_role_store(self, ctx: MyCtx) -> UserRoleStore:
        return MyUserRoleStore(ctx)

    async def commit(self, ctx: MyCtx) -> None:
        await ctx.commit()

    async def rollback(self, ctx: MyCtx) -> None:
        await ctx.rollback()
```

Rules the package relies on:

- Stores **write but do not commit**; the package calls `backend.commit(ctx)` after a
  successful unit of work and `backend.rollback(ctx)` when it must be undone. Backends with
  autocommit semantics must still make `rollback` undo the writes of the current request
  (a transaction handle is the usual way).
- `tenant_id=None` is the host and is isolated from every tenant.
- `add` is idempotent (grants) or raises `ValueError` on a duplicate name (roles).
- Deleting or renaming a role is cascaded by the router through the stores
  (`delete_all_for_provider`, `remove_role_from_all_users`, `rename_role`).

Pass it with `setup_permissions(..., backend=MyBackend(), session_dependency=get_ctx)`.

## Run the conformance suite

`tests/backend_conformance.py` holds one set of contract tests (grants, roles, user roles,
tenant isolation, idempotency, rename and delete cascades, commit and rollback, and the
management router end to end). Add your backend to `BACKENDS` there:

```python
@asynccontextmanager
async def _my_backend() -> AsyncIterator[BackendHandle]:
    ...  # set up a test database
    yield BackendHandle(MyBackend(), get_ctx, open_ctx)


BACKENDS["mine"] = _my_backend
```

`open_ctx` opens a fresh context; the suite uses a new one to check that committed data is
visible and rolled-back data is gone. `uv run pytest tests/test_backend_conformance.py` must
pass.

SQL backends also run against PostgreSQL when `POSTGRES_URL` is set (for example
`postgresql+asyncpg://fpm:fpm@localhost:5432/fpm`): `sqlalchemy-postgres`, `sqlmodel-postgres`,
`tortoise-postgres*` and `piccolo-postgres*`. Each test creates and drops its own database, and
the entries skip with a reason when the variable is missing. PostgreSQL aborts the whole open
transaction when a statement fails, so a store that swallows an expected unique violation must run
the insert in a savepoint (`begin_nested()` in SQLAlchemy). A SQL backend's `add` must pass
`tests/test_postgres_transactions.py`.

## Upgrading to 1.0

SQLAlchemy is becoming an optional extra, so users of other backends (Beanie, Tortoise, Piccolo) don't have to install it.

**Now (0.3.x), nothing breaks.** There is a new `[sqlalchemy]` extra, but SQLAlchemy is still a core dependency, so a plain `pip install fastapi-permission-management` keeps working. `import fastapi_permission_management` no longer imports `sqlalchemy`: `fastapi_permission_management.SqlAlchemyBackend` is loaded lazily. `SqlAlchemyBackend` is still the default backend.

**What to do:** if you use the SQL backend, change your install to

```bash
pip install "fastapi-permission-management[sqlalchemy]"
```

**In 1.0.0 (breaking):** `sqlalchemy` leaves the core dependencies. Using `SqlAlchemyBackend` (explicitly or as the default) without SQLAlchemy installed raises an `ImportError` naming the extra.

**Why no runtime warning?** pip does not record which extras were requested in the installed metadata, so the package cannot tell `pip install pkg[sqlalchemy]` from `pip install pkg`. A warning would fire for people who already did the right thing, so the notice lives in the docs and release notes instead.
