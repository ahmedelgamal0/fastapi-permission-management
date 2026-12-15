# Tortoise ORM

An optional backend that stores roles, user-role assignments and grants through
[Tortoise ORM](https://tortoise.github.io/), the async ORM with Django-style models.

```bash
pip install "fastapi-permission-management[tortoise]"
```

The core never imports Tortoise: `fastapi_permission_management.TortoiseBackend` is loaded lazily
and raises `ImportError` if the extra is missing. See
[`examples/10_tortoise.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/10_tortoise.py).

## Setup: register the models

Add the package's models module to the `modules` of your Tortoise config, next to your own:

```python
from tortoise import Tortoise

from fastapi_permission_management import setup_permissions
from fastapi_permission_management.stores.tortoise import (
    MODELS_MODULE,  # "fastapi_permission_management.stores.tortoise.models"
    TortoiseBackend,
    transaction_session,
)

TORTOISE_ORM = {
    "connections": {"default": "sqlite://db.sqlite3"},
    "apps": {
        "models": {
            "models": ["myapp.models", MODELS_MODULE, "aerich.models"],
            "default_connection": "default",
        }
    },
}


@asynccontextmanager
async def lifespan(app):
    await Tortoise.init(config=TORTOISE_ORM)
    yield
    await Tortoise.close_connections()


async def get_session():
    async with transaction_session() as session:
        yield session


perms = setup_permissions(
    app,
    providers=[...],
    principal_dependency=current_principal,
    backend=TortoiseBackend(),
    session_dependency=get_session,
)
```

Tortoise uses a global connection, so **`session_dependency` is optional** (see transactions
below). Tables created by the package:

| Table | Model | Unique on |
|---|---|---|
| `perm_roles` | `RoleModel` | `(name, tenant_key)` |
| `perm_user_roles` | `UserRoleModel` | `(user_id, tenant_key, role_name)` |
| `perm_grants` | `PermissionGrantModel` | `(name, provider_name, provider_key, tenant_key)` |

The columns match the SQLAlchemy tables, plus one: `tenant_key`.

### Uniqueness when `tenant_id` is NULL

`tenant_id` is `NULL` for the host, and SQL does not treat two NULLs as equal in a unique
constraint. Instead of partial indexes (which MySQL lacks) the models keep a NOT NULL
`tenant_key` column: `"host"` for the host, `"t:<tenant_id>"` for a tenant. All unique
constraints use it, so host uniqueness is enforced by the database on every backend Tortoise
supports. The stores fill it in; if you write rows yourself use
`fastapi_permission_management.stores.tortoise.tenant_key(tenant_id)`.

## Transactions

The backend's context (`ctx`) is a `TortoiseSession`, or `None`.

**With a transaction (recommended).** Use `transaction_session` as the `session_dependency`. Each
request runs in one `in_transaction()`:

- `commit` commits and opens a fresh transaction; `rollback` rolls back and opens a fresh one.
- When the request ends normally, anything pending is committed; if it raises (including an
  `HTTPException`), it is rolled back, the same as `in_transaction()` itself.
- The router's `PUT /permissions` (grant a list of permissions) applies every change in the
  request's transaction and commits once at the end. If any item fails (for example an unknown
  permission name) the router calls `rollback` and nothing is applied. Role rename and delete are
  atomic the same way.
- Your own routes can use Tortoise models normally inside the request: the transaction is the
  current connection for the request, so their writes join it and commit with it.

**Use `transaction_session` in production.** Without it, the management API's `PUT /permissions`
is not atomic: grants are applied one by one, so a failure part-way leaves the earlier ones in
place. Pass `transaction_session("name")` if your models use a connection other than `default`.

Idempotent writes (adding a grant that already exists, or a role whose name is taken) run in a
`SAVEPOINT` inside the transaction. On PostgreSQL a failed statement aborts the whole open
transaction (`current transaction is aborted`); the savepoint keeps it usable.

**Without a transaction.** Omit `session_dependency`. Every write is applied immediately, `commit`
does nothing and **`rollback` cannot undo anything**: a failure in the middle of a multi-step
request leaves the earlier steps applied. The router orders its writes so that failure fails
closed (see [MongoDB with Beanie](beanie-mongodb.md#transactions-two-modes) for the same rules).
Use this only for seeding scripts or tests.

SQLite note: it has one connection, which an open transaction holds. Do not use the backend with
`ctx=None` from inside a request that has a transaction open, or the two wait on each other.

## Migrations with Aerich

[Aerich](https://github.com/tortoise/aerich) is Tortoise's migration tool. Put the package's
models module in the `models` list of the config Aerich reads (as in `TORTOISE_ORM` above), then:

```bash
pip install aerich
aerich init -t myapp.settings.TORTOISE_ORM   # once; creates pyproject config and migrations/
aerich init-db                               # first time: creates tables and the first migration
aerich migrate --name add_permissions        # later model changes, e.g. after upgrading the package
aerich upgrade                               # apply
```

`aerich init-db` includes the three `perm_*` tables because their models module is part of the
config. After upgrading `fastapi-permission-management`, run `aerich migrate` and `aerich
upgrade` to pick up any model change, and review the generated file before applying it. In
development `Tortoise.generate_schemas()` is enough; don't use it together with Aerich.

## fastapi-users

`PermissionsUserManagerMixin` needs no SQLAlchemy session with this backend
(`requires_session = False`): set `permissions_module = perms` on the manager. Its hooks use the
non-transactional mode.

## Testing

`tests/backend_conformance.py` runs the whole backend contract against `tortoise` (no transaction)
and `tortoise-transactions` on SQLite, and against `tortoise-postgres` and
`tortoise-postgres-transactions` when `POSTGRES_URL` is set (for example
`postgresql+asyncpg://fpm:fpm@localhost:5432/fpm`; every test gets its own database, and the
tests skip with a reason without it). The two rollback tests are skipped for the no-transaction
mode, by design.
