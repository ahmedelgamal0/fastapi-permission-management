# Piccolo ORM

An optional backend that stores roles, user-role assignments and grants through
[Piccolo](https://piccolo-orm.com/), the async-first ORM and query builder with built-in
migrations.

```bash
pip install "fastapi-permission-management[piccolo]"
```

The core never imports Piccolo: `fastapi_permission_management.PiccoloBackend` is loaded lazily
and raises `ImportError` if the extra is missing. See
[`examples/11_piccolo.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/11_piccolo.py).

## Setup: register the Piccolo app and run the migration

The package ships a Piccolo app (`piccolo_app.py`) with its tables and an initial migration. Add
it to the `APP_REGISTRY` of your `piccolo_conf.py`, next to your own apps:

```python
# piccolo_conf.py
from piccolo.conf.apps import AppRegistry
from piccolo.engine.postgres import PostgresEngine

DB = PostgresEngine(config={"database": "myapp"})

APP_REGISTRY = AppRegistry(
    apps=[
        "myapp.piccolo_app",
        "fastapi_permission_management.stores.piccolo.piccolo_app",
    ]
)
```

Then create the tables with Piccolo's CLI:

```bash
piccolo migrations forwards fastapi_permission_management   # just this app
piccolo migrations forwards all                              # or everything
```

The tables are `perm_roles`, `perm_user_roles` and `perm_grants`. They use the engine from your
`piccolo_conf.py` (found through the `PICCOLO_CONF` environment variable, as for every Piccolo
table). Future schema changes ship as further migrations of the same app, so upgrading the
package and running `piccolo migrations forwards` keeps the tables current.

Then wire the backend:

```python
from fastapi_permission_management import setup_permissions
from fastapi_permission_management.stores.piccolo import PiccoloBackend, transaction_session


async def get_session():
    async with transaction_session() as session:
        yield session


perms = setup_permissions(
    app,
    providers=[...],
    principal_dependency=current_principal,
    backend=PiccoloBackend(),
    session_dependency=get_session,
)
```

For a quick start without migrations you can create the tables yourself:
`await create_db_tables(*TABLES, if_not_exists=True)` with `TABLES` from
`fastapi_permission_management.stores.piccolo`.

## Transactions

Piccolo finds its engine itself, so **`session_dependency` is optional**:

- **Without it** every write is applied immediately. `commit` does nothing and `rollback`
  **cannot undo** anything, so the management router's all-or-nothing `PUT` is not atomic.
- **With `transaction_session`** each request runs in one `engine.transaction()`. The router
  commits on success and rolls back on failure; a normal exit commits what is pending (so your
  own routes' writes persist) and an exception rolls it back. Piccolo keeps the current
  transaction in a context variable, so your own `Table` queries in the same request join it.

**Recommended for the management API.** Without `transaction_session`, `set_roles` is a delete
followed by inserts and `PUT /permissions` applies grants one by one, so a failure part-way is not
rolled back. Use `transaction_session` in production.

**Don't open your own transaction in a route that uses it.** `PiccoloSession.begin()` calls
`engine.transaction(allow_nested=False)`. If the route (or a dependency that runs before
`session_dependency`) already opened a Piccolo transaction on the same engine, it raises
`piccolo.engine.exceptions.TransactionError: A transaction is already active - nested
transactions aren't allowed.` To avoid it, don't wrap the route's queries in
`engine.transaction()`: the request's transaction is already the current one, so your own `Table`
queries join it and commit with it. If you need an inner unit of work, use a savepoint
(`await engine.current_transaction.get().savepoint()`), and make sure `session_dependency`
runs first.

Idempotent writes (a grant that already exists, a taken role name) run in a `SAVEPOINT`, so an
expected unique violation does not abort the PostgreSQL transaction.

`transaction_session(engine=None)` uses the engine of the package's tables; pass an engine to
override it. Use the same engine for your own tables, or they will not share the transaction.

## Uniqueness and tenants

`tenant_id` is `NULL` for the host. NULLs never collide in a unique index and Piccolo has no
composite unique constraints, so each table has a `UNIQUE` `unique_key` column holding the JSON of
the identifying fields (name, provider, user, and a `tenant_key` of `"host"` or `"t:<id>"`). The
stores fill it in; if you write rows yourself use `role_unique_key`, `grant_unique_key` and
`user_role_unique_key` from `fastapi_permission_management.stores.piccolo.models`.

## Testing

Piccolo's SQLite engine opens a connection per query, so use a file (not `:memory:`) in tests.
The package's own tests run the shared backend conformance suite against Piccolo, with and
without transactions, on SQLite and (when `POSTGRES_URL` is set) on PostgreSQL. `is_integrity_error`
is also checked against the real asyncpg `UniqueViolationError`.
