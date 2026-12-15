# MongoDB with Beanie

An optional backend that stores roles, user-role assignments and grants in MongoDB through
[Beanie](https://beanie-odm.dev/), the async ODM for FastAPI. It pairs with fastapi-users'
Beanie adapter ("fastapi-users + MongoDB + permissions").

```bash
pip install "fastapi-permission-management[beanie]"
```

The core never imports Beanie: `fastapi_permission_management.BeanieBackend` is loaded lazily and
raises `ImportError` if the extra is missing. See
[`examples/12_beanie_mongodb.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/12_beanie_mongodb.py).

## Setup: `init_beanie` and indexes

Add the package's documents to the ones you already pass to `init_beanie`:

```python
from beanie import init_beanie
from pymongo import AsyncMongoClient

from fastapi_permission_management import setup_permissions
from fastapi_permission_management.stores.beanie import BeanieBackend, document_models

client = AsyncMongoClient("mongodb://localhost:27017")


@asynccontextmanager
async def lifespan(app):
    await init_beanie(database=client["app"], document_models=[Article, *document_models()])
    yield


perms = setup_permissions(
    app, providers=[...], principal_dependency=current_principal, backend=BeanieBackend()
)
```

`init_beanie` creates the indexes. Collections and unique indexes:

| Collection | Document | Unique index |
|---|---|---|
| `perm_roles` | `RoleDocument` | `(name, tenant_id)` |
| `perm_user_roles` | `UserRoleDocument` | `(user_id, role_name, tenant_id)` |
| `perm_grants` | `PermissionGrantDocument` | `(name, provider_name, provider_key, tenant_id)` |

In MongoDB `null` is a value in a unique index, so `tenant_id=None` (the host) is unique natively
and isolated from every tenant. Do not pass `skip_indexes=True`: the uniqueness (and the
idempotent grants) rely on these indexes.

Role ids are the Mongo `ObjectId`, exposed as a 24-character hex `str`. A `Role.id` that is not an
`ObjectId` (such as the uuid a new `Role` gets by default) is ignored on `add`: the store returns
the role with the id MongoDB assigned.

## Transactions: two modes

Multi-document transactions need a **replica set** (or mongos). The backend's context (`ctx`) is a
MongoDB client session, or `None`.

**With a transaction (replica set).** Use `transaction_session` as the `session_dependency`. Each
request gets a session with a transaction open; the router's `PUT /permissions` and role
rename/delete are atomic.

```python
from fastapi_permission_management.stores.beanie import transaction_session


async def get_session():
    async with transaction_session(client) as session:
        yield session


perms = setup_permissions(
    app,
    providers=[...],
    principal_dependency=current_principal,
    backend=BeanieBackend(),
    session_dependency=get_session,
)
```

`commit` commits and opens a fresh transaction; `rollback` aborts and opens a fresh one;
anything uncommitted when the request ends is aborted. Writes in your own routes join the
transaction only if you pass `session=session` to Beanie calls.

!!! warning "`transaction_session` on a standalone MongoDB"
    Transactions are not supported on a standalone (non-replica-set) server. `transaction_session`
    itself opens without error; the **first operation** inside the session fails with
    `pymongo.errors.OperationFailure` ("Transaction numbers are only allowed on a replica set
    member or mongos"). Through the management API that surfaces as a `500` on the first request.
    Fix it by running a replica set (a single-node one is enough for development, e.g.
    `mongod --replSet rs0` followed by `rs.initiate()`; add `directConnection=true` to the URL
    when connecting to it from outside), or drop `session_dependency` and use the no-transaction
    mode below.

**Without a transaction (standalone server).** Omit `session_dependency`. Every write is applied
immediately, `commit` does nothing and **`rollback` cannot undo anything**. The weaker guarantee:
a failure in the middle of a multi-step request leaves the earlier steps applied. That can leave
names inconsistent (members or grants under a name that no role document has), but never extra
access: the role provider only counts roles assigned through the store if a role of that name
exists in the tenant, so such leftovers grant nothing. The router orders writes to keep the
damage small:

- **Delete a role:** its grants and members are removed first, the role last. A failure leaves a
  role with fewer members.
- **Rename a role:** name clashes are rejected first, then grants (each revoked from the old
  name before it is granted to the new one) and members move to the new name, and the role
  document is renamed last. A failure midway can leave members and grants under the new name
  while only the role with the old name exists. Those members get no permissions from either
  name until it is repaired, and they do not show up under the role in the management API.
  Re-run the rename (the same `PUT /roles/{id}`) to finish it, or reassign the members' roles.
  If you need all-or-nothing, use a replica set.
- **`PUT /users/{id}/roles` (`set_roles`):** without a session it is delete-then-insert. A
  failure between the two leaves the user with fewer roles (possibly none), which fails closed.
  Re-send the request to repair it.
- **A duplicate-key race** (two concurrent inserts) is answered with `False` (grants) or
  `ValueError` (roles, a `409`). Inside a transaction MongoDB aborts the transaction on a
  duplicate-key error, so the request fails and nothing is applied.

## fastapi-users

`PermissionsUserManagerMixin` works with `BeanieUserDatabase`: the Beanie backend needs no
SQLAlchemy session (`requires_session = False`), so set `permissions_module = perms` on the
manager and nothing else. The mixin's hooks use the non-transactional mode.

```python
class UserManager(
    PermissionsUserManagerMixin, ObjectIDIDMixin, BaseUserManager[User, PydanticObjectId]
):
    permissions_module = perms
```

## Testing

`tests/backend_conformance.py` runs the whole backend contract against `beanie` (no transaction)
and `beanie-transactions`. Set `MONGODB_URL` to a replica set to run both for real (CI does:
`mongodb://localhost:27017/?replicaSet=rs0&directConnection=true`). Without it the transactional
runs are skipped with a reason, and the plain run uses `mongomock-motor` when Beanie 1.x is
installed (Beanie 2 uses the PyMongo async driver, which mongomock does not support, so it is
skipped too). The two rollback tests are skipped for the no-transaction mode, by design.
