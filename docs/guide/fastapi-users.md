# fastapi-users

[fastapi-users](https://github.com/fastapi-users/fastapi-users) handles register, login, JWT or cookies and OAuth, but its only authorization is `is_active`, `is_verified` and `is_superuser`. This optional integration adds roles and permissions on top without changing your fastapi-users setup (`pip install "fastapi-permission-management[fastapi-users]"`). The core package never imports fastapi-users; `fastapi_permission_management.contrib.fastapi_users` raises an `ImportError` naming the extra if it is missing. See [`examples/08_fastapi_users.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/08_fastapi_users.py).

```python
from fastapi_permission_management.contrib.fastapi_users import (
    PermissionsUserManagerMixin,
    principal_dependency,
)

perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=principal_dependency(fastapi_users, superuser_role="admin"),
    session_dependency=get_async_session,  # the same dependency your user database uses
    cache=cache,
    role_source="both",
)


class UserManager(PermissionsUserManagerMixin, UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    permissions_cache = cache  # the cache given to setup_permissions


UserManager.permissions_module = perms  # the module setup_permissions returned
```

## `principal_dependency`

`principal_dependency(fastapi_users, *, active=True, verified=False, superuser_role=None, tenant_getter=None, roles_getter=None)` uses `current_user(optional=True, ...)`: anonymous, inactive (`active=True`) and unverified (`verified=True`) users all become `None`, so this package answers 401. `user_id` is `str(user.id)`. `superuser_role="admin"` gives superusers that role; `roles_getter(user)` returns roles you store on the user; `tenant_getter(user)` returns the tenant (fastapi-users has none; default is the host). Roles on the principal count with `role_source="principal"` or `"both"`.

## `PermissionsUserManagerMixin`

Put it before the fastapi-users bases:

- `on_after_register` assigns every role flagged `is_default` in the user's tenant.
- `on_after_delete` removes the user's role assignments and direct (`U`) grants in that tenant and invalidates the cache, so no rows are orphaned.
- Both call `super()`, so your own hooks still run. If you override them in the same class, call `super()` yourself.
- `permissions_module` (the value `setup_permissions` returns) makes the mixin use that module's storage backend, so default roles and delete cleanup work with any backend, for example `InMemoryBackend`. Backends that need no session get a `None` context and ignore the session settings below, and `permissions_cache` defaults to the module's cache. Unset, the SQLAlchemy backend is assumed.
- Settings (class attributes): `permissions_module`, `permissions_tenant_getter`, `permissions_cache`, and `permissions_session_factory` (a callable returning an `AsyncSession`, such as an `async_sessionmaker`). Without a factory the mixin uses `user_db.session` when the user database is `SQLAlchemyUserDatabase`; any other user database needs the factory, otherwise a `RuntimeError` says so.
- **Commits:** the stores only flush, so the mixin commits at the end of each hook (and rolls back on an error). With `user_db.session` that is the session fastapi-users already committed the new user on.

## Failure modes and limits

> **If the permission commit fails inside `on_after_register`, the user already exists.** fastapi-users has created and committed the user before the hook runs, so the request returns 500 and the user has no default roles until fixed. Fix it by re-running the role assignment (for example `PUT /users/{id}/roles`, or your own code using the store) or the seeder.

> **`on_after_delete` only cleans one tenant:** the one returned by `permissions_tenant_getter` (host if none). Apps whose users belong to several tenants must clean the other tenants themselves.
