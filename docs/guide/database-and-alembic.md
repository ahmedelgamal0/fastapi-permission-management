# Database and Alembic

Tables `perm_roles`, `perm_user_roles` and `perm_grants` live in their own `MetaData`. Merge them into yours before autogenerate runs (`migrations/env.py`):

```python
from fastapi_permission_management.stores.sqlalchemy import merge_metadata

merge_metadata(Base.metadata)
target_metadata = Base.metadata
```

`create_all(engine)` is available for quick starts and tests. The stores take an `AsyncSession`, only `flush`, and leave commit to you.

You need an async SQLAlchemy driver (for example `aiosqlite` or `asyncpg`).

## Partial indexes and MySQL

`tenant_id` is NULL for the host. NULLs are not equal in unique indexes, so each uniqueness rule has a partial unique index (`WHERE tenant_id IS NULL`) next to the regular constraint. This works on SQLite and PostgreSQL.

> **MySQL/MariaDB caveat:** they have no partial indexes, so there the database does not enforce host-row uniqueness (the stores still check first).
