# fastapi-permission-management

Roles and permissions for FastAPI in the style of the ABP Framework. Permissions are defined in code as groups and trees, and grants are stored per role, user or client, with optional multi-tenancy. Endpoints are protected with a dependency, and an optional router provides the management API. Plug in your existing auth through a single dependency.

> Status: early development. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

```python
@app.post("/books", dependencies=[Depends(require_permission("BookStore.Books.Create"))])
async def create_book(...): ...
```

## Development
```bash
uv sync --all-extras
uv run ruff check . && uv run mypy && uv run pytest
```

## How this repo is built
Work flows through an agent pipeline on GitHub Actions; see [docs/PIPELINE.md](docs/PIPELINE.md).

## SQLAlchemy storage
Tables `perm_roles`, `perm_user_roles` and `perm_grants` live in their own `MetaData`. The stores take an `AsyncSession`, only `flush`, and leave commit to you.

```python
from fastapi_permission_management.stores.sqlalchemy import create_all, merge_metadata

await create_all(engine)            # quick start / tests
```

With Alembic, merge the tables into your metadata before autogenerate runs (`migrations/env.py`):

```python
from fastapi_permission_management.stores.sqlalchemy import merge_metadata

merge_metadata(Base.metadata)
target_metadata = Base.metadata
```

`tenant_id` is NULL for the host. NULLs are not equal in unique indexes, so each uniqueness rule has a partial unique index (`WHERE tenant_id IS NULL`) next to the regular constraint. This works on SQLite and PostgreSQL. MySQL/MariaDB have no partial indexes, so there the database does not enforce host-row uniqueness (the stores still check first).
