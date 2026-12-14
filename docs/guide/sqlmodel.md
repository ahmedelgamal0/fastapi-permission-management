# Using SQLModel

SQLModel is built on SQLAlchemy, and `sqlmodel.ext.asyncio.session.AsyncSession` subclasses SQLAlchemy's `AsyncSession`. The SQLAlchemy backend therefore works with it unchanged: no extra backend, no extra runtime dependency. The stores call `session.execute(...)`, which SQLModel's session inherits; your own code can keep using `session.exec(select(...))`.

```python
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlmodel import SQLModel
from sqlmodel.ext.asyncio.session import AsyncSession

engine = create_async_engine("sqlite+aiosqlite:///app.db")
sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db():
    async with sessions() as session:
        yield session


perms = setup_permissions(app, providers=[...], principal_dependency=..., session_dependency=get_db)
```

## Tables and Alembic

Merge the permission tables into SQLModel's metadata so `create_all` and Alembic autogenerate see them next to your models:

```python
from fastapi_permission_management.stores.sqlalchemy import merge_metadata

merge_metadata(SQLModel.metadata)
```

In `migrations/env.py` set `target_metadata = SQLModel.metadata` after calling `merge_metadata`, and `alembic revision --autogenerate` will include `perm_roles`, `perm_user_roles` and `perm_grants`. See [Database and Alembic](database-and-alembic.md).

## Example and tests

[`examples/09_sqlmodel.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/09_sqlmodel.py) is a `Hero`/`Book` app with a seeded admin and the management API. The backend conformance suite also runs with a SQLModel `AsyncSession` (the `sqlmodel` entry in `tests/backend_conformance.py`). `sqlmodel` is a dev dependency only.
