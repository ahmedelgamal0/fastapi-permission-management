# Getting started

## Install

```bash
pip install "fastapi-permission-management[sqlalchemy]"      # SQL backend (the default)
pip install fastapi-permission-management                    # core only (no SQLAlchemy; use with InMemory, Beanie, Tortoise or Piccolo)
pip install "fastapi-permission-management[redis]"           # optional Redis cache
pip install "fastapi-permission-management[fastapi-users]"   # optional fastapi-users integration
pip install "fastapi-permission-management[auditlog-fastapi]"   # optional auditlog-fastapi adapter (Python 3.11+)
```

You also need an async SQLAlchemy driver (for example `aiosqlite` or `asyncpg`). Python 3.10+.

!!! note "Upgrading from 0.x"
    SQLAlchemy is no longer a core dependency. SQL users run
    `pip install "fastapi-permission-management[sqlalchemy]"`; without it the SQLAlchemy backend
    (including as the default) raises `ImportError: SqlAlchemyBackend needs SQLAlchemy: pip install
    "fastapi-permission-management[sqlalchemy]"`. See
    [Storage backends](guide/storage-backends.md#upgrading-from-0x).

## A complete app

Save it as `main.py`, run `pip install "fastapi-permission-management[sqlalchemy]" aiosqlite uvicorn`,
then `uvicorn main:app`. This is the same code as the [minimal example](examples.md#01_minimalpy).

```python
--8<-- "examples/01_minimal.py"
```

## Next steps

- [Define a permission tree](guide/defining-permissions.md) and [protect routes](guide/protecting-routes.md).
- Already have users and roles? See [Existing apps](guide/existing-apps.md).
- Browse the [examples](examples.md).
