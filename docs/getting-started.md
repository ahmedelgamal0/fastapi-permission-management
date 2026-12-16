# Getting started

## Install

```bash
pip install "fastapi-permission-management[sqlalchemy]"      # SQL backend (the default)
pip install fastapi-permission-management                    # core only (still installs SQLAlchemy until 1.0)
pip install "fastapi-permission-management[redis]"           # optional Redis cache
pip install "fastapi-permission-management[fastapi-users]"   # optional fastapi-users integration
pip install "fastapi-permission-management[auditlog-fastapi]"   # optional auditlog-fastapi adapter (Python 3.11+)
```

You also need an async SQLAlchemy driver (for example `aiosqlite` or `asyncpg`). Python 3.10+.

!!! note "Upgrading to 1.0"
    SQLAlchemy will become an optional extra. Today a plain `pip install` still pulls it in, but
    from 1.0 SQL users must install `fastapi-permission-management[sqlalchemy]`. See
    [Storage backends](guide/storage-backends.md#upgrading-to-10).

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
