# Examples

Each example is one self-contained file that teaches one idea. The module docstring says what
it shows, how to run it and a **Try it** block of `curl` commands with the expected status codes.
Every example is exercised by `tests/test_examples.py`, so none of them rots.

Run any of them from the repo root (module names start with a digit, so use uvicorn's
`module:app` form):

```bash
uv sync --all-extras
uv run uvicorn examples.01_minimal:app --reload
```

!!! warning "Header auth is for demos only"
    The examples trust `X-User`, `X-Roles` and `X-Tenant` headers so they stay self-contained.
    Anyone can send those headers; never ship that. Replace `current_principal` with your real
    authentication (see `03_existing_app_jwt.py`).

The examples use in-memory SQLite (`aiosqlite` with `StaticPool`), so data resets on restart.

## 01_minimal.py

```python
--8<-- "examples/01_minimal.py"
```

## 02_bookstore.py

```python
--8<-- "examples/02_bookstore.py"
```

## 03_existing_app_jwt.py

```python
--8<-- "examples/03_existing_app_jwt.py"
```

## 04_multi_tenant.py

```python
--8<-- "examples/04_multi_tenant.py"
```

## 05_user_grants.py

```python
--8<-- "examples/05_user_grants.py"
```

## 06_ui_flags.py

```python
--8<-- "examples/06_ui_flags.py"
```

## 07_decorators_and_any.py

```python
--8<-- "examples/07_decorators_and_any.py"
```

## 08_fastapi_users.py

```python
--8<-- "examples/08_fastapi_users.py"
```

## 09_sqlmodel.py

```python
--8<-- "examples/09_sqlmodel.py"
```

## 10_tortoise.py

```python
--8<-- "examples/10_tortoise.py"
```

## 11_piccolo.py

```python
--8<-- "examples/11_piccolo.py"
```

## 12_beanie_mongodb.py

```python
--8<-- "examples/12_beanie_mongodb.py"
```

## 13_existing_api_keys.py

```python
--8<-- "examples/13_existing_api_keys.py"
```

## 14_api_keys.py

```python
--8<-- "examples/14_api_keys.py"
```

## 15_audit_log.py

```python
--8<-- "examples/15_audit_log.py"
```
