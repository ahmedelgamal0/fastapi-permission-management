# Examples

Each example is one self-contained file that teaches one idea. Its module docstring says what
it shows, how to run it and a **Try it** block of `curl` commands with the expected status codes.
Every example is exercised by `tests/test_examples.py`, so none of them rots.

Run any of them from the repo root (module names start with a digit, so use uvicorn's
`module:app` form; `import` statements cannot name them):

The SQL examples need the `[sqlalchemy]` extra (`pip install "fastapi-permission-management[sqlalchemy]" aiosqlite`);
each example's docstring has its exact install line. From a checkout:

```bash
uv sync --all-extras
uv run uvicorn examples.01_minimal:app --reload
```

| File | What it shows | Run |
|---|---|---|
| [`01_minimal.py`](01_minimal.py) | The smallest app: one permission, roles from the principal, one protected route | `uvicorn examples.01_minimal:app --reload` |
| [`02_bookstore.py`](02_bookstore.py) | A permission tree, roles in the DB, a seeded admin, the management API and a cache | `uvicorn examples.02_bookstore:app --reload` |
| [`03_existing_app_jwt.py`](03_existing_app_jwt.py) | Dropping permissions into an app that already uses JWTs (needs `JWT_SECRET`) | `JWT_SECRET=change-me uvicorn examples.03_existing_app_jwt:app --reload` |
| [`04_multi_tenant.py`](04_multi_tenant.py) | Host vs tenants: HOST-only and TENANT-only permissions, per-tenant isolation | `uvicorn examples.04_multi_tenant:app --reload` |
| [`05_user_grants.py`](05_user_grants.py) | Granting to one user (provider `U`) on top of role grants, and revoking | `uvicorn examples.05_user_grants:app --reload` |
| [`06_ui_flags.py`](06_ui_flags.py) | built-in `GET /api/permissions/me` flags for a frontend, and checks inside a route | `uvicorn examples.06_ui_flags:app --reload` |
| [`07_decorators_and_any.py`](07_decorators_and_any.py) | `@permission_required`, `require_any_permission`, `require_all=False`, the returned principal | `uvicorn examples.07_decorators_and_any:app --reload` |
| [`08_fastapi_users.py`](08_fastapi_users.py) | Roles on top of fastapi-users (JWT login): register, 403, an admin assigns a role, 200 | `JWT_SECRET=change-me ADMIN_PASSWORD=change-me-too uvicorn examples.08_fastapi_users:app --reload` |
| [`09_sqlmodel.py`](09_sqlmodel.py) | A SQLModel `Hero`/`Book` app: SQLModel `AsyncSession`, shared metadata, seeded admin, management API | `uvicorn examples.09_sqlmodel:app --reload` |
| [`10_tortoise.py`](10_tortoise.py) | Tortoise ORM: an `Article` model, `Tortoise.init` with the package's models, a transaction per request, seeded admin, management API | `uvicorn examples.10_tortoise:app --reload` |
| [`11_piccolo.py`](11_piccolo.py) | Piccolo ORM: an `Article` table, the package's tables on the engine, a transaction per request, seeded admin, management API | `uvicorn examples.11_piccolo:app --reload` |
| [`12_beanie_mongodb.py`](12_beanie_mongodb.py) | MongoDB with Beanie: `init_beanie`, an `Article` document, seeded admin, optional transactions (`MONGODB_TRANSACTIONS=1`) | `uvicorn examples.12_beanie_mongodb:app --reload` |
| [`13_existing_api_keys.py`](13_existing_api_keys.py) | Mode A: adapt an app's own API keys (scopes become roles) next to user auth, nothing new stored | `uvicorn examples.13_existing_api_keys:app --reload` |
| [`14_api_keys.py`](14_api_keys.py) | Mode B: built-in API keys: an admin creates a key, grants it a permission, a script uses it, revoke gives 401 | `uvicorn examples.14_api_keys:app --reload` |
| [`15_audit_log.py`](15_audit_log.py) | Permission events in auditlog-fastapi: grant through the API, then `GET /audit-logs?action=permission.granted` (Python 3.11+, `[auditlog-fastapi]` extra) | `uvicorn examples.15_audit_log:app --reload` |

> **Header auth is for demos only.** The examples trust `X-User`, `X-Roles` and `X-Tenant`
> headers so they stay self-contained. Anyone can send those headers; never ship that. Replace
> `current_principal` with your real authentication (see `03_existing_app_jwt.py`).

The examples use in-memory SQLite (`aiosqlite` with `StaticPool`), so data resets on restart.
