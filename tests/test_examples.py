"""The examples import, start (lifespan) and their documented "Try it" flows work end to end."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import importlib.util
import json
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
API = "/api/permission-management"
ALL_FILES = sorted(p.stem for p in EXAMPLES.glob("[0-9][0-9]_*.py"))
# auditlog-fastapi (example 15) needs Python 3.11+, so the example cannot even be imported on 3.10.
ALL_EXAMPLES = [n for n in ALL_FILES if n != "15_audit_log" or sys.version_info >= (3, 11)]


def load_example(name: str) -> ModuleType:
    """Load a fresh copy of ``examples/<name>.py`` (module names start with a digit)."""
    spec = importlib.util.spec_from_file_location(f"examples_{name}", EXAMPLES / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@asynccontextmanager
async def running(name: str) -> AsyncIterator[httpx.AsyncClient]:
    """Serve a fresh copy of an example in-process, lifespan included."""
    async with running_module(load_example(name)) as client:
        yield client


@asynccontextmanager
async def running_module(module: ModuleType) -> AsyncIterator[httpx.AsyncClient]:
    app: FastAPI = module.app
    async with app.router.lifespan_context(app):  # startup: tables, seed, route scan
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            yield client


def hdr(
    user: str | None = None, roles: str | None = None, tenant: str | None = None
) -> dict[str, str]:
    values = {"x-user": user, "x-roles": roles, "x-tenant": tenant}
    return {k: v for k, v in values.items() if v is not None}


def grant_body(name: str, granted: bool = True) -> dict[str, object]:
    return {"json": [{"name": name, "is_granted": granted}]}


@pytest.fixture(autouse=True)
def fresh_sqlmodel_metadata() -> None:
    """SQLModel tables register on a process-wide MetaData; reload-safe examples need it empty."""
    from sqlmodel import SQLModel

    SQLModel.metadata.clear()


@pytest.fixture(autouse=True)
def jwt_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_SECRET", "test-secret")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin-password-123")


@pytest.fixture(autouse=True)
def audit_storage(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Example 15 configures auditlog-fastapi's global storage: give each test a fresh one."""
    monkeypatch.setenv("AUDIT_DSN", f"sqlite+aiosqlite:///{tmp_path / 'audit.db'}")
    if sys.version_info >= (3, 11):
        from auditlog_fastapi.config import _registry

        _registry.clear()


def test_gallery_has_the_fifteen_examples() -> None:
    assert len(ALL_FILES) == 15


@pytest.mark.skipif(
    sys.version_info >= (3, 11), reason="auditlog-fastapi is installed on Python 3.11+"
)
def test_15_audit_log_skipped_on_python_310() -> None:
    assert "15_audit_log" not in ALL_EXAMPLES


@pytest.mark.parametrize("name", ALL_EXAMPLES)
def test_example_documents_how_to_run_and_try_it(name: str) -> None:
    doc = load_example(name).__doc__ or ""
    assert f"uvicorn examples.{name}:app" in doc
    assert "Try it" in doc
    assert 3 <= doc.count("curl ") <= 8
    assert len((EXAMPLES / f"{name}.py").read_text().splitlines()) <= 165


@pytest.mark.parametrize("name", ALL_EXAMPLES)
def test_example_importable_by_module_path_for_uvicorn(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(EXAMPLES.parent))
    module = importlib.import_module(f"examples.{name}")
    assert isinstance(module.app, FastAPI)


async def test_01_minimal() -> None:
    async with running("01_minimal") as c:
        assert (await c.get("/reports")).status_code == 401
        assert (await c.get("/reports", headers=hdr(roles="viewer"))).status_code == 403
        assert (await c.get("/reports", headers=hdr(roles="admin"))).status_code == 200


async def test_02_bookstore_flows() -> None:
    async with running("02_bookstore") as c:
        admin = hdr("admin")
        assert (await c.get("/books")).status_code == 401
        assert (await c.get("/books", headers=hdr("alice"))).status_code == 403
        # the seeded admin holds everything
        assert (await c.post("/books?title=Dune", headers=admin)).status_code == 201
        assert (await c.get("/books", headers=admin)).json() == ["Dune"]
        assert (await c.get(f"{API}/roles", headers=admin)).status_code == 200

        # grant alice the parent only: the child stays denied
        url = f"{API}/permissions"
        params = {"provider_name": "U", "provider_key": "alice"}
        put = await c.put(url, params=params, headers=admin, **grant_body("BookStore.Books"))
        assert put.status_code == 204
        assert (await c.get("/books", headers=hdr("alice"))).status_code == 200
        assert (await c.post("/books?title=X", headers=hdr("alice"))).status_code == 403

        # revoke: 403 again (cache invalidated)
        await c.put(url, params=params, headers=admin, **grant_body("BookStore.Books", False))
        assert (await c.get("/books", headers=hdr("alice"))).status_code == 403


async def test_02_bookstore_host_only_permission_denied_in_tenant() -> None:
    async with running("02_bookstore") as c:
        assert (await c.delete("/books/Dune", headers=hdr("admin"))).status_code == 204
        # "admin" holds no roles inside tenant t1
        assert (await c.delete("/books/Dune", headers=hdr("admin", tenant="t1"))).status_code == 403


async def test_02_bookstore_role_management() -> None:
    async with running("02_bookstore") as c:
        roles = (await c.get(f"{API}/roles", headers=hdr("admin"))).json()
        admin = next(r for r in roles if r["name"] == "admin")
        assert admin["is_static"] is True
        resp = await c.delete(f"{API}/roles/{admin['id']}", headers=hdr("admin"))
        assert resp.status_code == 409


def test_02_bookstore_starts_and_serves_docs() -> None:
    with TestClient(load_example("02_bookstore").app) as client:
        assert client.get("/books").status_code == 401
        assert client.get("/docs").status_code == 200


def test_03_jwt_app_starts_and_checks_role_claims() -> None:
    module = load_example("03_existing_app_jwt")

    def bearer(roles: list[str]) -> dict[str, str]:
        claims = {"sub": "u1", "roles": roles, "exp": time.time() + 60}
        return {"authorization": "Bearer " + module.create_token(claims)}

    with TestClient(module.app) as client:
        assert client.get("/reports").status_code == 401
        assert client.get("/reports", headers=bearer(["viewer"])).status_code == 403
        assert client.get("/reports", headers=bearer(["admin"])).status_code == 200
        assert client.get("/reports/export", headers=bearer(["admin"])).status_code == 200
        bad = {"authorization": "Bearer abc.def.ghi"}
        assert client.get("/reports", headers=bad).status_code == 401


def test_03_jwt_app_rejects_expired_missing_exp_and_wrong_alg() -> None:
    module = load_example("03_existing_app_jwt")

    def call(token: str) -> int:
        return client.get("/reports", headers={"authorization": f"Bearer {token}"}).status_code

    base = {"sub": "u1", "roles": ["admin"]}
    with TestClient(module.app) as client:
        assert call(module.create_token({**base, "exp": time.time() + 60})) == 200
        assert call(module.create_token({**base, "exp": time.time() - 1})) == 401
        assert call(module.create_token(base)) == 401  # no exp
        # correctly signed, but alg is not HS256
        head = module._b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        body = module._b64(json.dumps({**base, "exp": time.time() + 60}).encode())
        sig = hmac.new(b"test-secret", f"{head}.{body}".encode(), hashlib.sha256).digest()
        assert call(f"{head}.{body}.{module._b64(sig)}") == 401


def test_03_jwt_app_requires_secret(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = load_example("03_existing_app_jwt")
    monkeypatch.delenv("JWT_SECRET")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        module.create_app(f"sqlite+aiosqlite:///{tmp_path}/n.db")
    monkeypatch.setenv("JWT_SECRET", "")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        module.create_app(f"sqlite+aiosqlite:///{tmp_path}/n.db")


async def test_04_multi_tenant() -> None:
    async with running("04_multi_tenant") as c:
        root = hdr("root", "admin")
        ann = hdr("ann", "admin", "acme")
        assert (await c.get("/platform", headers=root)).status_code == 200
        assert (await c.get("/platform", headers=ann)).status_code == 403
        assert (await c.get("/reports", headers=ann)).status_code == 200
        assert (await c.get("/reports", headers=root)).status_code == 403

        acme, globex = hdr("e", "editor", "acme"), hdr("e", "editor", "globex")
        assert (await c.get("/articles", headers=acme)).status_code == 403
        put = await c.put(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "editor"},
            headers=ann,
            **grant_body("Content.Articles"),
        )
        assert put.status_code == 204
        assert (await c.get("/articles", headers=acme)).status_code == 200
        assert (await c.get("/articles", headers=globex)).status_code == 403
        assert (await c.get("/articles", headers=hdr("e", "editor"))).status_code == 403  # host


async def test_05_user_grants() -> None:
    async with running("05_user_grants") as c:
        alice, boss = hdr("alice", "reader"), hdr("boss", "admin")
        url = f"{API}/permissions"
        params = {"provider_name": "U", "provider_key": "alice"}
        assert (await c.get("/notes", headers=alice)).status_code == 200  # role grant
        assert (await c.post("/notes?text=hi", headers=alice)).status_code == 403
        grant = await c.put(url, params=params, headers=boss, **grant_body("Notes.Write"))
        assert grant.status_code == 204
        assert (await c.post("/notes?text=hi", headers=alice)).status_code == 201
        revoke = await c.put(url, params=params, headers=boss, **grant_body("Notes.Write", False))
        assert revoke.status_code == 204
        assert (await c.post("/notes?text=hi", headers=alice)).status_code == 403
        assert (await c.get("/notes", headers=alice)).status_code == 200  # role grant remains


async def test_06_ui_flags() -> None:
    async with running("06_ui_flags") as c:
        url = "/api/permissions/me"
        assert (await c.get(url)).status_code == 401
        reader = await c.get(url, headers=hdr("rita", "reader"))
        assert reader.headers["cache-control"] == "private, no-store"
        assert reader.json() == {"granted": ["BookStore.Books"]}
        lee = (await c.get(url, headers=hdr("lee", "librarian"))).json()
        assert lee == {"granted": ["BookStore.Books", "BookStore.Books.Create"]}
        flags = await c.get(
            url,
            params={"names": ["BookStore.Books.Create", "BookStore.Books.Delete"]},
            headers=hdr("lee", "librarian"),
        )
        assert flags.json() == {"BookStore.Books.Create": True, "BookStore.Books.Delete": False}
        assert (
            await c.get(url, params={"names": "Nope"}, headers=hdr("lee", "x"))
        ).status_code == 422
        assert (await c.get("/books", headers=hdr("rita", "reader"))).json() == {"books": ["Dune"]}
        assert "admin_notes" in (await c.get("/books", headers=hdr("root", "admin"))).json()


async def test_07_decorators_and_any() -> None:
    async with running("07_decorators_and_any") as c:
        editor, admin = hdr("e", "editor"), hdr("a", "admin")
        assert (await c.post("/posts")).status_code == 401
        assert (await c.post("/posts", headers=editor)).status_code == 201
        assert (await c.post("/posts/publish", headers=editor)).status_code == 403
        assert (await c.post("/posts/publish", headers=admin)).status_code == 200
        assert (await c.get("/moderation", headers=hdr("m", "moderator"))).status_code == 200
        assert (await c.get("/moderation", headers=hdr("v", "viewer"))).status_code == 403
        dash = await c.get("/dashboard", headers=hdr("m", "moderator"))
        assert dash.json() == {"hello": "m"}
        assert (await c.get("/dashboard", headers=hdr("v", "viewer"))).status_code == 403


async def test_08_fastapi_users_register_login_403_grant_200() -> None:
    async with running("08_fastapi_users") as c:
        body = {"email": "alice@example.com", "password": "alice-pw-123"}
        assert (await c.get("/reports")).status_code == 401

        registered = await c.post("/auth/register", json=body)
        assert registered.status_code == 201
        alice_id = registered.json()["id"]
        form = {"username": body["email"], "password": body["password"]}
        login = await c.post("/auth/jwt/login", data=form)
        alice = {"authorization": f"Bearer {login.json()['access_token']}"}
        assert (await c.get("/reports", headers=alice)).status_code == 403

        admin_form = {"username": "admin@example.com", "password": "admin-password-123"}
        admin_login = await c.post("/auth/jwt/login", data=admin_form)
        admin = {"authorization": f"Bearer {admin_login.json()['access_token']}"}
        assert (await c.get("/reports", headers=admin)).status_code == 200  # superuser -> admin

        put = await c.put(
            f"{API}/users/{alice_id}/roles", headers=admin, json={"roles": ["reader"]}
        )
        assert put.status_code == 200
        assert (await c.get("/reports", headers=alice)).status_code == 200


def test_08_requires_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        load_example("08_fastapi_users")


async def test_08_requires_admin_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ADMIN_PASSWORD")
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD"):
        async with running("08_fastapi_users"):
            pass


async def test_09_sqlmodel_end_to_end() -> None:
    async with running("09_sqlmodel") as c:
        admin = hdr("admin")
        assert (await c.get("/heroes")).status_code == 401
        assert (await c.get("/heroes", headers=hdr("alice"))).status_code == 403
        assert (await c.post("/heroes?name=Deadpond", headers=admin)).status_code == 201
        assert (await c.get("/heroes", headers=admin)).json() == ["Deadpond"]
        assert (await c.post("/books?title=Dune", headers=admin)).status_code == 201
        assert (await c.get(f"{API}/roles", headers=admin)).status_code == 200

        url = f"{API}/permissions"
        params = {"provider_name": "U", "provider_key": "alice"}
        put = await c.put(url, params=params, headers=admin, **grant_body("Library.Heroes"))
        assert put.status_code == 204
        assert (await c.get("/heroes", headers=hdr("alice"))).status_code == 200
        assert (await c.post("/heroes?name=X", headers=hdr("alice"))).status_code == 403


def test_09_sqlmodel_metadata_holds_app_and_permission_tables() -> None:
    from sqlmodel import SQLModel

    load_example("09_sqlmodel")
    tables = set(SQLModel.metadata.tables)
    assert {"hero", "book", "perm_roles", "perm_user_roles", "perm_grants"} <= tables


async def test_10_tortoise_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", f"sqlite://{tmp_path / 'example.sqlite3'}")
    async with running("10_tortoise") as c:
        admin = hdr("admin")
        assert (await c.get("/articles")).status_code == 401
        assert (await c.get("/articles", headers=hdr("alice"))).status_code == 403
        assert (await c.post("/articles?title=Hello", headers=admin)).status_code == 201
        assert (await c.get("/articles", headers=admin)).json() == ["Hello"]
        assert (await c.get(f"{API}/roles", headers=admin)).status_code == 200

        url = f"{API}/permissions"
        params = {"provider_name": "U", "provider_key": "alice"}
        put = await c.put(url, params=params, headers=admin, **grant_body("Blog.Articles"))
        assert put.status_code == 204
        assert (await c.get("/articles", headers=hdr("alice"))).status_code == 200
        assert (await c.post("/articles?title=X", headers=hdr("alice"))).status_code == 403

        # The router's PUT is all-or-nothing: an unknown permission fails and changes nothing.
        bad = await c.put(
            url,
            params={"provider_name": "U", "provider_key": "bob"},
            headers=admin,
            json=[
                {"name": "Blog.Articles", "is_granted": True},
                {"name": "Nope.Unknown", "is_granted": True},
            ],
        )
        assert bad.status_code >= 400
        assert (await c.get("/articles", headers=hdr("bob"))).status_code == 403


async def test_11_piccolo_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "example.sqlite"))
    async with running("11_piccolo") as c:
        admin = hdr("admin")
        assert (await c.get("/articles")).status_code == 401
        assert (await c.get("/articles", headers=hdr("alice"))).status_code == 403
        assert (await c.post("/articles?title=Hello", headers=admin)).status_code == 201
        assert (await c.get("/articles", headers=admin)).json() == ["Hello"]
        assert (await c.get(f"{API}/roles", headers=admin)).status_code == 200

        url = f"{API}/permissions"
        params = {"provider_name": "U", "provider_key": "alice"}
        put = await c.put(url, params=params, headers=admin, **grant_body("Blog.Articles"))
        assert put.status_code == 204
        assert (await c.get("/articles", headers=hdr("alice"))).status_code == 200
        assert (await c.post("/articles?title=X", headers=hdr("alice"))).status_code == 403

        # The router's PUT is all-or-nothing: an unknown permission fails and changes nothing.
        bad = await c.put(
            url,
            params={"provider_name": "U", "provider_key": "bob"},
            headers=admin,
            json=[
                {"name": "Blog.Articles", "is_granted": True},
                {"name": "Nope.Unknown", "is_granted": True},
            ],
        )
        assert bad.status_code >= 400
        assert (await c.get("/articles", headers=hdr("bob"))).status_code == 403


class _NoCloseClient:
    """Delegates to the test's client; the fixture closes it (mongomock's close is not async)."""

    def __init__(self, client: object) -> None:
        self._client = client

    def __getattr__(self, name: str) -> object:
        return getattr(self._client, name)

    async def close(self) -> None:
        return None


@pytest.mark.parametrize("transactions", [False, True], ids=["no-transactions", "transactions"])
async def test_12_beanie_mongodb_end_to_end(
    transactions: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    from backend_conformance import beanie_database

    monkeypatch.setenv("MONGODB_TRANSACTIONS", "1" if transactions else "0")
    # A real MongoDB when MONGODB_URL is set (CI), else mongomock; skips with a reason if neither.
    async with beanie_database(transactions=transactions) as (client, database):
        module = load_example("12_beanie_mongodb")
        module.client, module.database = _NoCloseClient(client), database
        async with running_module(module) as c:
            admin = hdr("admin")
            assert (await c.get("/articles")).status_code == 401
            assert (await c.get("/articles", headers=hdr("alice"))).status_code == 403
            assert (await c.post("/articles?title=Hello", headers=admin)).status_code == 201
            assert (await c.get("/articles", headers=admin)).json() == ["Hello"]
            assert (await c.get(f"{API}/roles", headers=admin)).status_code == 200

            url = f"{API}/permissions"
            params = {"provider_name": "U", "provider_key": "alice"}
            put = await c.put(url, params=params, headers=admin, **grant_body("Blog.Articles"))
            assert put.status_code == 204
            assert (await c.get("/articles", headers=hdr("alice"))).status_code == 200
            assert (await c.post("/articles?title=X", headers=hdr("alice"))).status_code == 403


def readme_quickstart() -> str:
    text = (EXAMPLES.parent / "README.md").read_text()
    section = text.split("## Quick start", 1)[1]
    return section.split("```python\n", 1)[1].split("```", 1)[0]


async def test_readme_quickstart_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # the snippet creates ./app.db
    namespace: dict[str, object] = {"__name__": "quickstart"}
    exec(compile(readme_quickstart(), "README.md", "exec"), namespace)
    app = namespace["app"]
    assert isinstance(app, FastAPI)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            assert (await client.get("/reports")).status_code == 401
            assert (await client.get("/reports", headers=hdr(roles="viewer"))).status_code == 403
            resp = await client.get("/reports", headers=hdr(roles="admin"))
            assert resp.status_code == 200
            assert resp.json() == {"report": "ok"}
    await namespace["engine"].dispose()  # type: ignore[attr-defined]


async def test_13_existing_api_keys() -> None:
    async with running("13_existing_api_keys") as c:
        assert (await c.get("/reports")).status_code == 401
        assert (await c.get("/reports", headers={"x-api-key": "not-a-key"})).status_code == 401
        assert (await c.get("/reports", headers={"x-api-key": "key-reader"})).status_code == 403
        assert (await c.get("/reports", headers={"x-api-key": "key-billing"})).status_code == 200
        assert (await c.get("/reports", headers={"x-api-key": "key-direct"})).status_code == 200
        assert (await c.get("/reports", headers=hdr(roles="admin"))).status_code == 200


async def test_14_api_keys_create_grant_use_revoke() -> None:
    async with running("14_api_keys") as c:
        admin = hdr(roles="admin")
        body = {"name": "report script", "client_id": "report-script"}
        created = await c.post(f"{API}/api-keys", json=body, headers=admin)
        assert created.status_code == 201
        key, key_id = created.json()["key"], created.json()["id"]
        script = {"x-api-key": key}
        assert (await c.get("/reports", headers=script)).status_code == 403
        params = {"provider_name": "C", "provider_key": "report-script"}
        url = f"{API}/permissions"
        put = await c.put(url, params=params, headers=admin, **grant_body("Reports.View"))
        assert put.status_code == 204
        assert (await c.get("/reports", headers=script)).status_code == 200
        assert (await c.get("/reports", headers=script)).status_code == 200  # served from cache
        assert (await c.delete(f"{API}/api-keys/{key_id}", headers=admin)).status_code == 204
        assert (await c.get("/reports", headers=script)).status_code == 401


@pytest.mark.skipif(sys.version_info < (3, 11), reason="auditlog-fastapi requires Python 3.11+")
async def test_15_audit_log_grant_shows_up_in_audit_log() -> None:
    module = load_example("15_audit_log")
    async with running_module(module) as c:
        admin = hdr("alice", "admin")
        params = {"provider_name": "R", "provider_key": "editor"}
        put = await c.put(
            f"{API}/permissions", params=params, headers=admin, **grant_body("Reports.View")
        )
        assert put.status_code == 204
        assert (await c.get("/reports", headers=hdr("bob", "viewer"))).status_code == 403

        entries = (await c.get("/audit-logs", params={"action": "permission.granted"})).json()
        # The startup seeding granted permissions too, but outside a request: no audit entry.
        assert len(entries) == 1
        entry = entries[0]
        assert (entry["resource_type"], entry["resource_id"]) == ("permission", "Reports.View")
        assert entry["user_id"] == "alice"
        [event] = entry["extra"]["permission_events"]
        assert event["type"] == "PermissionGranted"
        assert event["provider_name"] == "R" and event["provider_key"] == "editor"
        assert event["tenant_id"] is None
        assert event["actor"] == {"user_id": "alice", "client_id": None}
    await module.engine.dispose()


@pytest.mark.skipif(sys.version_info < (3, 11), reason="auditlog-fastapi requires Python 3.11+")
async def test_15_audit_log_multi_grant_and_role_rename_keep_every_event() -> None:
    module = load_example("15_audit_log")
    async with running_module(module) as c:
        admin = hdr("alice", "admin")
        params = {"provider_name": "R", "provider_key": "editor"}
        body = [{"name": "Reports.View", "is_granted": True}]
        body += [{"name": "PermissionManagement.Roles", "is_granted": True}]
        assert (
            await c.put(f"{API}/permissions", params=params, headers=admin, json=body)
        ).status_code == 204
        entries = (await c.get("/audit-logs", params={"action": "permission.granted"})).json()
        [entry] = entries
        names = [e["name"] for e in entry["extra"]["permission_events"]]
        assert names == ["Reports.View", "PermissionManagement.Roles"]

        role = (await c.post(f"{API}/roles", headers=admin, json={"name": "editor"})).json()
        rename = await c.put(f"{API}/roles/{role['id']}", headers=admin, json={"name": "writer"})
        assert rename.status_code == 200, rename.text
        [entry] = (await c.get("/audit-logs", params={"action": "permission.changed"})).json()
        types = [e["type"] for e in entry["extra"]["permission_events"]]
        assert types == [
            "RoleUpdated",
            "PermissionRevoked",
            "PermissionGranted",
            "PermissionRevoked",
            "PermissionGranted",
        ]
        # RoleUpdated is first, so the rename is audited as the role
        assert (entry["resource_type"], entry["resource_id"]) == ("role", role["id"])
    await module.engine.dispose()
