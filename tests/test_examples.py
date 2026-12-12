"""The examples import, start (lifespan) and their main flows work end to end."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from types import ModuleType

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
API = "/api/permission-management"


def load_example(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"examples_{name}", EXAMPLES / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
async def basic(tmp_path: Path) -> AsyncIterator[httpx.AsyncClient]:
    app: FastAPI = load_example("basic_app").create_app(f"sqlite+aiosqlite:///{tmp_path}/b.db")
    async with app.router.lifespan_context(app):  # startup: tables, seed, route scan
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            yield client


def as_(user: str, tenant: str | None = None) -> dict[str, str]:
    return {"x-user": user, **({"x-tenant": tenant} if tenant else {})}


async def test_basic_app_flows(basic: httpx.AsyncClient) -> None:
    assert (await basic.get("/books")).status_code == 401
    assert (await basic.get("/books", headers=as_("alice"))).status_code == 403
    # the seeded admin holds everything
    assert (await basic.post("/books?title=Dune", headers=as_("admin"))).status_code == 201
    assert (await basic.get("/books", headers=as_("admin"))).json() == ["Dune"]

    # grant alice the parent only: the child stays denied
    put = await basic.put(
        f"{API}/permissions",
        params={"provider_name": "U", "provider_key": "alice"},
        json=[{"name": "Library.Books", "is_granted": True}],
        headers=as_("admin"),
    )
    assert put.status_code == 204
    assert (await basic.get("/books", headers=as_("alice"))).status_code == 200
    assert (await basic.post("/books?title=X", headers=as_("alice"))).status_code == 403

    # revoke: 403 again (cache invalidated)
    await basic.put(
        f"{API}/permissions",
        params={"provider_name": "U", "provider_key": "alice"},
        json=[{"name": "Library.Books", "is_granted": False}],
        headers=as_("admin"),
    )
    assert (await basic.get("/books", headers=as_("alice"))).status_code == 403


async def test_basic_app_host_only_permission_denied_in_tenant(basic: httpx.AsyncClient) -> None:
    assert (await basic.delete("/books/Dune", headers=as_("admin"))).status_code == 204
    # a tenant admin cannot be granted (or hold) the host-only permission
    resp = await basic.put(
        f"{API}/permissions",
        params={"provider_name": "U", "provider_key": "bob"},
        json=[{"name": "Library.Books.Delete", "is_granted": True}],
        headers={**as_("admin"), "x-tenant": "t1"},
    )
    assert resp.status_code == 403  # "admin" has no grants inside tenant t1
    assert (await basic.delete("/books/Dune", headers=as_("admin", "t1"))).status_code == 403


async def test_basic_app_role_management(basic: httpx.AsyncClient) -> None:
    roles = (await basic.get(f"{API}/roles", headers=as_("admin"))).json()
    admin = next(r for r in roles if r["name"] == "admin")
    assert admin["is_static"] is True
    assert (
        await basic.delete(f"{API}/roles/{admin['id']}", headers=as_("admin"))
    ).status_code == 409


def test_basic_app_starts(tmp_path: Path) -> None:
    app = load_example("basic_app").create_app(f"sqlite+aiosqlite:///{tmp_path}/s.db")
    with TestClient(app) as client:
        assert client.get("/books").status_code == 401
        assert client.get("/docs").status_code == 200


def test_default_app_object_importable() -> None:
    assert isinstance(load_example("basic_app").app, FastAPI)
    assert isinstance(load_example("existing_app_jwt").app, FastAPI)


def test_jwt_app_starts_and_checks_role_claims(tmp_path: Path) -> None:
    module = load_example("existing_app_jwt")
    app = module.create_app(f"sqlite+aiosqlite:///{tmp_path}/j.db")

    def bearer(roles: list[str]) -> dict[str, str]:
        return {"authorization": "Bearer " + module.create_token({"sub": "u1", "roles": roles})}

    with TestClient(app) as client:
        assert client.get("/reports").status_code == 401
        assert client.get("/reports", headers=bearer(["viewer"])).status_code == 403
        assert client.get("/reports", headers=bearer(["admin"])).status_code == 200
        assert client.get("/reports/export", headers=bearer(["admin"])).status_code == 200
        bad = {"authorization": "Bearer abc.def.ghi"}
        assert client.get("/reports", headers=bad).status_code == 401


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
            assert (await client.get("/books")).status_code == 401
            assert (await client.get("/books", headers=as_("alice"))).status_code == 403
            assert (await client.get("/books", headers=as_("admin"))).status_code == 200
            assert (await client.post("/books?title=x", headers=as_("admin"))).status_code == 200
    await namespace["engine"].dispose()  # type: ignore[attr-defined]
