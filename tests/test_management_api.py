"""End-to-end tests of the management router and the #18 review follow-ups."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI, Header
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryPermissionCache,
    MultiTenancySide,
    PermissionCache,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionGrant,
    PermissionManagementPermissionNames,
    PermissionsModule,
    Role,
    permission_required,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.memory import InMemoryUserRoleStore
from fastapi_permission_management.stores.sqlalchemy import (
    SqlAlchemyRoleStore,
    SqlAlchemyUserRoleStore,
    create_all,
)

N = PermissionManagementPermissionNames
ALL_MGMT = [N.ROLES, N.ROLES_CREATE, N.ROLES_UPDATE, N.ROLES_DELETE, N.GRANTS]


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("Book")
        books = g.add_permission("Book.Books")
        books.add_child("Book.Books.Create")
        g.add_permission("Book.Other")
        g.add_permission("Book.HostOnly", multi_tenancy_side=MultiTenancySide.HOST)
        g.add_permission("Book.Off", is_enabled=False).add_child("Book.Off.Child")
        host_tree = g.add_permission("Book.HostTree", multi_tenancy_side=MultiTenancySide.HOST)
        host_tree.add_child("Book.HostTree.Child").add_child("Book.HostTree.Child.Leaf")


# user header -> (user id, tenant id)
USERS = {
    "admin": ("admin", None),
    "admin_a": ("admin-a", "a"),
    "admin_b": ("admin-b", "b"),
    "bob": ("bob", None),
    "bob_a": ("bob-a", "a"),
    "bob_b": ("bob-b", "b"),
}


async def principal_dep(
    x_user: str | None = Header(default=None), x_client: str | None = Header(default=None)
) -> CurrentPrincipal | None:
    if x_client is not None:  # an API-key style client principal
        return CurrentPrincipal(client_id=x_client)
    if x_user is None:
        return None
    user_id, tenant = USERS[x_user]
    return CurrentPrincipal(user_id=user_id, tenant_id=tenant)


@dataclass
class Env:
    app: FastAPI
    module: PermissionsModule
    sessions: async_sessionmaker[AsyncSession]
    client: httpx.AsyncClient


def build_app(
    sessions: async_sessionmaker[AsyncSession],
    role_source: Any = "principal",
    cache: PermissionCache | None = None,
) -> tuple[FastAPI, PermissionsModule]:
    async def get_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    app = FastAPI()
    module = setup_permissions(
        app,
        [Defs()],
        principal_dependency=principal_dep,
        session_dependency=get_db,
        role_source=role_source,
        cache=cache,
    )
    app.include_router(module.router, prefix="/api/permission-management")

    @app.get("/books", dependencies=[Depends(require_permission("Book.Books"))])
    async def books() -> dict[str, str]:
        return {"ok": "books"}

    @app.get("/hostonly", dependencies=[Depends(require_permission("Book.HostOnly"))])
    async def hostonly() -> dict[str, str]:
        return {"ok": "hostonly"}

    @app.get("/either")
    @permission_required("Book.Books", "Book.Other", require_all=False)
    async def either() -> dict[str, str]:
        return {"ok": "either"}

    @app.get("/kw")
    @permission_required("Book.Books")
    async def kw(q: int = 0, **kwargs: Any) -> dict[str, Any]:
        return {"q": q, "kwargs": kwargs}

    return app, module


async def seed_admins(
    env_sessions: async_sessionmaker[AsyncSession], module: PermissionsModule
) -> None:
    async with env_sessions() as session:
        manager = module.create_manager(session)
        for user, tenant in (("admin", None), ("admin-a", "a"), ("admin-b", "b")):
            for name in ALL_MGMT:
                await manager.grant(name, "U", user, tenant)
        await session.commit()


@pytest.fixture
async def make_env() -> AsyncIterator[Callable[..., Any]]:
    engines: list[Any] = []
    clients: list[httpx.AsyncClient] = []

    async def factory(role_source: Any = "principal", cache: PermissionCache | None = None) -> Env:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        engines.append(engine)

        # pysqlite does not BEGIN before a SAVEPOINT, which would commit early and defeat the
        # rollback tests (SQLAlchemy's documented workaround).
        @event.listens_for(engine.sync_engine, "connect")
        def _no_autobegin(dbapi_conn: Any, _: Any) -> None:
            dbapi_conn.isolation_level = None

        @event.listens_for(engine.sync_engine, "begin")
        def _begin(conn: Any) -> None:
            conn.exec_driver_sql("BEGIN")

        await create_all(engine)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        app, module = build_app(sessions, role_source, cache)
        await seed_admins(sessions, module)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
        clients.append(client)
        return Env(app, module, sessions, client)

    yield factory
    for c in clients:
        await c.aclose()
    for e in engines:
        await e.dispose()


@pytest.fixture
async def env(make_env: Callable[..., Any]) -> Env:
    result: Env = await make_env()
    return result


API = "/api/permission-management"


def as_(user: str) -> dict[str, str]:
    return {"x-user": user}


async def put_grant(
    env: Env, admin: str, key: str, name: str, granted: bool, provider: str = "U"
) -> httpx.Response:
    return await env.client.put(
        f"{API}/permissions",
        params={"provider_name": provider, "provider_key": key},
        json=[{"name": name, "is_granted": granted}],
        headers=as_(admin),
    )


# ---------------------------------------------------------------- permissions


async def test_grant_then_revoke_end_to_end(env: Env) -> None:
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403
    assert (await put_grant(env, "admin", "bob", "Book.Books", True)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 200
    assert (await put_grant(env, "admin", "bob", "Book.Books", False)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403


async def test_grant_to_role(env: Env) -> None:
    resp = await put_grant(env, "admin", "editor", "Book.Books", True, provider="R")
    assert resp.status_code == 204
    params = {"provider_name": "R", "provider_key": "editor"}
    body = (await env.client.get(f"{API}/permissions", params=params, headers=as_("admin"))).json()
    book = next(g for g in body["groups"] if g["name"] == "Book")
    perm = next(p for p in book["permissions"] if p["name"] == "Book.Books")
    assert perm["is_granted"] is True
    assert perm["granted_providers"] == [{"provider_name": "R", "provider_key": "editor"}]
    assert perm["allowed_providers"] == ["U", "R", "C"]


async def test_permission_list_shape_and_tenant_side_filter(env: Env) -> None:
    params = {"provider_name": "U", "provider_key": "bob"}

    def names(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {p["name"]: p for g in body["groups"] for p in g["permissions"]}

    host = names(
        (await env.client.get(f"{API}/permissions", params=params, headers=as_("admin"))).json()
    )
    assert host["Book.Books.Create"]["parent_name"] == "Book.Books"
    assert host["Book.Books"]["parent_name"] is None
    assert host["Book.Books"]["is_granted"] is False
    assert "Book.HostOnly" in host
    tenant = names(
        (await env.client.get(f"{API}/permissions", params=params, headers=as_("admin_a"))).json()
    )
    assert "Book.HostOnly" not in tenant and "Book.Books" in tenant


async def test_get_permissions_rejects_unknown_provider(env: Env) -> None:
    params = {"provider_name": "X", "provider_key": "bob"}
    resp = await env.client.get(f"{API}/permissions", params=params, headers=as_("admin"))
    assert resp.status_code == 422


async def test_permission_tree_skips_subtree_of_hidden_parent(env: Env) -> None:
    params = {"provider_name": "U", "provider_key": "bob"}

    async def listed(user: str) -> set[str]:
        resp = await env.client.get(f"{API}/permissions", params=params, headers=as_(user))
        return {p["name"] for g in resp.json()["groups"] for p in g["permissions"]}

    host = await listed("admin")
    assert "Book.Off" not in host and "Book.Off.Child" not in host  # disabled parent
    assert {"Book.HostTree", "Book.HostTree.Child", "Book.HostTree.Child.Leaf"} <= host
    tenant = await listed("admin_a")
    assert not {n for n in tenant if n.startswith("Book.HostTree")}  # side-mismatched parent
    assert "Book.Off.Child" not in tenant and "Book.Books.Create" in tenant


async def test_put_is_atomic_and_validates(env: Env) -> None:
    resp = await env.client.put(
        f"{API}/permissions",
        params={"provider_name": "U", "provider_key": "bob"},
        json=[{"name": "Book.Books", "is_granted": True}, {"name": "Nope", "is_granted": True}],
        headers=as_("admin"),
    )
    assert resp.status_code == 422
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403
    # a host-only permission cannot be granted inside a tenant
    assert (await put_grant(env, "admin_a", "bob-a", "Book.HostOnly", True)).status_code == 422


async def test_management_endpoints_are_protected(env: Env) -> None:
    params = {"provider_name": "U", "provider_key": "bob"}
    assert (await env.client.get(f"{API}/permissions", params=params)).status_code == 401
    assert (
        await env.client.get(f"{API}/permissions", params=params, headers=as_("bob"))
    ).status_code == 403
    assert (await put_grant(env, "bob", "bob", "Book.Books", True)).status_code == 403
    assert (await env.client.get(f"{API}/roles", headers=as_("bob"))).status_code == 403
    assert (
        await env.client.post(f"{API}/roles", json={"name": "x"}, headers=as_("bob"))
    ).status_code == 403
    assert (
        await env.client.put(f"{API}/roles/x", json={"name": "x"}, headers=as_("bob"))
    ).status_code == 403
    assert (await env.client.delete(f"{API}/roles/x", headers=as_("bob"))).status_code == 403


async def test_child_permission_needs_its_own_grant(env: Env) -> None:
    await put_grant(env, "admin", "bob", N.ROLES, True)
    # Roles read granted, but creating needs the .Create child
    assert (await env.client.get(f"{API}/roles", headers=as_("bob"))).status_code == 200
    assert (
        await env.client.post(f"{API}/roles", json={"name": "x"}, headers=as_("bob"))
    ).status_code == 403


# ------------------------------------------------------------------- tenancy


async def test_tenant_principal_needs_grant_in_own_tenant(env: Env) -> None:
    """#18 follow-up: a grant in another tenant does not leak."""
    assert (await put_grant(env, "admin_b", "bob-a", "Book.Books", True)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob_a"))).status_code == 403
    assert (await put_grant(env, "admin_a", "bob-a", "Book.Books", True)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob_a"))).status_code == 200
    # nor does it grant the same user id in the host or another tenant
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403
    assert (await env.client.get("/books", headers=as_("bob_b"))).status_code == 403


async def test_tenants_cannot_read_each_others_grants(env: Env) -> None:
    await put_grant(env, "admin_a", "shared", "Book.Books", True, provider="R")
    params = {"provider_name": "R", "provider_key": "shared"}

    async def granted(admin: str) -> bool:
        body = (
            await env.client.get(f"{API}/permissions", params=params, headers=as_(admin))
        ).json()
        return any(p["is_granted"] for g in body["groups"] for p in g["permissions"])

    assert await granted("admin_a") is True
    assert await granted("admin_b") is False
    assert await granted("admin") is False


async def test_tenants_cannot_touch_each_others_roles(env: Env) -> None:
    created = await env.client.post(f"{API}/roles", json={"name": "r"}, headers=as_("admin_a"))
    role_id = created.json()["id"]
    assert (await env.client.get(f"{API}/roles", headers=as_("admin_b"))).json() == []
    assert (
        await env.client.put(f"{API}/roles/{role_id}", json={"name": "z"}, headers=as_("admin_b"))
    ).status_code == 404
    assert (
        await env.client.delete(f"{API}/roles/{role_id}", headers=as_("admin_b"))
    ).status_code == 404
    # same name is free in another tenant
    assert (
        await env.client.post(f"{API}/roles", json={"name": "r"}, headers=as_("admin_b"))
    ).status_code == 201
    assert [
        r["name"] for r in (await env.client.get(f"{API}/roles", headers=as_("admin_a"))).json()
    ] == ["r"]


# --------------------------------------------------------------------- cache


async def test_cache_is_invalidated_through_management_api(make_env: Callable[..., Any]) -> None:
    """#18 follow-up: cached route result changes after a management API write."""
    env: Env = await make_env(cache=InMemoryPermissionCache(ttl=300))
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403  # cached deny
    assert (await put_grant(env, "admin", "bob", "Book.Books", True)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 200  # cached allow
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 200
    assert (await put_grant(env, "admin", "bob", "Book.Books", False)).status_code == 204
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403


async def test_cache_invalidated_on_role_rename_and_delete(make_env: Callable[..., Any]) -> None:
    env: Env = await make_env(cache=InMemoryPermissionCache(ttl=300))
    role_id = (
        await env.client.post(f"{API}/roles", json={"name": "ed"}, headers=as_("admin"))
    ).json()["id"]
    await put_grant(env, "admin", "ed", "Book.Books", True, provider="R")
    params = {"provider_name": "R", "provider_key": "ed"}
    del params  # (grants are exercised through the permission list below)
    await env.client.put(f"{API}/roles/{role_id}", json={"name": "ed2"}, headers=as_("admin"))
    body = (
        await env.client.get(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "ed2"},
            headers=as_("admin"),
        )
    ).json()
    assert any(p["is_granted"] for g in body["groups"] for p in g["permissions"])
    old = (
        await env.client.get(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "ed"},
            headers=as_("admin"),
        )
    ).json()
    assert not any(p["is_granted"] for g in old["groups"] for p in g["permissions"])
    assert (
        await env.client.delete(f"{API}/roles/{role_id}", headers=as_("admin"))
    ).status_code == 204
    gone = (
        await env.client.get(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "ed2"},
            headers=as_("admin"),
        )
    ).json()
    assert not any(p["is_granted"] for g in gone["groups"] for p in g["permissions"])


# --------------------------------------------------------------------- roles


async def test_role_crud(env: Env) -> None:
    c = env.client
    created = await c.post(
        f"{API}/roles", json={"name": "editor", "is_public": True}, headers=as_("admin")
    )
    assert created.status_code == 201
    role = created.json()
    assert role["name"] == "editor" and role["is_public"] is True and role["is_static"] is False
    assert (
        await c.post(f"{API}/roles", json={"name": "editor"}, headers=as_("admin"))
    ).status_code == 409
    assert [r["name"] for r in (await c.get(f"{API}/roles", headers=as_("admin"))).json()] == [
        "editor"
    ]
    updated = await c.put(
        f"{API}/roles/{role['id']}",
        json={"name": "writer", "is_default": True},
        headers=as_("admin"),
    )
    assert updated.status_code == 200 and updated.json()["name"] == "writer"
    await c.post(f"{API}/roles", json={"name": "other"}, headers=as_("admin"))
    clash = await c.put(f"{API}/roles/{role['id']}", json={"name": "other"}, headers=as_("admin"))
    assert clash.status_code == 409
    assert (await c.delete(f"{API}/roles/{role['id']}", headers=as_("admin"))).status_code == 204
    assert (await c.delete(f"{API}/roles/{role['id']}", headers=as_("admin"))).status_code == 404
    assert (
        await c.put(f"{API}/roles/nope", json={"name": "x"}, headers=as_("admin"))
    ).status_code == 404


async def test_static_roles_cannot_be_renamed_or_deleted(env: Env) -> None:
    async with env.sessions() as session:
        role = await SqlAlchemyRoleStore(session).add(Role("admin", is_static=True))
        await session.commit()
    c = env.client
    rename = await c.put(f"{API}/roles/{role.id}", json={"name": "root"}, headers=as_("admin"))
    assert rename.status_code == 409
    assert (await c.delete(f"{API}/roles/{role.id}", headers=as_("admin"))).status_code == 409
    # flags may still change when the name stays the same
    ok = await c.put(
        f"{API}/roles/{role.id}", json={"name": "admin", "is_public": True}, headers=as_("admin")
    )
    assert ok.status_code == 200 and ok.json()["is_public"] is True
    assert [r["name"] for r in (await c.get(f"{API}/roles", headers=as_("admin"))).json()] == [
        "admin"
    ]


async def test_deleted_role_grants_do_not_come_back(env: Env) -> None:
    c = env.client
    role_id = (await c.post(f"{API}/roles", json={"name": "ed"}, headers=as_("admin"))).json()["id"]
    await put_grant(env, "admin", "ed", "Book.Books", True, provider="R")
    await c.delete(f"{API}/roles/{role_id}", headers=as_("admin"))
    await c.post(f"{API}/roles", json={"name": "ed"}, headers=as_("admin"))
    body = (
        await c.get(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "ed"},
            headers=as_("admin"),
        )
    ).json()
    assert not any(p["is_granted"] for g in body["groups"] for p in g["permissions"])


# --------------------------------------------------------------- user roles


async def test_user_roles_routes_absent_without_store(env: Env) -> None:
    resp = await env.client.get(f"{API}/users/bob/roles", headers=as_("admin"))
    assert resp.status_code == 404
    assert not any("/users/" in p for p in (await env.client.get("/openapi.json")).json()["paths"])


async def test_user_roles_with_store(make_env: Callable[..., Any]) -> None:
    env: Env = await make_env(role_source="store")
    c = env.client
    await c.post(f"{API}/roles", json={"name": "editor"}, headers=as_("admin"))
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("admin"))).json() == {"roles": []}
    unknown = await c.put(f"{API}/users/bob/roles", json={"roles": ["ghost"]}, headers=as_("admin"))
    assert unknown.status_code == 422
    ok = await c.put(f"{API}/users/bob/roles", json={"roles": ["editor"]}, headers=as_("admin"))
    assert ok.json() == {"roles": ["editor"]}
    # the role assignment drives the permission check
    assert (await c.get("/books", headers=as_("bob"))).status_code == 403
    await put_grant(env, "admin", "editor", "Book.Books", True, provider="R")
    assert (await c.get("/books", headers=as_("bob"))).status_code == 200
    # tenant scoped: the same user id in a tenant has no roles
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("admin_a"))).json() == {"roles": []}
    # protected
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("bob"))).status_code == 403
    assert (
        await c.put(f"{API}/users/bob/roles", json={"roles": []}, headers=as_("bob"))
    ).status_code == 403


async def _editor_in_both_tenants(env: Env) -> tuple[str, str]:
    """Host and tenant ``a`` each get an ``editor`` role granted Book.Books, held by bob."""
    c = env.client
    ids = []
    for admin, member in (("admin", "bob"), ("admin_a", "bob-a")):
        resp = await c.post(f"{API}/roles", json={"name": "editor"}, headers=as_(admin))
        ids.append(resp.json()["id"])
        await put_grant(env, admin, "editor", "Book.Books", True, provider="R")
        put = await c.put(
            f"{API}/users/{member}/roles", json={"roles": ["editor"]}, headers=as_(admin)
        )
        assert put.status_code == 200
    assert (await c.get("/books", headers=as_("bob"))).status_code == 200
    assert (await c.get("/books", headers=as_("bob_a"))).status_code == 200
    return ids[0], ids[1]


async def test_deleted_role_members_do_not_get_a_recreated_role(
    make_env: Callable[..., Any],
) -> None:
    env: Env = await make_env(role_source="store")
    c = env.client
    host_id, _ = await _editor_in_both_tenants(env)
    assert (await c.delete(f"{API}/roles/{host_id}", headers=as_("admin"))).status_code == 204
    await c.post(f"{API}/roles", json={"name": "editor"}, headers=as_("admin"))
    await put_grant(env, "admin", "editor", "Book.Books", True, provider="R")
    assert (await c.get("/books", headers=as_("bob"))).status_code == 403
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("admin"))).json() == {"roles": []}
    # tenant a's role with the same name is untouched
    assert (await c.get("/books", headers=as_("bob_a"))).status_code == 200
    assert (await c.get(f"{API}/users/bob-a/roles", headers=as_("admin_a"))).json() == {
        "roles": ["editor"]
    }


async def test_renamed_role_members_keep_access(make_env: Callable[..., Any]) -> None:
    env: Env = await make_env(role_source="store")
    c = env.client
    host_id, _ = await _editor_in_both_tenants(env)
    resp = await c.put(f"{API}/roles/{host_id}", json={"name": "writer"}, headers=as_("admin"))
    assert resp.status_code == 200
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("admin"))).json() == {
        "roles": ["writer"]
    }
    assert (await c.get("/books", headers=as_("bob"))).status_code == 200
    # a new role under the old name does not inherit the members
    await c.post(f"{API}/roles", json={"name": "editor"}, headers=as_("admin"))
    await put_grant(env, "admin", "editor", "Book.Books", True, provider="R")
    assert (
        "editor"
        not in (await c.get(f"{API}/users/bob/roles", headers=as_("admin"))).json()["roles"]
    )
    # tenant a still has its own "editor" role and members
    assert (await c.get(f"{API}/users/bob-a/roles", headers=as_("admin_a"))).json() == {
        "roles": ["editor"]
    }
    assert (await c.get("/books", headers=as_("bob_a"))).status_code == 200


async def test_failed_rename_rolls_back_everything(
    make_env: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    env: Env = await make_env(role_source="store")
    c = env.client
    host_id, _ = await _editor_in_both_tenants(env)

    async def boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(SqlAlchemyUserRoleStore, "rename_role", boom)
    with pytest.raises(RuntimeError):
        await c.put(f"{API}/roles/{host_id}", json={"name": "writer"}, headers=as_("admin"))
    monkeypatch.undo()
    roles = (await c.get(f"{API}/roles", headers=as_("admin"))).json()
    assert [r["name"] for r in roles if r["id"] == host_id] == ["editor"]
    assert (await c.get(f"{API}/users/bob/roles", headers=as_("admin"))).json() == {
        "roles": ["editor"]
    }
    assert (await c.get("/books", headers=as_("bob"))).status_code == 200


async def test_failed_delete_rolls_back_everything(
    make_env: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    env: Env = await make_env(role_source="store")
    c = env.client
    host_id, _ = await _editor_in_both_tenants(env)

    async def boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(SqlAlchemyUserRoleStore, "remove_role_from_all_users", boom)
    with pytest.raises(RuntimeError):
        await c.delete(f"{API}/roles/{host_id}", headers=as_("admin"))
    monkeypatch.undo()
    assert host_id in [r["id"] for r in (await c.get(f"{API}/roles", headers=as_("admin"))).json()]
    assert (await c.get("/books", headers=as_("bob"))).status_code == 200


async def test_put_permissions_rejects_unknown_provider(env: Env) -> None:
    resp = await put_grant(env, "admin", "bob", "Book.Books", True, provider="X")
    assert resp.status_code == 422
    assert (await env.client.get("/books", headers=as_("bob"))).status_code == 403


async def test_user_role_store_remove_and_rename() -> None:
    store = InMemoryUserRoleStore()
    await store.set_roles("u1", None, ["a", "b"])
    await store.set_roles("u2", None, ["a"])
    await store.set_roles("u3", "t", ["a"])
    await store.rename_role("a", "c", None)
    assert await store.get_roles("u1", None) == ["c", "b"]
    assert await store.get_roles("u3", "t") == ["a"]
    await store.remove_role_from_all_users("c", None)
    assert await store.get_roles("u1", None) == ["b"]
    assert await store.get_roles("u2", None) == []
    assert await store.get_roles("u3", "t") == ["a"]


# ------------------------------------------------------------------- OpenAPI


async def test_openapi_renders_with_tags(env: Env) -> None:
    resp = await env.client.get("/openapi.json")
    assert resp.status_code == 200
    paths = resp.json()["paths"]
    assert paths[f"{API}/permissions"]["get"]["tags"] == ["Permissions"]
    assert paths[f"{API}/permissions"]["put"]["tags"] == ["Permissions"]
    assert paths[f"{API}/roles"]["post"]["tags"] == ["Roles"]
    assert paths[f"{API}/roles/{{role_id}}"]["delete"]["tags"] == ["Roles"]
    assert (await env.client.get("/docs")).status_code == 200


async def test_startup_scan_accepts_management_router(env: Env) -> None:
    async with env.app.router.lifespan_context(env.app):
        pass


# ---------------------------------------------- decorator follow-ups (#18)


async def test_permission_required_require_all_false(env: Env) -> None:
    assert (await env.client.get("/either", headers=as_("bob"))).status_code == 403
    await put_grant(env, "admin", "bob", "Book.Other", True)
    assert (await env.client.get("/either", headers=as_("bob"))).status_code == 200


async def test_permission_required_with_kwargs(env: Env) -> None:
    assert (await env.client.get("/kw", headers=as_("bob"))).status_code == 403
    await put_grant(env, "admin", "bob", "Book.Books", True)
    # FastAPI itself exposes ``**kwargs`` as a (required) query parameter named "kwargs".
    resp = await env.client.get("/kw", params={"q": 3, "kwargs": "x"}, headers=as_("bob"))
    assert resp.status_code == 200
    body = resp.json()
    assert body["q"] == 3
    assert "_permission_check" not in body["kwargs"]  # the injected check never leaks in


# --------------------------------------------------------- GET /permissions/me

ME = f"{API}/permissions/me"


async def test_me_lists_granted_names_via_role(env: Env) -> None:
    async with env.sessions() as session:
        manager = env.module.create_manager(session)
        await manager.grant("Book.Books", "R", "editor")
        await manager.grant("Book.Books.Create", "R", "editor")
        await manager.grant("Book.Other", "U", "bob")
        await session.commit()
    resp = await env.client.get(ME, headers=as_("bob"))
    assert resp.json() == {"granted": ["Book.Other"]}
    assert resp.headers["cache-control"] == "private, no-store"


async def test_me_excludes_child_without_parent(env: Env) -> None:
    await put_grant(env, "admin", "bob", "Book.Books.Create", True)
    assert (await env.client.get(ME, headers=as_("bob"))).json() == {"granted": []}
    await put_grant(env, "admin", "bob", "Book.Books", True)
    got = (await env.client.get(ME, headers=as_("bob"))).json()
    assert got == {"granted": ["Book.Books", "Book.Books.Create"]}


async def test_me_excludes_host_only_inside_a_tenant(env: Env) -> None:
    async with env.sessions() as session:
        store = env.module.backend.grant_store(session)
        # Written straight to the store: the manager refuses a host-only grant in a tenant,
        # but stale rows (for example from before a side change) must still not leak.
        for name in ("Book.Other", "Book.HostOnly"):
            await store.add(PermissionGrant(name, "U", "bob"))
            await store.add(PermissionGrant(name, "U", "bob-a", "a"))
        await session.commit()
    host = (await env.client.get(ME, headers=as_("bob"))).json()
    assert host == {"granted": ["Book.HostOnly", "Book.Other"]}
    assert (await env.client.get(ME, headers=as_("bob_a"))).json() == {"granted": ["Book.Other"]}


async def test_me_ignores_store_role_that_does_not_exist(make_env: Callable[..., Any]) -> None:
    env: Env = await make_env(role_source="store")
    async with env.sessions() as session:
        await env.module.create_manager(session).grant("Book.Other", "R", "ghost")
        await env.module.create_user_role_store(session).set_roles("bob", None, ["ghost"])
        await session.commit()
    assert (await env.client.get(ME, headers=as_("bob"))).json() == {"granted": []}
    await env.client.post(f"{API}/roles", json={"name": "ghost"}, headers=as_("admin"))
    assert (await env.client.get(ME, headers=as_("bob"))).json() == {"granted": ["Book.Other"]}


async def test_me_works_for_client_principals(env: Env) -> None:
    await put_grant(env, "admin", "svc", "Book.Other", True, provider="C")
    resp = await env.client.get(ME, headers={"x-client": "svc"})
    assert resp.json() == {"granted": ["Book.Other"]}


async def test_me_anonymous_is_401(env: Env) -> None:
    assert (await env.client.get(ME)).status_code == 401
    assert (await env.client.get(ME, params={"names": "Book.Other"})).status_code == 401


async def test_me_error_responses_are_not_cached(env: Env) -> None:
    anonymous = await env.client.get(ME)
    assert anonymous.status_code == 401
    assert anonymous.headers["cache-control"] == "private, no-store"
    bad = await env.client.get(ME, params={"names": "Nope"}, headers=as_("bob"))
    assert bad.status_code == 422
    assert bad.headers["cache-control"] == "private, no-store"


async def test_me_names_returns_flags_and_422_for_unknown(env: Env) -> None:
    await put_grant(env, "admin", "bob", "Book.Other", True)
    resp = await env.client.get(
        ME, params={"names": ["Book.Other", "Book.Books"]}, headers=as_("bob")
    )
    assert resp.json() == {"Book.Other": True, "Book.Books": False}
    assert resp.headers["cache-control"] == "private, no-store"
    bad = await env.client.get(ME, params={"names": ["Book.Other", "Nope"]}, headers=as_("bob"))
    assert bad.status_code == 422


async def test_me_second_call_makes_no_grant_queries_with_cache(
    make_env: Callable[..., Any],
) -> None:
    env: Env = await make_env(cache=InMemoryPermissionCache(ttl=60))
    await put_grant(env, "admin", "bob", "Book.Other", True)
    statements: list[str] = []
    async with env.sessions() as session:
        engine = session.get_bind()

    @event.listens_for(engine, "before_cursor_execute")
    def _count(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        statements.append(statement)

    first = await env.client.get(ME, headers=as_("bob"))
    assert first.json() == {"granted": ["Book.Other"]}
    assert any("perm_grants" in s for s in statements)
    statements.clear()
    second = await env.client.get(ME, headers=as_("bob"))
    assert second.json() == first.json()
    assert not any("perm_grants" in s for s in statements)
