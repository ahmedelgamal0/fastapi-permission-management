"""API keys as client principals: mode A (adapter), mode B (built-in keys), first_principal."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI, Header, HTTPException, Security
from fastapi.security import APIKeyHeader
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryBackend,
    InMemoryPermissionCache,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionManagementPermissionNames,
    PermissionsModule,
    first_principal,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.api_keys import (
    ApiKey,
    InMemoryApiKeyStore,
    api_key_principal_from,
    api_keys_router,
    authenticate_api_key,
    builtin_api_key_principal,
    create_api_key,
    grant_client_permissions,
)
from fastapi_permission_management.api_keys.keys import generate_key, parse_key
from fastapi_permission_management.api_keys.sqlalchemy import (
    SqlAlchemyApiKeyStore,
    create_api_keys_table,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

API = "/api-keys"
N = PermissionManagementPermissionNames
KEY_PERMS = [N.API_KEYS, N.API_KEYS_CREATE, N.API_KEYS_REVOKE]


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def user_principal(
    x_user: str | None = Header(default=None),
    x_roles: str | None = Header(default=None),
    x_tenant: str | None = Header(default=None),
) -> CurrentPrincipal | None:
    if x_user is None:
        return None
    roles = [r for r in (x_roles or "").split(",") if r]
    return CurrentPrincipal(user_id=x_user, roles=roles, tenant_id=x_tenant)


@dataclass
class Env:
    app: FastAPI
    perms: PermissionsModule
    sessions: async_sessionmaker[AsyncSession]
    client: httpx.AsyncClient

    async def grant(
        self, provider: str, key: str, names: list[str], tenant: str | None = None
    ) -> None:
        async with self.sessions() as session:
            manager = self.perms.create_manager(session)
            for name in names:
                await manager.set(name, provider, key, True, tenant)
            await session.commit()

    async def create_key(self, tenant: str | None = None, **body: Any) -> dict[str, Any]:
        headers = {"x-user": "admin", "x-roles": "keyadmin"}
        if tenant:
            headers["x-tenant"] = tenant
        body.setdefault("name", "script")
        res = await self.client.post(API, json=body, headers=headers)
        assert res.status_code == 201, res.text
        data: dict[str, Any] = res.json()
        return data


async def build(
    *,
    role_source: Any = "principal",
    cache: bool = False,
    bearer: bool = False,
    create_table: bool = True,
) -> AsyncIterator[Env]:
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    await create_all(engine)
    if create_table:
        await create_api_keys_table(engine)

    async def get_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    app = FastAPI()
    keys = builtin_api_key_principal(scheme="Bearer" if bearer else None)
    perms = setup_permissions(
        app,
        providers=[Defs()],
        principal_dependency=first_principal(user_principal, keys),
        session_dependency=get_db,
        cache=InMemoryPermissionCache() if cache else None,
        role_source=role_source,
    )
    app.include_router(api_keys_router())

    @app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
    async def reports() -> dict[str, str]:
        return {"report": "ok"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        env = Env(app, perms, sessions, client)
        for tenant in (None, "t1", "t2"):
            await env.grant("R", "keyadmin", KEY_PERMS, tenant)
        yield env
    await engine.dispose()


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    async for e in build():
        yield e


@pytest.fixture
async def cached_env() -> AsyncIterator[Env]:
    async for e in build(cache=True):
        yield e


def key_header(created: dict[str, Any]) -> dict[str, str]:
    return {"x-api-key": created["key"]}


# --------------------------------------------------------------------------- key format


def test_key_format_and_parsing() -> None:
    generated = generate_key()
    assert generated.full_key.startswith(f"fpm_{generated.prefix}_")
    assert len(generated.prefix) == 8
    assert parse_key(generated.full_key) is not None
    assert parse_key(generated.full_key)[0] == generated.prefix  # type: ignore[index]
    for bad in ("", "fpm_", "fpm_abc", "xyz_abc_def", "fpm__secret"):
        assert parse_key(bad) is None


# --------------------------------------------------------------------------- mode B


async def test_only_the_hash_is_stored_and_listed(env: Env) -> None:
    created = await env.create_key()
    full = created["key"]
    secret = full.split("_", 2)[2]
    assert full.startswith("fpm_") and created["prefix"] in full

    async with env.sessions() as session:
        rows = (await session.execute(text("SELECT * FROM perm_api_keys"))).mappings().all()
    assert len(rows) == 1
    assert all(secret not in str(v) and full not in str(v) for v in rows[0].values())
    assert len(rows[0]["hash"]) == 64

    listed = await env.client.get(API, headers={"x-user": "a", "x-roles": "keyadmin"})
    assert listed.status_code == 200
    assert secret not in listed.text and full not in listed.text and "hash" not in listed.text
    assert listed.json()[0]["id"] == created["id"]
    assert "key" not in listed.json()[0]


async def test_valid_key_needs_a_grant(env: Env) -> None:
    created = await env.create_key(client_id="script-1")
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 403
    await env.grant("C", "script-1", ["Reports.View"])
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 200


async def test_default_client_id_is_per_key(env: Env) -> None:
    created = await env.create_key()
    assert created["client_id"] == f"apikey-{created['prefix']}"
    await env.grant("C", created["client_id"], ["Reports.View"])
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 200


async def test_all_bad_keys_give_the_same_401(env: Env) -> None:
    good = await env.create_key(client_id="c")
    await env.grant("C", "c", ["Reports.View"])
    secret = good["key"].split("_", 2)[2]

    revoked = await env.create_key(client_id="c")
    admin = {"x-user": "a", "x-roles": "keyadmin"}
    assert (await env.client.delete(f"{API}/{revoked['id']}", headers=admin)).status_code == 204

    async with env.sessions() as session:  # an expired key can only be made through the store
        expired, expired_full = await create_api_key(
            SqlAlchemyApiKeyStore(session),
            name="old",
            client_id="c",
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        await session.commit()
    assert expired.expires_at is not None

    attempts = {
        "missing": {},
        "unknown": {"x-api-key": f"fpm_zzzzzzzz_{secret}"},
        "wrong secret": {"x-api-key": f"fpm_{good['prefix']}_{secret[::-1]}"},
        "malformed": {"x-api-key": "nonsense"},
        "revoked": key_header(revoked),
        "expired": {"x-api-key": expired_full},
    }
    responses = {k: await env.client.get("/reports", headers=h) for k, h in attempts.items()}
    assert {r.status_code for r in responses.values()} == {401}
    assert len({r.text for r in responses.values()}) == 1
    assert (await env.client.get("/reports", headers=key_header(good))).status_code == 200


async def test_revoke_is_immediate_with_cache(cached_env: Env) -> None:
    env = cached_env
    created = await env.create_key(client_id="cached")
    await env.grant("C", "cached", ["Reports.View"])
    for _ in range(2):  # the second call is served from the cache
        assert (await env.client.get("/reports", headers=key_header(created))).status_code == 200
    admin = {"x-user": "a", "x-roles": "keyadmin"}
    assert (await env.client.delete(f"{API}/{created['id']}", headers=admin)).status_code == 204
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 401
    listed = (await env.client.get(API, headers=admin)).json()
    assert listed[0]["revoked_at"] is not None
    # revoking twice is fine, an unknown id is 404
    assert (await env.client.delete(f"{API}/{created['id']}", headers=admin)).status_code == 204
    assert (await env.client.delete(f"{API}/nope", headers=admin)).status_code == 404


async def test_revoke_invalidates_the_clients_cache_entries(cached_env: Env) -> None:
    env = cached_env
    created = await env.create_key(client_id="shared")
    await env.grant("C", "shared", ["Reports.View"])
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 200
    cache = env.perms.cache
    assert cache is not None
    assert await cache.get_many("C", "shared", None, ["Reports.View"]) == {"Reports.View": True}
    await env.client.delete(
        f"{API}/{created['id']}", headers={"x-user": "a", "x-roles": "keyadmin"}
    )
    assert await cache.get_many("C", "shared", None, ["Reports.View"]) == {}


async def test_tenant_isolation(env: Env) -> None:
    key_a = await env.create_key(tenant="t1", client_id="svc")
    key_b = await env.create_key(tenant="t2", client_id="svc")
    assert key_a["tenant_id"] == "t1"
    await env.grant("C", "svc", ["Reports.View"], tenant="t2")  # only tenant B granted

    assert (await env.client.get("/reports", headers=key_header(key_a))).status_code == 403
    assert (await env.client.get("/reports", headers=key_header(key_b))).status_code == 200

    admin_a = {"x-user": "a", "x-roles": "keyadmin", "x-tenant": "t1"}
    listed = (await env.client.get(API, headers=admin_a)).json()
    assert [k["id"] for k in listed] == [key_a["id"]]
    assert (await env.client.delete(f"{API}/{key_b['id']}", headers=admin_a)).status_code == 404
    assert (await env.client.get("/reports", headers=key_header(key_b))).status_code == 200
    host_admin = {"x-user": "a", "x-roles": "keyadmin"}
    assert (await env.client.get(API, headers=host_admin)).json() == []


async def test_management_endpoints_are_protected(env: Env) -> None:
    assert (await env.client.get(API)).status_code == 401
    assert (await env.client.get(API, headers={"x-user": "u"})).status_code == 403
    denied = await env.client.post(API, json={"name": "x"}, headers={"x-user": "u"})
    assert denied.status_code == 403
    created = await env.create_key()  # keys cannot manage keys without the permission
    assert (await env.client.get(API, headers=key_header(created))).status_code == 403


async def test_expires_at_must_be_in_the_future(env: Env) -> None:
    headers = {"x-user": "a", "x-roles": "keyadmin"}
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    res = await env.client.post(API, json={"name": "x", "expires_at": past}, headers=headers)
    assert res.status_code == 422
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    ok = await env.client.post(API, json={"name": "x", "expires_at": future}, headers=headers)
    assert ok.status_code == 201 and ok.json()["expires_at"] is not None


async def test_last_used_is_throttled(env: Env) -> None:
    created = await env.create_key()

    async def last_used() -> datetime | None:
        async with env.sessions() as session:
            [key] = await SqlAlchemyApiKeyStore(session).list(None)
            return key.last_used_at

    assert await last_used() is None
    await env.client.get("/reports", headers=key_header(created))
    first = await last_used()
    assert first is not None
    await env.client.get("/reports", headers=key_header(created))
    assert await last_used() == first  # within a minute: not written again


async def test_roles_on_a_key_with_role_grants() -> None:
    async for env in build(role_source="both"):
        await env.grant("R", "integration", ["Reports.View"])
        with_role = await env.create_key(client_id="a", roles=["integration"])
        without = await env.create_key(client_id="b")
        assert (await env.client.get("/reports", headers=key_header(with_role))).status_code == 200
        assert (await env.client.get("/reports", headers=key_header(without))).status_code == 403


async def test_key_roles_ignored_with_role_source_store() -> None:
    async for env in build(role_source="store"):
        await env.grant("R", "integration", ["Reports.View"])
        await env.grant("U", "admin", KEY_PERMS)  # with role_source="store" roles are not read
        created = await env.create_key(client_id="a", roles=["integration"])
        assert (await env.client.get("/reports", headers=key_header(created))).status_code == 403


async def test_bearer_scheme() -> None:
    async for env in build(bearer=True):
        created = await env.create_key(client_id="b")
        await env.grant("C", "b", ["Reports.View"])
        bearer = {"authorization": f"Bearer {created['key']}"}
        assert (await env.client.get("/reports", headers=bearer)).status_code == 200
        assert (await env.client.get("/reports", headers=key_header(created))).status_code == 401
        assert (
            await env.client.get("/reports", headers={"authorization": "Bearer x"})
        ).status_code == 401
        schemes = (await env.client.get("/openapi.json")).json()["components"]["securitySchemes"]
        assert any(s.get("scheme") == "bearer" for s in schemes.values())


def test_invalid_scheme_rejected() -> None:
    with pytest.raises(ValueError):
        builtin_api_key_principal(scheme="Basic")  # type: ignore[arg-type]


async def test_in_memory_store_roundtrip() -> None:
    store = InMemoryApiKeyStore()
    key, full = await create_api_key(store, name="n", client_id="c", roles=["r"])
    assert (await authenticate_api_key(store, full)) is not None
    assert await authenticate_api_key(store, None) is None
    with pytest.raises(ValueError):
        await store.add(ApiKey(key.prefix, "h", "n", "c", datetime.now(timezone.utc)))
    assert await store.revoke(key.id, "other-tenant", datetime.now(timezone.utc)) is None
    await store.touch(key.id, datetime.now(timezone.utc))
    assert (await store.list(None))[0].last_used_at is not None
    await store.revoke(key.id, None, datetime.now(timezone.utc))
    assert await authenticate_api_key(store, full) is None


async def test_builtin_principal_with_a_custom_store_factory() -> None:
    store = InMemoryApiKeyStore()
    _, full = await create_api_key(store, name="n", client_id="mem", tenant_id="t1")
    app = FastAPI()
    perms = setup_permissions(
        app,
        providers=[Defs()],
        principal_dependency=builtin_api_key_principal(store=lambda ctx: store),
        backend=InMemoryBackend(),
    )
    await perms.create_manager().grant("Reports.View", "C", "mem", "t1")

    @app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
    async def reports() -> dict[str, str]:
        return {}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        assert (await client.get("/reports", headers={"x-api-key": full})).status_code == 200


async def test_default_store_needs_a_session() -> None:
    from fastapi_permission_management.api_keys.builtin import resolve_store

    with pytest.raises(TypeError):
        resolve_store(None, None)


# --------------------------------------------------------------------------- mode A

MY_KEYS = {
    "k-billing": {"client": "billing-bot", "scopes": ["integration"], "tenant": None},
    "k-direct": {"client": "metrics", "scopes": [], "tenant": None},
    "k-none": {"client": "idle", "scopes": [], "tenant": None},
    "k-t1": {"client": "tenant-bot", "scopes": [], "tenant": "t1"},
}


async def existing_verify(
    x_api_key: str | None = Security(APIKeyHeader(name="X-API-Key", auto_error=False)),
) -> dict[str, Any] | None:
    if x_api_key == "boom":
        raise HTTPException(418, "the app's own error")
    return MY_KEYS.get(x_api_key) if x_api_key else None


async def build_mode_a() -> AsyncIterator[Env]:
    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    await create_all(engine)  # note: no create_api_keys_table

    async def get_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    principal = api_key_principal_from(
        existing_verify,
        client_id=lambda k: k["client"],
        tenant_id=lambda k: k["tenant"],
        roles=lambda k: k["scopes"],
    )
    app = FastAPI()
    perms = setup_permissions(
        app,
        providers=[Defs()],
        principal_dependency=first_principal(user_principal, principal),
        session_dependency=get_db,
    )

    @app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
    async def reports() -> dict[str, str]:
        return {"report": "ok"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        env = Env(app, perms, sessions, client)
        await env.grant("R", "integration", ["Reports.View"])
        async with sessions() as session:
            await grant_client_permissions(
                perms.create_manager(session), "metrics", ["Reports.View"]
            )
            await grant_client_permissions(
                perms.create_manager(session), "tenant-bot", ["Reports.View"], tenant_id="t1"
            )
            await session.commit()
        yield env
    await engine.dispose()


async def test_mode_a_adapter() -> None:
    async for env in build_mode_a():
        get = env.client.get
        assert (await get("/reports")).status_code == 401  # None -> anonymous
        assert (await get("/reports", headers={"x-api-key": "nope"})).status_code == 401
        assert (await get("/reports", headers={"x-api-key": "boom"})).status_code == 418
        assert (await get("/reports", headers={"x-api-key": "k-billing"})).status_code == 200
        assert (await get("/reports", headers={"x-api-key": "k-direct"})).status_code == 200
        assert (await get("/reports", headers={"x-api-key": "k-none"})).status_code == 403
        assert (await get("/reports", headers={"x-api-key": "k-t1"})).status_code == 200


async def test_mode_a_needs_no_api_key_table() -> None:
    async for env in build_mode_a():
        async with env.sessions() as session:
            conn = await session.connection()
            tables = await conn.run_sync(lambda c: inspect(c).get_table_names())
        assert "perm_api_keys" not in tables
        assert "perm_grants" in tables


async def test_adapter_treats_an_empty_client_id_as_anonymous() -> None:
    async def verify() -> dict[str, str]:
        return {"client": ""}

    dep = api_key_principal_from(verify, client_id=lambda k: k["client"])
    assert await dep(key={"client": ""}) is None  # type: ignore[call-arg]
    assert await dep(key=None) is None  # type: ignore[call-arg]
    principal = await dep(key={"client": "x"})  # type: ignore[call-arg]
    assert principal == CurrentPrincipal(client_id="x")


# --------------------------------------------------------------------------- first_principal


async def test_first_principal_accepts_a_user_or_a_key(env: Env) -> None:
    created = await env.create_key(client_id="k")
    await env.grant("C", "k", ["Reports.View"])
    await env.grant("U", "alice", ["Reports.View"])
    assert (await env.client.get("/reports")).status_code == 401
    assert (await env.client.get("/reports", headers={"x-user": "alice"})).status_code == 200
    assert (await env.client.get("/reports", headers=key_header(created))).status_code == 200
    both = {"x-user": "bob", **key_header(created)}  # the first dependency wins
    assert (await env.client.get("/reports", headers=both)).status_code == 403


async def test_first_principal_keeps_every_security_scheme() -> None:
    app = FastAPI()
    user_scheme = APIKeyHeader(name="X-User-Token", auto_error=False, scheme_name="UserToken")

    async def user(token: str | None = Security(user_scheme)) -> CurrentPrincipal | None:
        return CurrentPrincipal(user_id=token) if token else None

    setup_permissions(
        app,
        providers=[Defs()],
        principal_dependency=first_principal(user, builtin_api_key_principal()),
        session_dependency=lambda: None,
    )

    @app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
    async def reports() -> dict[str, str]:
        return {}

    schema = app.openapi()
    assert {"UserToken", "ApiKeyHeader"} <= set(schema["components"]["securitySchemes"])
    security = schema["paths"]["/reports"]["get"]["security"]
    assert security == [{"UserToken": []}, {"ApiKeyHeader": []}]
    assert app.openapi() is schema  # cached, not patched twice


def test_first_principal_needs_a_dependency() -> None:
    with pytest.raises(ValueError):
        first_principal()


# --------------------------------------------------------------------------- core is unaffected


def test_importing_api_keys_does_not_import_sqlalchemy() -> None:
    script = (
        "import sys\n"
        "import fastapi_permission_management\n"
        "import fastapi_permission_management.api_keys\n"
        "assert not [m for m in sys.modules if m.split('.')[0] == 'sqlalchemy']\n"
    )
    subprocess.run([sys.executable, "-c", script], check=True)
