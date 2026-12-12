"""httpx tests against an app with its own ``get_db`` and ``get_current_user``."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
from fastapi import APIRouter, Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryPermissionGrantStore,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionGrant,
    PermissionsModule,
    RoutePermissionError,
    UserPermissionValueProvider,
    permission_required,
    require_any_permission,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("Book")
        books = g.add_permission("Book.Books")
        books.add_child("Book.Books.Create")
        g.add_permission("Book.Other")


@dataclass
class User:
    id: int
    role_names: list[str]


USERS = {"alice": User(1, ["editor"]), "bob": User(2, [])}


@dataclass
class Env:
    app: FastAPI
    module: PermissionsModule
    sessions: async_sessionmaker[AsyncSession]


# The app's existing auth dependencies.
async def get_current_user(x_user: str | None = Header(default=None)) -> User | None:
    return USERS.get(x_user) if x_user else None


async def current_principal(
    user: User | None = Depends(get_current_user),
) -> CurrentPrincipal | None:
    if user is None:
        return None
    return CurrentPrincipal(user_id=str(user.id), roles=user.role_names)


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    await create_all(engine)
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    # The app's existing get_db.
    async def get_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    app = FastAPI()
    module = setup_permissions(
        app, [Defs()], principal_dependency=current_principal, session_dependency=get_db
    )

    @app.post("/dep", dependencies=[Depends(require_permission("Book.Books.Create"))])
    async def dep() -> dict[str, str]:
        return {"ok": "dep"}

    @app.get("/deco")
    @permission_required("Book.Books")
    async def deco(q: int = 0) -> dict[str, int]:
        return {"q": q}

    @app.get("/sync")
    @permission_required("Book.Books")
    def sync_route() -> dict[str, str]:
        return {"ok": "sync"}

    @app.get("/any", dependencies=[Depends(require_any_permission("Book.Books", "Book.Other"))])
    async def any_route() -> dict[str, str]:
        return {"ok": "any"}

    @app.get("/all", dependencies=[Depends(require_permission("Book.Books", "Book.Other"))])
    async def all_route() -> dict[str, str]:
        return {"ok": "all"}

    yield Env(app, module, sessions)
    await engine.dispose()


@pytest.fixture
async def client(env: Env) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=env.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        yield c


async def grant(env: Env, name: str, provider: str = "U", key: str = "2") -> None:
    async with env.sessions() as session:
        await env.module.create_manager(session).grant(name, provider, key)
        await session.commit()


async def test_no_principal_is_401(client: httpx.AsyncClient) -> None:
    assert (await client.post("/dep")).status_code == 401
    assert (await client.get("/deco")).status_code == 401


async def test_denied_is_403_and_granted_is_200(env: Env, client: httpx.AsyncClient) -> None:
    headers = {"x-user": "bob"}
    assert (await client.post("/dep", headers=headers)).status_code == 403
    await grant(env, "Book.Books")  # parent only: child still denied
    assert (await client.post("/dep", headers=headers)).status_code == 403
    await grant(env, "Book.Books.Create")
    assert (await client.post("/dep", headers=headers)).status_code == 200


async def test_role_grant_from_principal(env: Env, client: httpx.AsyncClient) -> None:
    headers = {"x-user": "alice"}
    assert (await client.get("/deco", headers=headers)).status_code == 403
    await grant(env, "Book.Books", "R", "editor")
    assert (await client.get("/deco", headers=headers)).status_code == 200


async def test_decorator_keeps_params_and_sync(env: Env, client: httpx.AsyncClient) -> None:
    await grant(env, "Book.Books")
    headers = {"x-user": "bob"}
    resp = await client.get("/deco", params={"q": 5}, headers=headers)
    assert resp.json() == {"q": 5}
    assert (await client.get("/sync", headers=headers)).json() == {"ok": "sync"}
    assert (await client.get("/sync")).status_code == 401


async def test_any_and_all(env: Env, client: httpx.AsyncClient) -> None:
    headers = {"x-user": "bob"}
    await grant(env, "Book.Other")
    assert (await client.get("/any", headers=headers)).status_code == 200
    assert (await client.get("/all", headers=headers)).status_code == 403
    await grant(env, "Book.Books")
    assert (await client.get("/all", headers=headers)).status_code == 200


async def test_valid_routes_pass_startup(env: Env) -> None:
    async with env.app.router.lifespan_context(env.app):
        pass


async def test_startup_fails_naming_route_and_permission(env: Env) -> None:
    @env.app.get("/bad", dependencies=[Depends(require_permission("Nope.Missing"))])
    async def bad() -> None: ...

    @env.app.get("/bad2")
    @permission_required("Nope.Decorated")
    async def bad2() -> None: ...

    with pytest.raises(RoutePermissionError) as exc:
        async with env.app.router.lifespan_context(env.app):
            pass
    message = str(exc.value)
    assert "GET /bad " in message and "'Nope.Missing'" in message
    assert "GET /bad2" in message and "'Nope.Decorated'" in message


async def test_startup_scan_covers_included_routers(env: Env) -> None:
    router = APIRouter(dependencies=[Depends(require_permission("Nope.Router"))])

    @router.get("/r")
    async def r() -> None: ...

    env.app.include_router(router, prefix="/api")
    with pytest.raises(RoutePermissionError, match=r"/api/r.*Nope\.Router"):
        env.module.validate_routes(env.app)


def test_require_permission_needs_names() -> None:
    with pytest.raises(ValueError, match="at least one"):
        require_permission()


async def test_custom_value_providers_and_mounted_app() -> None:
    store = InMemoryPermissionGrantStore()
    await store.add(PermissionGrant("Book.Other", "U", "2"))

    async def no_session() -> None:
        return None

    app = FastAPI()
    module = setup_permissions(
        app,
        [Defs()],
        principal_dependency=current_principal,
        session_dependency=no_session,
        value_providers=lambda _session: [UserPermissionValueProvider(store)],
    )
    sub = FastAPI()

    @sub.get("/y", dependencies=[Depends(require_permission("Missing.Perm"))])
    async def y() -> None: ...

    app.mount("/sub", sub)
    with pytest.raises(RoutePermissionError, match=r"/y.*Missing\.Perm"):
        module.validate_routes(app)

    @app.get("/ok", dependencies=[Depends(require_permission("Book.Other"))])
    async def ok() -> str:
        return "ok"

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        assert (await c.get("/ok", headers={"x-user": "bob"})).status_code == 200
        assert (await c.get("/ok", headers={"x-user": "alice"})).status_code == 403
