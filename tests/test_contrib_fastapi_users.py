"""The optional fastapi-users integration: principal adapter and UserManager mixin."""

from __future__ import annotations

import subprocess
import sys
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi_users import BaseUserManager, FastAPIUsers, UUIDIDMixin, schemas
from fastapi_users.authentication import AuthenticationBackend, BearerTransport, JWTStrategy
from fastapi_users.db import SQLAlchemyBaseUserTableUUID, SQLAlchemyUserDatabase
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryBackend,
    InMemoryPermissionCache,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.contrib.fastapi_users import (
    PermissionsUserManagerMixin,
    principal_dependency,
)
from fastapi_permission_management.setup import PermissionsModule
from fastapi_permission_management.stores import Role
from fastapi_permission_management.stores.sqlalchemy import create_all

SECRET = "test-secret-test-secret-test-secret-0123"


class Base(DeclarativeBase):
    pass


class User(SQLAlchemyBaseUserTableUUID, Base):
    pass


class UserRead(schemas.BaseUser[uuid.UUID]):
    pass


class UserCreate(schemas.BaseUserCreate):
    pass


class Perms(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.Read")


class AppManager(UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    """Stands in for the app's own manager, with its own hooks."""

    reset_password_token_secret = SECRET
    verification_token_secret = SECRET
    events: list[str] = []  # noqa: RUF012 - shared on purpose, reset by the fixture

    async def on_after_register(self, user: User, request: Any = None) -> None:
        self.events.append(f"register:{user.email}")

    async def on_after_delete(self, user: User, request: Any = None) -> None:
        self.events.append(f"delete:{user.email}")


@dataclass
class Env:
    app: FastAPI
    client: httpx.AsyncClient
    sessions: async_sessionmaker[AsyncSession]
    module: PermissionsModule
    cache: InMemoryPermissionCache
    manager_cls: type[Any]
    events: list[str] = field(default_factory=list)

    async def manager(self, session: AsyncSession) -> Any:
        return self.manager_cls(SQLAlchemyUserDatabase(session, User))

    async def create_user(self, email: str, **flags: Any) -> User:
        async with self.sessions() as session:
            manager = await self.manager(session)
            user: User = await manager.create(
                UserCreate(email=email, password="password-123", **flags), safe=False
            )
            return user

    async def login(self, email: str) -> dict[str, str]:
        resp = await self.client.post(
            "/auth/jwt/login", data={"username": email, "password": "password-123"}
        )
        assert resp.status_code == 200, resp.text
        return {"authorization": f"Bearer {resp.json()['access_token']}"}

    async def seed_role(self, name: str, tenant_id: str | None = None, **flags: bool) -> None:
        async with self.sessions() as session:
            await self.module.create_role_store(session).add(
                Role(name=name, tenant_id=tenant_id, **flags)
            )
            await session.commit()

    async def grant(self, provider: str, key: str, tenant_id: str | None = None) -> None:
        async with self.sessions() as session:
            await self.module.create_manager(session).grant(
                "Reports.Read", provider, key, tenant_id
            )
            await session.commit()

    async def assign(self, user: User, roles: list[str], tenant_id: str | None = None) -> None:
        async with self.sessions() as session:
            await self.module.create_user_role_store(session).set_roles(
                str(user.id), tenant_id, roles
            )
            await session.commit()

    async def roles_of(self, user_id: Any, tenant_id: str | None = None) -> list[str]:
        async with self.sessions() as session:
            return await self.module.create_user_role_store(session).get_roles(
                str(user_id), tenant_id
            )

    async def status(self, headers: dict[str, str] | None = None) -> int:
        return (await self.client.get("/reports", headers=headers)).status_code


@pytest.fixture
async def build(tmp_path: Path) -> AsyncIterator[Callable[..., Any]]:
    engines: list[Any] = []
    clients: list[httpx.AsyncClient] = []

    async def make(
        *,
        verified: bool = False,
        superuser_role: str | None = None,
        manager_attrs: dict[str, Any] | None = None,
        tenant_getter: Callable[[Any], str | None] | None = None,
        with_mixin: bool = True,
    ) -> Env:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/{uuid.uuid4().hex}.db")
        engines.append(engine)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await create_all(engine)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        cache = InMemoryPermissionCache(ttl=300)
        AppManager.events = []
        bases = (PermissionsUserManagerMixin, AppManager) if with_mixin else (AppManager,)
        manager_cls = type(
            "UserManager", bases, {"permissions_cache": cache, **(manager_attrs or {})}
        )

        async def get_db() -> AsyncIterator[AsyncSession]:
            async with sessions() as session:
                yield session

        async def get_user_manager(session: AsyncSession = Depends(get_db)) -> Any:
            yield manager_cls(SQLAlchemyUserDatabase(session, User))

        backend = AuthenticationBackend(
            "jwt",
            BearerTransport("auth/jwt/login"),
            lambda: JWTStrategy(secret=SECRET, lifetime_seconds=600),
        )
        users = FastAPIUsers[User, uuid.UUID](get_user_manager, [backend])
        app = FastAPI()
        app.include_router(users.get_auth_router(backend), prefix="/auth/jwt")
        app.include_router(users.get_register_router(UserRead, UserCreate), prefix="/auth")
        module = setup_permissions(
            app,
            providers=[Perms()],
            principal_dependency=principal_dependency(
                users,
                verified=verified,
                superuser_role=superuser_role,
                tenant_getter=tenant_getter,
            ),
            session_dependency=get_db,
            cache=cache,
            role_source="both",
        )

        @app.get("/reports", dependencies=[Depends(require_permission("Reports.Read"))])
        async def reports() -> list[str]:
            return ["Q1"]

        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
        clients.append(client)
        return Env(app, client, sessions, module, cache, manager_cls, AppManager.events)

    yield make
    for client in clients:
        await client.aclose()
    for engine in engines:
        await engine.dispose()


# --- the core never imports fastapi-users --------------------------------------------------


def _run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)


def test_core_imports_without_fastapi_users() -> None:
    code = (
        "import sys\n"
        "sys.modules['fastapi_users'] = None  # makes `import fastapi_users` fail\n"
        "import fastapi_permission_management\n"
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr


def test_core_import_does_not_load_fastapi_users() -> None:
    code = (
        "import sys, fastapi_permission_management\n"
        "loaded = [m for m in sys.modules if m.split('.')[0] == 'fastapi_users']\n"
        "assert not loaded, loaded\n"
        "assert 'fastapi_permission_management.contrib.fastapi_users' not in sys.modules\n"
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr


def test_contrib_without_fastapi_users_names_the_extra() -> None:
    code = (
        "import sys\n"
        "sys.modules['fastapi_users'] = None\n"
        "import fastapi_permission_management.contrib.fastapi_users\n"
    )
    result = _run(code)
    assert result.returncode != 0
    assert "ImportError" in result.stderr
    assert "fastapi-permission-management[fastapi-users]" in result.stderr


# --- principal adapter --------------------------------------------------------------------


async def test_anonymous_gets_401(build: Any) -> None:
    env: Env = await build()
    assert await env.status() == 401
    assert await env.status({"authorization": "Bearer not-a-token"}) == 401


async def test_normal_user_roles_come_from_the_store(build: Any) -> None:
    env: Env = await build()
    user = await env.create_user("a@x.io")
    headers = await env.login("a@x.io")
    assert await env.status(headers) == 403  # no role, no grant
    await env.seed_role("reader")
    await env.grant("R", "reader")
    await env.assign(user, ["reader"])
    assert await env.status(headers) == 200


async def test_inactive_user_is_treated_as_anonymous(build: Any) -> None:
    env: Env = await build()
    user = await env.create_user("a@x.io")
    headers = await env.login("a@x.io")
    await env.grant("U", str(user.id))
    assert await env.status(headers) == 200
    async with env.sessions() as session:
        await SQLAlchemyUserDatabase(session, User).update(user, {"is_active": False})
    assert await env.status(headers) == 401


async def test_unverified_user_is_anonymous_when_verified_required(build: Any) -> None:
    env: Env = await build(verified=True)
    unverified = await env.create_user("u@x.io")
    verified = await env.create_user("v@x.io", is_verified=True)
    await env.grant("U", str(unverified.id))
    await env.grant("U", str(verified.id))
    assert await env.status(await env.login("u@x.io")) == 401
    assert await env.status(await env.login("v@x.io")) == 200


async def test_unverified_user_is_fine_by_default(build: Any) -> None:
    env: Env = await build()
    user = await env.create_user("u@x.io")
    await env.grant("U", str(user.id))
    assert await env.status(await env.login("u@x.io")) == 200


async def test_superuser_gets_the_superuser_role(build: Any) -> None:
    env: Env = await build(superuser_role="admin")
    await env.create_user("root@x.io", is_superuser=True)
    await env.create_user("bob@x.io")
    await env.grant("R", "admin")
    assert await env.status(await env.login("root@x.io")) == 200
    assert await env.status(await env.login("bob@x.io")) == 403


async def test_superuser_without_superuser_role_gets_nothing_special(build: Any) -> None:
    env: Env = await build()
    await env.create_user("root@x.io", is_superuser=True)
    await env.grant("R", "admin")
    assert await env.status(await env.login("root@x.io")) == 403


async def test_dependency_maps_user_to_principal() -> None:
    fake = SimpleNamespace(current_user=lambda **kw: lambda: None)
    dep = principal_dependency(
        fake,  # type: ignore[arg-type]
        superuser_role="root",
        tenant_getter=lambda u: f"t{u.org}",
        roles_getter=lambda u: iter(["a", "root"]),
    )
    user = SimpleNamespace(id=42, is_superuser=True, org=7)
    principal = await dep(user=user)  # type: ignore[call-arg]
    assert principal == CurrentPrincipal(user_id="42", roles=["a", "root"], tenant_id="t7")
    assert await dep(user=None) is None  # type: ignore[call-arg]


async def test_dependency_requests_optional_active_verified() -> None:
    seen: dict[str, Any] = {}

    def current_user(**kwargs: Any) -> Callable[[], None]:
        seen.update(kwargs)
        return lambda: None

    principal_dependency(SimpleNamespace(current_user=current_user), active=False, verified=True)  # type: ignore[arg-type]
    assert seen == {"optional": True, "active": False, "verified": True}


# --- user manager mixin -------------------------------------------------------------------


async def register(env: Env, email: str) -> str:
    resp = await env.client.post(
        "/auth/register", json={"email": email, "password": "password-123"}
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


async def test_register_assigns_default_roles_and_persists_them(build: Any) -> None:
    env: Env = await build()
    await env.seed_role("member", is_default=True)
    await env.seed_role("other")  # not default
    await env.grant("R", "member")
    user_id = await register(env, "new@x.io")
    assert await env.roles_of(user_id) == ["member"]  # read through a fresh session
    assert await env.status(await env.login("new@x.io")) == 200
    assert env.events == ["register:new@x.io"]  # the app's own hook still runs


async def test_register_assigns_defaults_of_the_users_tenant_only(build: Any) -> None:
    env: Env = await build(manager_attrs={"permissions_tenant_getter": lambda user: "t1"})
    await env.seed_role("host-default", is_default=True)
    await env.seed_role("t1-default", "t1", is_default=True)
    await env.seed_role("t1-plain", "t1")
    await env.seed_role("t2-default", "t2", is_default=True)
    user_id = await register(env, "new@x.io")
    assert await env.roles_of(user_id, "t1") == ["t1-default"]
    assert await env.roles_of(user_id, None) == []
    assert await env.roles_of(user_id, "t2") == []


async def test_register_without_default_roles_assigns_nothing(build: Any) -> None:
    env: Env = await build()
    user_id = await register(env, "new@x.io")
    assert await env.roles_of(user_id) == []


async def test_register_keeps_roles_the_user_already_has(build: Any) -> None:
    env: Env = await build()
    await env.seed_role("member", is_default=True)
    async with env.sessions() as session:
        user = await (await env.manager(session)).create(
            UserCreate(email="a@x.io", password="password-123"), safe=False
        )
    assert await env.roles_of(user.id) == ["member"]
    await env.assign(user, ["member", "extra"])
    async with env.sessions() as session:
        await (await env.manager(session)).on_after_register(user)
    assert await env.roles_of(user.id) == ["member", "extra"]


async def test_app_hook_in_subclass_can_call_super(build: Any) -> None:
    calls: list[str] = []

    class Sub(PermissionsUserManagerMixin, AppManager):
        async def on_after_register(self, user: User, request: Any = None) -> None:
            calls.append("before")
            await super().on_after_register(user, request)
            calls.append("after")

    env: Env = await build()
    async with env.sessions() as s:
        user = SimpleNamespace(id=uuid.uuid4(), email="s@x.io")
        await Sub(SQLAlchemyUserDatabase(s, User)).on_after_register(user)  # type: ignore[arg-type]
    assert calls == ["before", "after"]
    assert AppManager.events[-1] == "register:s@x.io"


async def test_delete_removes_assignments_and_grants_and_invalidates_cache(build: Any) -> None:
    env: Env = await build()
    user = await env.create_user("a@x.io")
    other = await env.create_user("b@x.io")
    headers = await env.login("a@x.io")
    await env.seed_role("reader")
    await env.grant("R", "reader")
    await env.grant("U", str(user.id))
    await env.grant("U", str(other.id))
    await env.assign(user, ["reader"])
    await env.assign(other, ["reader"])

    principal = CurrentPrincipal(user_id=str(user.id))
    async with env.sessions() as session:
        checker = env.module.create_checker(session)
        assert await checker.is_granted(principal, "Reports.Read")  # fills the cache
    assert await env.status(headers) == 200

    async with env.sessions() as session:
        await (await env.manager(session)).delete(user)
    assert env.events[-1] == "delete:a@x.io"  # the app's own hook still runs

    assert await env.roles_of(user.id) == []
    async with env.sessions() as session:
        grants = env.module.create_manager(session)
        assert not [g for g in await grants.get_all("U", str(user.id)) if g.is_granted]
        assert [g for g in await grants.get_all("U", str(other.id)) if g.is_granted]
        # a stale cache entry would still say True
        checker = env.module.create_checker(session)
        assert not await checker.is_granted(principal, "Reports.Read")
    assert await env.roles_of(other.id) == ["reader"]  # other users are untouched
    assert await env.status(headers) == 401  # and the deleted user's token is dead


async def test_delete_only_touches_the_users_tenant(build: Any) -> None:
    env: Env = await build(manager_attrs={"permissions_tenant_getter": lambda user: "t1"})
    user = await env.create_user("a@x.io")
    await env.assign(user, ["r"], "t1")
    await env.assign(user, ["r"], None)
    await env.grant("U", str(user.id), "t1")
    async with env.sessions() as session:
        await (await env.manager(session)).delete(user)
    assert await env.roles_of(user.id, "t1") == []
    assert await env.roles_of(user.id, None) == ["r"]


async def test_hooks_without_a_session_source_fail_clearly() -> None:
    class Bare(PermissionsUserManagerMixin):
        user_db = object()

    with pytest.raises(RuntimeError, match="permissions_session_factory"):
        await Bare().on_after_register(SimpleNamespace(id=1))
    with pytest.raises(RuntimeError, match="permissions_session_factory"):
        await Bare().on_after_delete(SimpleNamespace(id=1))


async def test_session_factory_for_other_user_databases(build: Any) -> None:
    env: Env = await build()
    await env.seed_role("member", is_default=True)

    class Custom(PermissionsUserManagerMixin):
        user_db = object()  # not SQLAlchemyUserDatabase
        permissions_session_factory = env.sessions

    user = SimpleNamespace(id=uuid.uuid4())
    await Custom().on_after_register(user)
    assert await env.roles_of(user.id) == ["member"]  # committed by the mixin
    await Custom().on_after_delete(user)
    assert await env.roles_of(user.id) == []


async def test_failure_rolls_back_and_propagates(build: Any) -> None:
    env: Env = await build()
    await env.seed_role("member", is_default=True)

    class Boom(AppManager):
        async def on_after_register(self, user: Any, request: Any = None) -> None:
            raise ValueError("app hook failed")

    class Custom(PermissionsUserManagerMixin, Boom):
        permissions_session_factory = env.sessions

    user = SimpleNamespace(id=uuid.uuid4())
    with pytest.raises(ValueError, match="app hook failed"):
        await Custom(SQLAlchemyUserDatabase(None, User)).on_after_register(user)  # type: ignore[arg-type]
    assert await env.roles_of(user.id) == ["member"]  # assigned before the app hook ran


async def test_session_error_rolls_back(build: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyRoleStore

    env: Env = await build()

    async def boom(self: Any, tenant_id: str | None) -> list[Role]:
        raise ValueError("db down")

    monkeypatch.setattr(SqlAlchemyRoleStore, "list_default", boom)
    async with env.sessions() as session:
        manager = await env.manager(session)
        with pytest.raises(ValueError, match="db down"):
            await manager.on_after_register(SimpleNamespace(id=uuid.uuid4()))


async def test_mixin_uses_the_configured_modules_backend() -> None:
    backend = InMemoryBackend()
    cache = InMemoryPermissionCache(ttl=300)
    module = setup_permissions(
        FastAPI(),
        providers=[Perms()],
        principal_dependency=lambda: None,
        backend=backend,
        cache=cache,
    )
    await backend.role_store(None).add(Role(name="member", is_default=True))
    await backend.commit(None)

    class Manager(PermissionsUserManagerMixin):
        permissions_module = module  # no session factory, no SQLAlchemy user database
        user_db = object()

    user = SimpleNamespace(id=uuid.uuid4())
    await Manager().on_after_register(user)
    assert await backend.user_role_store(None).get_roles(str(user.id), None) == ["member"]

    await module.create_manager(None).grant("Reports.Read", "U", str(user.id))
    await backend.commit(None)
    await Manager().on_after_delete(user)
    assert await backend.user_role_store(None).get_roles(str(user.id), None) == []
    assert not await backend.grant_store(None).get_grants("U", str(user.id), None)


async def test_on_after_delete_emits_a_revoke_per_grant_only_after_commit() -> None:
    backend = InMemoryBackend()
    log: list[str] = []
    original_commit = backend.commit

    async def commit(ctx: Any = None) -> None:
        log.append("commit")
        await original_commit(ctx)

    backend.commit = commit  # type: ignore[method-assign]

    class TwoPerms(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            group = ctx.add_group("Reports")
            group.add_permission("Reports.Read")
            group.add_permission("Reports.Write")

    module = setup_permissions(
        FastAPI(),
        providers=[TwoPerms()],
        principal_dependency=lambda: None,
        backend=backend,
        event_handlers=[lambda e: log.append(f"event:{e.event_type}")],
    )

    class Manager(PermissionsUserManagerMixin):
        permissions_module = module
        user_db = object()

    user = SimpleNamespace(id=uuid.uuid4())
    uid = str(user.id)
    manager = module.create_manager(None)
    await manager.grant("Reports.Read", "U", uid)
    await manager.grant("Reports.Write", "U", uid)
    await backend.commit(None)
    log.clear()

    await Manager().on_after_delete(user)
    assert log[0] == "commit"
    assert sorted(log[1:]) == ["event:PermissionRevoked"] * 2
    assert not await backend.grant_store(None).get_grants("U", uid, None)

    log.clear()
    await Manager().on_after_delete(user)  # nothing left to remove: no event
    assert [e for e in log if e.startswith("event:")] == []


async def test_mixin_emits_events_after_its_commit() -> None:
    backend = InMemoryBackend()
    seen: list[Any] = []
    module = setup_permissions(
        FastAPI(),
        providers=[Perms()],
        principal_dependency=lambda: None,
        backend=backend,
        event_handlers=[seen.append],
    )
    await backend.role_store(None).add(Role(name="member", is_default=True))
    await backend.commit(None)

    class Manager(PermissionsUserManagerMixin):
        permissions_module = module
        user_db = object()

    user = SimpleNamespace(id=uuid.uuid4())
    await Manager().on_after_register(user)
    [registered] = seen
    assert registered.event_type == "UserRolesChanged"
    assert (registered.user_id, registered.added) == (str(user.id), ("member",))
    assert registered.actor is None

    await Manager().on_after_register(user)  # roles unchanged: nothing new
    assert len(seen) == 1

    seen.clear()
    await module.create_manager(None).grant("Reports.Read", "U", str(user.id))
    await backend.commit(None)
    await Manager().on_after_delete(user)
    assert [e.event_type for e in seen] == ["UserRolesChanged", "PermissionRevoked"]
    assert seen[0].removed == ("member",)
    assert (seen[1].name, seen[1].provider_name, seen[1].provider_key) == (
        "Reports.Read",
        "U",
        str(user.id),
    )
