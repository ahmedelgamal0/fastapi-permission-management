"""Reusable conformance suite: the contract every storage backend must satisfy.

``BackendContract`` holds the tests; ``test_backend_conformance.py`` runs it. Each backend
is one entry in ``BACKENDS``: an async context manager factory yielding a ``BackendHandle``.
A new backend (Tortoise, Piccolo, Beanie, ...) adds its entry and nothing else; see
``docs/guide/storage-backends.md``.

Contract notes the tests rely on:

* stores only write; ``backend.commit(ctx)`` makes writes durable and ``rollback`` discards
  everything since the last commit;
* data committed through one context is visible from a fresh context;
* ``tenant_id=None`` is the host and is isolated from every tenant.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI, Header

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryBackend,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionManagementPermissionNames,
    PermissionsModule,
    Role,
    RolePermissionValueProvider,
    SqlAlchemyBackend,
    StorageBackend,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.base import PermissionGrant


@dataclass
class BackendHandle:
    """A ready backend plus how to obtain the per-request context it works with."""

    backend: StorageBackend[Any]
    #: The app's ``session_dependency``; ``None`` when the backend needs no context.
    session_dependency: Callable[..., Any] | None
    #: Opens a fresh context (a new session / transaction handle; ``None`` if there is none).
    open_ctx: Callable[[], AbstractAsyncContextManager[Any]]
    #: False for a backend that applies writes immediately (e.g. Beanie without a transaction):
    #: the rollback tests are skipped for it.
    supports_rollback: bool = True


BackendFactory = Callable[[], AbstractAsyncContextManager[BackendHandle]]


@asynccontextmanager
async def postgres_database() -> AsyncIterator[Any]:
    """A throw-away PostgreSQL database in the server of ``POSTGRES_URL``, dropped afterwards.

    Yields the SQLAlchemy ``URL`` (asyncpg driver) of the fresh database, so tests never leak
    into each other. Skips with the reason when ``POSTGRES_URL`` is not set.
    """
    import os
    import uuid

    url = os.environ.get("POSTGRES_URL")
    if not url:
        pytest.skip("POSTGRES_URL is not set: start PostgreSQL to run the PostgreSQL backends")

    import asyncpg
    from sqlalchemy.engine import make_url

    base = make_url(url)
    name = f"fpm_test_{uuid.uuid4().hex[:12]}"
    admin_dsn = base.set(drivername="postgresql").render_as_string(hide_password=False)
    admin = await asyncpg.connect(admin_dsn)
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        try:
            yield base.set(database=name)
        finally:
            await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        await admin.close()


@asynccontextmanager
async def _sqlalchemy_backend(
    sqlmodel: bool = False, postgres: bool = False
) -> AsyncIterator[BackendHandle]:
    from contextlib import AsyncExitStack

    from sqlalchemy import event
    from sqlalchemy.ext.asyncio import create_async_engine

    async with AsyncExitStack() as stack:
        if postgres:
            url = await stack.enter_async_context(postgres_database())
            engine = create_async_engine(url)
        else:
            engine = create_async_engine("sqlite+aiosqlite:///:memory:")

            # pysqlite does not BEGIN before a SAVEPOINT, which would commit early and defeat
            # the rollback tests (SQLAlchemy's documented workaround).
            @event.listens_for(engine.sync_engine, "connect")
            def _no_autobegin(dbapi_conn: Any, _: Any) -> None:
                dbapi_conn.isolation_level = None

            @event.listens_for(engine.sync_engine, "begin")
            def _begin(conn: Any) -> None:
                conn.exec_driver_sql("BEGIN")

        try:
            async for handle in _sqlalchemy_handle(engine, sqlmodel):
                yield handle
        finally:
            await engine.dispose()


async def _sqlalchemy_handle(engine: Any, sqlmodel: bool) -> AsyncIterator[BackendHandle]:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from fastapi_permission_management.stores.sqlalchemy import create_all

    await create_all(engine)
    session_class: type[AsyncSession] = AsyncSession
    if sqlmodel:  # SQLModel's AsyncSession subclasses SQLAlchemy's and adds ``exec``
        from sqlmodel.ext.asyncio.session import AsyncSession as SQLModelAsyncSession

        session_class = SQLModelAsyncSession
    sessions = async_sessionmaker(engine, class_=session_class, expire_on_commit=False)

    async def get_db() -> AsyncIterator[Any]:
        async with sessions() as session:
            yield session

    yield BackendHandle(SqlAlchemyBackend(), get_db, sessions)


def _sqlmodel_backend() -> AbstractAsyncContextManager[BackendHandle]:
    return _sqlalchemy_backend(sqlmodel=True)


def _sqlalchemy_postgres_backend() -> AbstractAsyncContextManager[BackendHandle]:
    return _sqlalchemy_backend(postgres=True)


def _sqlmodel_postgres_backend() -> AbstractAsyncContextManager[BackendHandle]:
    return _sqlalchemy_backend(sqlmodel=True, postgres=True)


@asynccontextmanager
async def _in_memory_backend() -> AsyncIterator[BackendHandle]:
    @asynccontextmanager
    async def open_ctx() -> AsyncIterator[None]:
        yield None

    yield BackendHandle(InMemoryBackend(), None, open_ctx)


def _beanie_major() -> int:
    from importlib.metadata import version

    return int(version("beanie").split(".")[0])


@asynccontextmanager
async def beanie_database(*, transactions: bool) -> AsyncIterator[tuple[Any, Any]]:
    """A throwaway MongoDB database as ``(client, database)``, dropped afterwards.

    Uses the real server in ``MONGODB_URL`` (CI runs a single-node replica set). Without it,
    falls back to ``mongomock-motor`` (Beanie 1.x only, no transactions); otherwise skips
    with the reason.
    """
    import inspect
    import os
    import uuid

    url = os.environ.get("MONGODB_URL")
    name = f"fpm_test_{uuid.uuid4().hex[:12]}"
    if url:
        if _beanie_major() >= 2:
            from pymongo import AsyncMongoClient

            client: Any = AsyncMongoClient(url)
        else:
            from motor.motor_asyncio import AsyncIOMotorClient

            client = AsyncIOMotorClient(url)
    elif transactions:
        pytest.skip("MONGODB_URL is not set: transactions need a real MongoDB replica set")
    elif _beanie_major() >= 2:
        pytest.skip("MONGODB_URL is not set and mongomock-motor only works with Beanie < 2")
    else:
        from mongomock_motor import AsyncMongoMockClient

        client = AsyncMongoMockClient()
    try:
        yield client, client[name]
    finally:
        await client.drop_database(name)
        closed = client.close()
        if inspect.isawaitable(closed):
            await closed


async def _beanie_handle(transactions: bool) -> AsyncIterator[BackendHandle]:
    from beanie import init_beanie

    from fastapi_permission_management.stores.beanie import (
        BeanieBackend,
        document_models,
        transaction_session,
    )

    async with beanie_database(transactions=transactions) as (client, database):
        await init_beanie(database=database, document_models=document_models())

        @asynccontextmanager
        async def open_ctx() -> AsyncIterator[Any]:
            if transactions:
                async with transaction_session(client) as session:
                    yield session
            else:
                yield None

        async def get_session() -> AsyncIterator[Any]:
            async with open_ctx() as session:
                yield session

        yield BackendHandle(
            BeanieBackend(), get_session if transactions else None, open_ctx, transactions
        )


@asynccontextmanager
async def _beanie_backend() -> AsyncIterator[BackendHandle]:
    """No client session: writes apply immediately, rollback cannot undo them."""
    async for handle in _beanie_handle(transactions=False):
        yield handle


@asynccontextmanager
async def _beanie_transactional_backend() -> AsyncIterator[BackendHandle]:
    """A client session with a transaction per request (needs a replica set)."""
    async for handle in _beanie_handle(transactions=True):
        yield handle


@asynccontextmanager
async def tortoise_database(
    modules: list[str] | None = None, db_url: str = "sqlite://:memory:"
) -> AsyncIterator[None]:
    """Initialise Tortoise (SQLite in memory by default) with the permission models."""
    from tortoise import Tortoise
    from tortoise.backends.base.executor import EXECUTOR_CACHE

    # Tortoise caches generated SQL per (connection name, table), not per dialect: without this
    # the placeholders of a PostgreSQL run ($1) would leak into the next SQLite run.
    EXECUTOR_CACHE.clear()
    await Tortoise.init(
        db_url=db_url,
        modules={
            "models": [
                *(modules or []),
                "fastapi_permission_management.stores.tortoise.models",
            ]
        },
    )
    await Tortoise.generate_schemas()
    try:
        yield
    finally:
        await Tortoise.close_connections()


@asynccontextmanager
async def tortoise_postgres_database(modules: list[str] | None = None) -> AsyncIterator[None]:
    """``tortoise_database`` on a fresh PostgreSQL database (skips without ``POSTGRES_URL``)."""
    async with postgres_database() as url:
        db_url = url.set(drivername="postgres").render_as_string(hide_password=False)
        async with tortoise_database(modules, db_url=db_url):
            yield


async def _tortoise_handle(
    transactions: bool, postgres: bool = False
) -> AsyncIterator[BackendHandle]:
    from fastapi_permission_management.stores.tortoise import TortoiseBackend, transaction_session

    database = tortoise_postgres_database() if postgres else tortoise_database()
    async with database:

        @asynccontextmanager
        async def open_ctx() -> AsyncIterator[Any]:
            if transactions:
                async with transaction_session() as session:
                    yield session
            else:
                yield None

        async def get_session() -> AsyncIterator[Any]:
            async with open_ctx() as session:
                yield session

        yield BackendHandle(
            TortoiseBackend(), get_session if transactions else None, open_ctx, transactions
        )


@asynccontextmanager
async def _tortoise_backend() -> AsyncIterator[BackendHandle]:
    """No transaction: writes apply immediately, rollback cannot undo them."""
    async for handle in _tortoise_handle(transactions=False):
        yield handle


@asynccontextmanager
async def _tortoise_transactional_backend() -> AsyncIterator[BackendHandle]:
    """One ``in_transaction()`` per request."""
    async for handle in _tortoise_handle(transactions=True):
        yield handle


@asynccontextmanager
async def _tortoise_postgres_backend() -> AsyncIterator[BackendHandle]:
    async for handle in _tortoise_handle(transactions=False, postgres=True):
        yield handle


@asynccontextmanager
async def _tortoise_postgres_transactional_backend() -> AsyncIterator[BackendHandle]:
    async for handle in _tortoise_handle(transactions=True, postgres=True):
        yield handle


@asynccontextmanager
async def piccolo_postgres_database() -> AsyncIterator[Any]:
    """The Piccolo tables on a fresh PostgreSQL database (skips without ``POSTGRES_URL``)."""
    from piccolo.engine.postgres import PostgresEngine
    from piccolo.table import create_db_tables

    from fastapi_permission_management.stores.piccolo import TABLES

    async with postgres_database() as url:
        engine = PostgresEngine(
            config={
                "host": url.host,
                "port": url.port,
                "user": url.username,
                "password": url.password,
                "database": url.database,
            }
        )
        for table in TABLES:
            table._meta.db = engine
        await create_db_tables(*TABLES, if_not_exists=True)
        yield engine  # no connection pool is started: every query opens and closes a connection


@asynccontextmanager
async def piccolo_database(path: str | None = None) -> AsyncIterator[Any]:
    """A throw-away SQLite file (Piccolo opens a connection per query) with the tables."""
    import tempfile
    from pathlib import Path

    from piccolo.engine.sqlite import SQLiteEngine
    from piccolo.table import create_db_tables

    from fastapi_permission_management.stores.piccolo import TABLES

    with tempfile.TemporaryDirectory() as tmp:
        engine = SQLiteEngine(path=path or str(Path(tmp) / "piccolo.sqlite"))
        for table in TABLES:
            table._meta.db = engine
        await create_db_tables(*TABLES, if_not_exists=True)
        yield engine


async def _piccolo_handle(
    transactions: bool, postgres: bool = False
) -> AsyncIterator[BackendHandle]:
    from fastapi_permission_management.stores.piccolo import PiccoloBackend, transaction_session

    async with piccolo_postgres_database() if postgres else piccolo_database():

        @asynccontextmanager
        async def open_ctx() -> AsyncIterator[Any]:
            if transactions:
                async with transaction_session() as session:
                    yield session
            else:
                yield None

        async def get_session() -> AsyncIterator[Any]:
            async with open_ctx() as session:
                yield session

        yield BackendHandle(
            PiccoloBackend(), get_session if transactions else None, open_ctx, transactions
        )


@asynccontextmanager
async def _piccolo_backend() -> AsyncIterator[BackendHandle]:
    """No transaction: writes apply immediately, rollback cannot undo them."""
    async for handle in _piccolo_handle(transactions=False):
        yield handle


@asynccontextmanager
async def _piccolo_transactional_backend() -> AsyncIterator[BackendHandle]:
    """One ``engine.transaction()`` per request."""
    async for handle in _piccolo_handle(transactions=True):
        yield handle


@asynccontextmanager
async def _piccolo_postgres_backend() -> AsyncIterator[BackendHandle]:
    async for handle in _piccolo_handle(transactions=False, postgres=True):
        yield handle


@asynccontextmanager
async def _piccolo_postgres_transactional_backend() -> AsyncIterator[BackendHandle]:
    async for handle in _piccolo_handle(transactions=True, postgres=True):
        yield handle


#: Add a backend here to run the whole contract against it. The ``*-postgres`` entries need
#: ``POSTGRES_URL`` (each test gets its own database) and skip with a reason without it.
BACKENDS: dict[str, BackendFactory] = {
    "sqlalchemy": _sqlalchemy_backend,
    "sqlmodel": _sqlmodel_backend,
    "sqlalchemy-postgres": _sqlalchemy_postgres_backend,
    "sqlmodel-postgres": _sqlmodel_postgres_backend,
    "tortoise-postgres": _tortoise_postgres_backend,
    "tortoise-postgres-transactions": _tortoise_postgres_transactional_backend,
    "piccolo-postgres": _piccolo_postgres_backend,
    "piccolo-postgres-transactions": _piccolo_postgres_transactional_backend,
    "memory": _in_memory_backend,
    "beanie": _beanie_backend,
    "beanie-transactions": _beanie_transactional_backend,
    "tortoise": _tortoise_backend,
    "tortoise-transactions": _tortoise_transactional_backend,
    "piccolo": _piccolo_backend,
    "piccolo-transactions": _piccolo_transactional_backend,
}

N = PermissionManagementPermissionNames
ALL_MGMT = [N.ROLES, N.ROLES_CREATE, N.ROLES_UPDATE, N.ROLES_DELETE, N.GRANTS]
API = "/api/permission-management"

# user header -> (user id, tenant id)
USERS = {
    "admin": ("admin", None),
    "admin_a": ("admin-a", "a"),
    "admin_b": ("admin-b", "b"),
    "bob": ("bob", None),
    "bob_a": ("bob-a", "a"),
}


class _Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("Book")
        g.add_permission("Book.Books").add_child("Book.Books.Create")
        g.add_permission("Book.Other")


async def _principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    if x_user is None:
        return None
    user_id, tenant = USERS[x_user]
    return CurrentPrincipal(user_id=user_id, tenant_id=tenant)


@dataclass
class AppEnv:
    handle: BackendHandle
    module: PermissionsModule
    client: httpx.AsyncClient


def _hdr(user: str) -> dict[str, str]:
    return {"x-user": user}


class BackendContract:
    """Subclass-free contract tests; the ``handle`` fixture runs them once per backend."""

    @pytest.fixture(params=list(BACKENDS))
    async def handle(self, request: pytest.FixtureRequest) -> AsyncIterator[BackendHandle]:
        async with BACKENDS[request.param]() as h:
            yield h

    @pytest.fixture
    async def app_env(self, handle: BackendHandle) -> AsyncIterator[AppEnv]:
        app = FastAPI()
        module = setup_permissions(
            app,
            [_Defs()],
            principal_dependency=_principal,
            session_dependency=handle.session_dependency,
            backend=handle.backend,
            role_source="both",
        )
        app.include_router(module.router, prefix=API)

        @app.get("/books", dependencies=[Depends(require_permission("Book.Books"))])
        async def books() -> dict[str, str]:
            return {"ok": "books"}

        async with handle.open_ctx() as ctx:
            manager = module.create_manager(ctx)
            for user, tenant in (("admin", None), ("admin-a", "a"), ("admin-b", "b")):
                for name in ALL_MGMT:
                    await manager.grant(name, "U", user, tenant)
            await handle.backend.commit(ctx)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
        try:
            yield AppEnv(handle, module, client)
        finally:
            await client.aclose()

    # ------------------------------------------------------------ grant store

    async def test_grants_add_is_idempotent(self, handle: BackendHandle) -> None:
        g = PermissionGrant("Book.Books", "R", "editor", None)
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            assert await store.add(g) is True
            assert await store.add(g) is False
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            assert await handle.backend.grant_store(ctx).get_grants("R", "editor", None) == [g]

    async def test_grants_lookup_and_delete(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            for name in ("A.One", "A.Two", "A.Three"):
                await store.add(PermissionGrant(name, "R", "x", None))
            await store.add(PermissionGrant("A.One", "U", "x", None))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            assert await store.is_granted("A.One", "R", "x", None)
            assert not await store.is_granted("A.One", "R", "y", None)
            assert await store.get_granted_names(["A.One", "A.Two", "Nope"], "R", "x", None) == {
                "A.One",
                "A.Two",
            }
            assert [g.name for g in await store.get_grants("R", "x", None)] == [
                "A.One",
                "A.Three",
                "A.Two",
            ]
            assert await store.delete(PermissionGrant("A.One", "R", "x", None)) is True
            assert await store.delete(PermissionGrant("A.One", "R", "x", None)) is False
            assert await store.delete_all_for_provider("R", "x", None) == 2
            assert await store.is_granted("A.One", "U", "x", None)  # other provider untouched
            await handle.backend.commit(ctx)

    async def test_grants_tenant_isolation(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            for tenant in (None, "a", "b"):
                await store.add(PermissionGrant("Book.Books", "R", "editor", tenant))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            assert await store.delete_all_for_provider("R", "editor", "a") == 1
            assert await store.is_granted("Book.Books", "R", "editor", None)
            assert await store.is_granted("Book.Books", "R", "editor", "b")
            assert not await store.is_granted("Book.Books", "R", "editor", "a")
            assert await store.get_granted_names(["Book.Books"], "R", "editor", "a") == set()
            await handle.backend.commit(ctx)

    # ------------------------------------------------------------- role store

    async def test_roles_crud(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.role_store(ctx)
            created = await store.add(Role(name="editor", is_default=True))
            await store.add(Role(name="auditor", is_static=True))
            with pytest.raises(ValueError):
                await store.add(Role(name="editor"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.role_store(ctx)
            got = await store.get(created.id)
            assert got is not None and got.name == "editor" and got.is_default
            by_name = await store.get_by_name("auditor", None)
            assert by_name is not None and by_name.is_static
            assert [r.name for r in await store.list(None)] == ["auditor", "editor"]
            assert [r.name for r in await store.list_default(None)] == ["editor"]
            got.name, got.is_default, got.is_public = "writer", False, True
            updated = await store.update(got)
            assert (updated.name, updated.is_default, updated.is_public) == ("writer", False, True)
            with pytest.raises(ValueError):
                clash = await store.get(updated.id)
                assert clash is not None
                clash.name = "auditor"
                await store.update(clash)
            with pytest.raises(KeyError):
                await store.update(Role(name="ghost"))
            assert await store.delete(created.id) is True
            assert await store.delete(created.id) is False
            assert await store.get(created.id) is None
            await handle.backend.commit(ctx)

    async def test_roles_tenant_isolation(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.role_store(ctx)
            host = await store.add(Role(name="editor"))
            await store.add(Role(name="editor", tenant_id="a"))  # same name, other tenant
            await store.add(Role(name="only-b", tenant_id="b"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.role_store(ctx)
            assert [r.name for r in await store.list(None)] == ["editor"]
            assert [r.name for r in await store.list("a")] == ["editor"]
            assert await store.get_by_name("only-b", None) is None
            assert await store.get_by_name("only-b", "b") is not None
            got = await store.get(host.id)
            assert got is not None and got.tenant_id is None

    # --------------------------------------------------------- user role store

    async def test_user_roles(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.user_role_store(ctx)
            assert await store.get_roles("u1", None) == []
            await store.set_roles("u1", None, ["editor", "viewer", "editor"])
            await store.set_roles("u2", None, ["editor"])
            await store.set_roles("u1", "a", ["tenant-role"])
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.user_role_store(ctx)
            assert sorted(await store.get_roles("u1", None)) == ["editor", "viewer"]  # deduped
            assert await store.get_roles("u1", "a") == ["tenant-role"]  # tenant isolation
            await store.set_roles("u1", None, ["viewer"])  # replaces
            assert await store.get_roles("u1", None) == ["viewer"]
            await store.rename_role("editor", "writer", None)
            assert await store.get_roles("u2", None) == ["writer"]
            assert await store.get_roles("u1", "a") == ["tenant-role"]
            await store.remove_role_from_all_users("writer", None)
            assert await store.get_roles("u2", None) == []
            await store.delete_all_for_user("u1", None)
            assert await store.get_roles("u1", None) == []
            assert await store.get_roles("u1", "a") == ["tenant-role"]
            await handle.backend.commit(ctx)

    async def test_role_get_existing_names(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            roles = handle.backend.role_store(ctx)
            await roles.add(Role(name="editor"))
            await roles.add(Role(name="viewer"))
            await roles.add(Role(name="tenant-only", tenant_id="a"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            roles = handle.backend.role_store(ctx)
            names = ["editor", "ghost", "tenant-only"]
            assert await roles.get_existing_names(names, None) == {"editor"}
            assert await roles.get_existing_names(names, "a") == {"tenant-only"}
            assert await roles.get_existing_names([], None) == set()

    async def test_store_user_role_pointing_at_a_missing_role_grants_nothing(
        self, handle: BackendHandle
    ) -> None:
        async with handle.open_ctx() as ctx:
            backend = handle.backend
            await backend.role_store(ctx).add(Role(name="real"))
            await backend.user_role_store(ctx).set_roles("bob", None, ["real", "ghost"])
            for role in ("real", "ghost"):
                await backend.grant_store(ctx).add(PermissionGrant("A.B", "R", role, None))
            await backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            backend = handle.backend

            def provider() -> RolePermissionValueProvider:
                return RolePermissionValueProvider(
                    backend.grant_store(ctx),
                    backend.user_role_store(ctx),
                    backend.role_store(ctx),
                    role_source="store",
                )

            principal = CurrentPrincipal(user_id="bob")
            assert await provider().get_provider_keys(principal) == ["real"]
            # Deleting the role document alone (a half-finished delete) revokes the access.
            real = await backend.role_store(ctx).get_by_name("real", None)
            assert real is not None
            await backend.role_store(ctx).delete(real.id)
            assert await provider().get_provider_keys(principal) == []
            await backend.commit(ctx)

    async def test_rename_role_when_some_users_already_hold_new_name(
        self, handle: BackendHandle
    ) -> None:
        async with handle.open_ctx() as ctx:
            store = handle.backend.user_role_store(ctx)
            await store.set_roles("both", None, ["old", "new"])
            await store.set_roles("only_old", None, ["old", "other"])
            await store.set_roles("only_new", None, ["new"])
            await store.set_roles("tenant_user", "a", ["old"])
            await store.rename_role("old", "new", None)
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            store = handle.backend.user_role_store(ctx)
            assert sorted(await store.get_roles("both", None)) == ["new"]  # no duplicate row
            assert sorted(await store.get_roles("only_old", None)) == ["new", "other"]
            assert await store.get_roles("only_new", None) == ["new"]
            assert await store.get_roles("tenant_user", "a") == ["old"]  # other tenant untouched

    # --------------------------------------------------- commit / rollback

    async def test_commit_persists_across_contexts(self, handle: BackendHandle) -> None:
        async with handle.open_ctx() as ctx:
            await handle.backend.grant_store(ctx).add(PermissionGrant("A.B", "U", "u", None))
            await handle.backend.role_store(ctx).add(Role(name="kept"))
            await handle.backend.user_role_store(ctx).set_roles("u", None, ["kept"])
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            assert await handle.backend.grant_store(ctx).is_granted("A.B", "U", "u", None)
            assert await handle.backend.role_store(ctx).get_by_name("kept", None) is not None
            assert await handle.backend.user_role_store(ctx).get_roles("u", None) == ["kept"]

    async def test_rollback_discards_uncommitted_writes(self, handle: BackendHandle) -> None:
        if not handle.supports_rollback:
            pytest.skip("this backend runs without a transaction: rollback cannot undo writes")
        async with handle.open_ctx() as ctx:
            await handle.backend.role_store(ctx).add(Role(name="base"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            await handle.backend.grant_store(ctx).add(PermissionGrant("A.B", "U", "u", None))
            await handle.backend.role_store(ctx).add(Role(name="temp"))
            await handle.backend.user_role_store(ctx).set_roles("u", None, ["temp"])
            await handle.backend.rollback(ctx)
        async with handle.open_ctx() as ctx:
            assert not await handle.backend.grant_store(ctx).is_granted("A.B", "U", "u", None)
            assert [r.name for r in await handle.backend.role_store(ctx).list(None)] == ["base"]
            assert await handle.backend.user_role_store(ctx).get_roles("u", None) == []

    # --------------------------------------------------------- seeder

    async def test_seeder_is_idempotent(self, handle: BackendHandle, app_env: AppEnv) -> None:
        module = app_env.module
        async with handle.open_ctx() as ctx:
            first = await module.create_seeder(ctx).seed()
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            second = await module.create_seeder(ctx).seed()
        assert first.changed and first.roles_created == ["admin"]
        assert not second.changed

    # --------------------------------------------------------- router e2e

    async def _put_grant(
        self, env: AppEnv, admin: str, key: str, name: str, granted: bool, provider: str = "U"
    ) -> httpx.Response:
        return await env.client.put(
            f"{API}/permissions",
            params={"provider_name": provider, "provider_key": key},
            json=[{"name": name, "is_granted": granted}],
            headers=_hdr(admin),
        )

    async def _granted(self, env: AppEnv, admin: str, provider: str, key: str) -> dict[str, bool]:
        resp = await env.client.get(
            f"{API}/permissions",
            params={"provider_name": provider, "provider_key": key},
            headers=_hdr(admin),
        )
        assert resp.status_code == 200, resp.text
        return {p["name"]: p["is_granted"] for g in resp.json()["groups"] for p in g["permissions"]}

    async def test_router_grant_and_revoke(self, app_env: AppEnv) -> None:
        env = app_env
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 403
        assert (await self._put_grant(env, "admin", "bob", "Book.Books", True)).status_code == 204
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 200
        assert (await self._put_grant(env, "admin", "bob", "Book.Books", False)).status_code == 204
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 403

    async def test_router_requires_authentication_and_permission(self, app_env: AppEnv) -> None:
        env = app_env
        assert (await env.client.get(f"{API}/roles")).status_code == 401
        assert (await env.client.get(f"{API}/roles", headers=_hdr("bob"))).status_code == 403

    async def test_router_invalid_update_is_all_or_nothing(self, app_env: AppEnv) -> None:
        env = app_env
        if not env.handle.supports_rollback:
            pytest.skip("this backend runs without a transaction: rollback cannot undo writes")
        resp = await env.client.put(
            f"{API}/permissions",
            params={"provider_name": "U", "provider_key": "bob"},
            json=[
                {"name": "Book.Books", "is_granted": True},
                {"name": "Does.Not.Exist", "is_granted": True},
            ],
            headers=_hdr("admin"),
        )
        assert resp.status_code == 422
        assert (await self._granted(env, "admin", "U", "bob"))["Book.Books"] is False

    async def test_router_tenant_isolation(self, app_env: AppEnv) -> None:
        env = app_env
        assert (
            await self._put_grant(env, "admin_a", "bob-a", "Book.Books", True)
        ).status_code == 204
        assert (await env.client.get("/books", headers=_hdr("bob_a"))).status_code == 200
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 403
        created = await env.client.post(
            f"{API}/roles", json={"name": "scoped"}, headers=_hdr("admin_a")
        )
        assert created.status_code == 201
        host_roles = (await env.client.get(f"{API}/roles", headers=_hdr("admin"))).json()
        assert "scoped" not in [r["name"] for r in host_roles]
        # a tenant admin cannot touch a host role by id
        host_role = (
            await env.client.post(f"{API}/roles", json={"name": "hostrole"}, headers=_hdr("admin"))
        ).json()
        resp = await env.client.delete(f"{API}/roles/{host_role['id']}", headers=_hdr("admin_a"))
        assert resp.status_code == 404

    async def test_router_role_crud_and_conflicts(self, app_env: AppEnv) -> None:
        env = app_env
        created = await env.client.post(f"{API}/roles", json={"name": "r1"}, headers=_hdr("admin"))
        assert created.status_code == 201
        dup = await env.client.post(f"{API}/roles", json={"name": "r1"}, headers=_hdr("admin"))
        assert dup.status_code == 409
        role_id = created.json()["id"]
        upd = await env.client.put(
            f"{API}/roles/{role_id}",
            json={"name": "r1", "is_default": True, "is_public": False},
            headers=_hdr("admin"),
        )
        assert upd.status_code == 200 and upd.json()["is_default"] is True
        assert (
            await env.client.delete(f"{API}/roles/{role_id}", headers=_hdr("admin"))
        ).status_code == 204
        assert (
            await env.client.delete(f"{API}/roles/{role_id}", headers=_hdr("admin"))
        ).status_code == 404

    async def test_router_rename_moves_grants_and_assignments(self, app_env: AppEnv) -> None:
        env = app_env
        role = (
            await env.client.post(f"{API}/roles", json={"name": "old"}, headers=_hdr("admin"))
        ).json()
        await self._put_grant(env, "admin", "old", "Book.Books", True, provider="R")
        resp = await env.client.put(
            f"{API}/users/bob/roles", json={"roles": ["old"]}, headers=_hdr("admin")
        )
        assert resp.status_code == 200
        renamed = await env.client.put(
            f"{API}/roles/{role['id']}",
            json={"name": "new", "is_default": False, "is_public": False},
            headers=_hdr("admin"),
        )
        assert renamed.status_code == 200
        assert (await self._granted(env, "admin", "R", "new"))["Book.Books"] is True
        assert (await self._granted(env, "admin", "R", "old"))["Book.Books"] is False
        roles = await env.client.get(f"{API}/users/bob/roles", headers=_hdr("admin"))
        assert roles.json()["roles"] == ["new"]
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 200

    async def test_router_delete_cascades(self, app_env: AppEnv) -> None:
        env = app_env
        role = (
            await env.client.post(f"{API}/roles", json={"name": "temp"}, headers=_hdr("admin"))
        ).json()
        await self._put_grant(env, "admin", "temp", "Book.Books", True, provider="R")
        await env.client.put(
            f"{API}/users/bob/roles", json={"roles": ["temp"]}, headers=_hdr("admin")
        )
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 200
        assert (
            await env.client.delete(f"{API}/roles/{role['id']}", headers=_hdr("admin"))
        ).status_code == 204
        assert (await env.client.get("/books", headers=_hdr("bob"))).status_code == 403
        # recreating the name starts empty and nobody inherits it
        await env.client.post(f"{API}/roles", json={"name": "temp"}, headers=_hdr("admin"))
        assert (await self._granted(env, "admin", "R", "temp"))["Book.Books"] is False
        roles = await env.client.get(f"{API}/users/bob/roles", headers=_hdr("admin"))
        assert roles.json()["roles"] == []

    async def test_router_unknown_user_role_is_rejected(self, app_env: AppEnv) -> None:
        resp = await app_env.client.put(
            f"{API}/users/bob/roles", json={"roles": ["missing"]}, headers=_hdr("admin")
        )
        assert resp.status_code == 422
