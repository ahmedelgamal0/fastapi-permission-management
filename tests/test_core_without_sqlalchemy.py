"""The core import path and InMemoryBackend must not need SQLAlchemy."""

from __future__ import annotations

import subprocess
import sys
import textwrap

SCRIPT = textwrap.dedent(
    """
    import asyncio
    import sys

    class _Block:
        def find_spec(self, name, path=None, target=None):
            if name == "sqlalchemy" or name.startswith("sqlalchemy."):
                raise ImportError("sqlalchemy is blocked")
            return None

    sys.meta_path.insert(0, _Block())

    import fastapi_permission_management as fpm

    def loaded():
        return [m for m in sys.modules if m == "sqlalchemy" or m.startswith("sqlalchemy.")]

    assert not loaded(), loaded()

    class Perms(fpm.PermissionDefinitionProvider):
        def define(self, ctx):
            ctx.add_group("G").add_permission("G.Thing")

    async def main():
        defs = fpm.PermissionDefinitionManager([Perms()])
        backend = fpm.InMemoryBackend()
        grants = backend.grant_store(None)
        cache = fpm.InMemoryPermissionCache()
        manager = fpm.PermissionManager(defs, grants, cache)
        await manager.grant("G.Thing", "R", "admin")
        await backend.commit(None)
        checker = fpm.PermissionChecker(
            defs, [fpm.RolePermissionValueProvider(grants)], cache
        )
        admin = fpm.CurrentPrincipal(user_id="1", roles=["admin"])
        assert await checker.is_granted(admin, "G.Thing")
        assert not await checker.is_granted(fpm.CurrentPrincipal(user_id="2"), "G.Thing")

    asyncio.run(main())
    assert not loaded(), loaded()
    print("ok")
    """
)


def test_core_and_in_memory_backend_work_without_sqlalchemy() -> None:
    result = subprocess.run(
        [sys.executable, "-c", SCRIPT], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


BLOCKED_SCRIPT = textwrap.dedent(
    """
    import asyncio
    import sys

    class _Block:
        def find_spec(self, name, path=None, target=None):
            if name == "sqlalchemy" or name.startswith("sqlalchemy."):
                raise ImportError("sqlalchemy is blocked")
            return None

    sys.meta_path.insert(0, _Block())

    import fastapi_permission_management as fpm
    import fastapi_permission_management.contrib.fastapi_users  # noqa: F401
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    assert "SqlAlchemyBackend" in dir(fpm)

    EXPECTED = (
        'SqlAlchemyBackend needs SQLAlchemy: '
        'pip install "fastapi-permission-management[sqlalchemy]"'
    )

    class Perms(fpm.PermissionDefinitionProvider):
        def define(self, ctx):
            ctx.add_group("G").add_permission("G.Thing")

    async def principal():
        return fpm.CurrentPrincipal(user_id="1", roles=["admin"])

    # the default backend (and an explicit access) raise the clear error
    for action in (lambda: fpm.SqlAlchemyBackend, lambda: fpm.setup_permissions(
        FastAPI(), [Perms()], principal
    )):
        try:
            action()
        except ImportError as exc:
            assert str(exc) == EXPECTED, str(exc)
        else:
            raise AssertionError("expected ImportError")

    # InMemory end to end: router, manager and checker
    app = FastAPI()
    module = fpm.setup_permissions(
        app, [Perms()], principal, backend=fpm.InMemoryBackend()
    )
    app.include_router(fpm.get_permissions_router(), prefix="/api")

    @app.get("/thing", dependencies=[Depends(fpm.require_permission("G.Thing"))])
    async def thing():
        return {"ok": True}

    async def seed():
        backend = module.backend
        await fpm.PermissionManager(
            module.definitions, backend.grant_store(None), fpm.InMemoryPermissionCache()
        ).grant("G.Thing", "R", "admin")
        await backend.commit(None)

    asyncio.run(seed())
    with TestClient(app) as client:
        assert client.get("/thing").status_code == 200
        assert client.get("/api/permissions/me", params={"names": "G.Thing"}).status_code == 200

    loaded = [m for m in sys.modules if m == "sqlalchemy" or m.startswith("sqlalchemy.")]
    assert not loaded, loaded
    print("ok")
    """
)


def test_blocked_sqlalchemy_end_to_end() -> None:
    result = subprocess.run(
        [sys.executable, "-c", BLOCKED_SCRIPT], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_sqlalchemy_backend_is_lazily_exported() -> None:
    import fastapi_permission_management as fpm
    from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend

    assert fpm.SqlAlchemyBackend is SqlAlchemyBackend
