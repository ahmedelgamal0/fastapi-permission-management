"""Beanie-specific behaviour beyond the shared conformance suite."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import textwrap
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from backend_conformance import beanie_database
from pymongo.errors import DuplicateKeyError

from fastapi_permission_management.stores import PermissionGrant, Role
from fastapi_permission_management.stores.beanie import (
    BeanieBackend,
    PermissionGrantDocument,
    RoleDocument,
    UserRoleDocument,
    document_models,
    transaction_session,
)


@pytest.fixture
async def db() -> AsyncIterator[tuple[Any, Any]]:
    from beanie import init_beanie

    async with beanie_database(transactions=False) as (client, database):
        await init_beanie(database=database, document_models=document_models())
        yield client, database


def test_document_models_lists_the_three_documents() -> None:
    assert set(document_models()) == {PermissionGrantDocument, RoleDocument, UserRoleDocument}


async def test_unique_indexes_treat_null_tenant_as_a_value(db: tuple[Any, Any]) -> None:
    # Host uniqueness (tenant_id = null) must hold natively, and another tenant may reuse names.
    await RoleDocument(name="editor").insert()
    await RoleDocument(name="editor", tenant_id="a").insert()
    with pytest.raises(DuplicateKeyError):
        await RoleDocument(name="editor").insert()
    with pytest.raises(DuplicateKeyError):
        await RoleDocument(name="editor", tenant_id="a").insert()

    grant = {"name": "A.B", "provider_name": "R", "provider_key": "editor"}
    await PermissionGrantDocument(**grant).insert()
    await PermissionGrantDocument(**grant, tenant_id="a").insert()
    with pytest.raises(DuplicateKeyError):
        await PermissionGrantDocument(**grant).insert()

    await UserRoleDocument(user_id="u", role_name="editor").insert()
    await UserRoleDocument(user_id="u", role_name="editor", tenant_id="a").insert()
    with pytest.raises(DuplicateKeyError):
        await UserRoleDocument(user_id="u", role_name="editor").insert()


async def test_role_ids_are_object_id_strings(db: tuple[Any, Any]) -> None:
    store = BeanieBackend().role_store(None)
    created = await store.add(Role(name="editor"))
    assert isinstance(created.id, str) and len(created.id) == 24
    int(created.id, 16)  # a hex ObjectId
    got = await store.get(created.id)
    assert got is not None and got.id == created.id
    # Ids that are not ObjectIds (e.g. the package's uuid default) never match.
    assert await store.get("not-an-object-id") is None
    assert await store.delete("not-an-object-id") is False
    with pytest.raises(KeyError):
        await store.update(Role(name="ghost"))


async def test_store_level_duplicate_is_a_value_error_and_grants_are_idempotent(
    db: tuple[Any, Any],
) -> None:
    backend = BeanieBackend()
    roles = backend.role_store(None)
    await roles.add(Role(name="editor"))
    with pytest.raises(ValueError, match="already exists"):
        await roles.add(Role(name="editor"))
    grants = backend.grant_store(None)
    grant = PermissionGrant("A.B", "R", "editor", None)
    assert await grants.add(grant) is True
    assert await grants.add(grant) is False
    assert await PermissionGrantDocument.find({}).count() == 1


async def test_concurrent_grant_adds_return_exactly_one_true(db: tuple[Any, Any]) -> None:
    backend = BeanieBackend()
    grant = PermissionGrant("A.B", "R", "editor", None)
    results = await asyncio.gather(
        backend.grant_store(None).add(grant), backend.grant_store(None).add(grant)
    )
    assert sorted(results) == [False, True]
    assert await PermissionGrantDocument.find({}).count() == 1


async def _rename_that_fails_on_the_last_step(monkeypatch: pytest.MonkeyPatch) -> BeanieBackend:
    """Rename role ``old`` -> ``new`` through the router without a session; the final step (the
    role document update) raises. ``bob`` is a member of ``old``, which holds ``Book.Read``."""
    from fastapi import FastAPI

    from fastapi_permission_management import (
        CurrentPrincipal,
        PermissionDefinitionContext,
        PermissionDefinitionProvider,
        setup_permissions,
    )
    from fastapi_permission_management import PermissionManagementPermissionNames as N
    from fastapi_permission_management.stores.beanie.stores import BeanieRoleStore

    class Perms(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            ctx.add_group("Book").add_permission("Book.Read")

    async def admin() -> CurrentPrincipal:
        return CurrentPrincipal(user_id="admin", tenant_id=None)

    backend = BeanieBackend()
    app = FastAPI()
    module = setup_permissions(
        app, providers=[Perms()], principal_dependency=admin, backend=backend
    )
    app.include_router(module.router, prefix="/api")
    manager = module.create_manager(None)
    for name in (N.ROLES, N.ROLES_UPDATE, N.GRANTS):
        await manager.grant(name, "U", "admin", None)
    role = await backend.role_store(None).add(Role(name="old"))
    await manager.grant("Book.Read", "R", "old", None)
    await backend.user_role_store(None).set_roles("bob", None, ["old"])

    async def boom(self: BeanieRoleStore, role: Role) -> Role:
        raise RuntimeError("database went away")

    monkeypatch.setattr(BeanieRoleStore, "update", boom)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        resp = await client.put(
            f"/api/roles/{role.id}",
            json={"name": "new", "is_default": False, "is_public": False},
        )
    assert resp.status_code == 500
    return backend


async def test_failed_rename_without_transactions_keeps_the_old_role_name(
    db: tuple[Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = await _rename_that_fails_on_the_last_step(monkeypatch)
    assert [r.name for r in await backend.role_store(None).list(None)] == ["old"]
    # Grants and members moved with the name, so access is neither lost nor gained.
    assert await backend.user_role_store(None).get_roles("bob", None) == ["new"]
    assert await backend.grant_store(None).is_granted("Book.Read", "R", "new", None)
    assert not await backend.grant_store(None).is_granted("Book.Read", "R", "old", None)


@pytest.mark.xfail(
    strict=True,
    reason="#42: members are moved to the new name before the role document is renamed, so a "
    "failed rename leaves them on a name with no role document (see PR description)",
)
async def test_failed_rename_leaves_no_member_on_a_missing_role(
    db: tuple[Any, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = await _rename_that_fails_on_the_last_step(monkeypatch)
    names = {r.name for r in await backend.role_store(None).list(None)}
    assert set(await backend.user_role_store(None).get_roles("bob", None)) <= names


async def test_rename_merges_with_users_who_already_hold_the_new_name(
    db: tuple[Any, Any],
) -> None:
    store = BeanieBackend().user_role_store(None)
    await store.set_roles("u1", None, ["old", "new"])
    await store.set_roles("u2", None, ["old"])
    await store.rename_role("old", "new", None)
    assert await store.get_roles("u1", None) == ["new"]
    assert await store.get_roles("u2", None) == ["new"]


async def test_transaction_session_aborts_uncommitted_work() -> None:
    async with beanie_database(transactions=True) as (client, database):
        from beanie import init_beanie

        await init_beanie(database=database, document_models=document_models())
        backend = BeanieBackend()
        async with transaction_session(client) as session:
            await backend.role_store(session).add(Role(name="kept"))
            await backend.commit(session)
            await backend.role_store(session).add(Role(name="dropped"))
            await backend.user_role_store(session).set_roles("u", None, ["dropped"])
            await backend.rollback(session)
            # The session stays usable after commit/rollback (a fresh transaction is open).
            await backend.role_store(session).add(Role(name="uncommitted-at-exit"))
        names = [r.name for r in await backend.role_store(None).list(None)]
        assert names == ["kept"]
        assert await backend.user_role_store(None).get_roles("u", None) == []


async def test_failure_midway_through_a_delete_rolls_everything_back() -> None:
    async with beanie_database(transactions=True) as (client, database):
        from beanie import init_beanie

        await init_beanie(database=database, document_models=document_models())
        backend = BeanieBackend()
        async with transaction_session(client) as session:
            role = await backend.role_store(session).add(Role(name="editor"))
            await backend.grant_store(session).add(PermissionGrant("A.B", "R", "editor", None))
            await backend.user_role_store(session).set_roles("u", None, ["editor"])
            await backend.commit(session)

            await backend.user_role_store(session).remove_role_from_all_users("editor", None)
            await backend.role_store(session).delete(role.id)
            await backend.rollback(session)  # e.g. a later step failed

        assert await backend.role_store(None).get(role.id) is not None
        assert await backend.user_role_store(None).get_roles("u", None) == ["editor"]


async def test_fastapi_users_mixin_works_with_the_beanie_backend(db: tuple[Any, Any]) -> None:
    """The mixin needs no SQLAlchemy session with a backend that has none, so it works next to
    fastapi-users' ``BeanieUserDatabase`` (stood in for here by a plain object)."""
    import uuid
    from types import SimpleNamespace

    from fastapi import FastAPI

    from fastapi_permission_management import (
        PermissionDefinitionContext,
        PermissionDefinitionProvider,
        setup_permissions,
    )
    from fastapi_permission_management.contrib.fastapi_users import PermissionsUserManagerMixin

    class Perms(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            ctx.add_group("Reports").add_permission("Reports.Read")

    backend = BeanieBackend()
    module = setup_permissions(
        FastAPI(), providers=[Perms()], principal_dependency=lambda: None, backend=backend
    )
    await backend.role_store(None).add(Role(name="member", is_default=True))

    class Manager(PermissionsUserManagerMixin):
        permissions_module = module
        user_db = object()  # BeanieUserDatabase in a real app

    user = SimpleNamespace(id=uuid.uuid4())
    await Manager().on_after_register(user)
    assert await backend.user_role_store(None).get_roles(str(user.id), None) == ["member"]

    await module.create_manager(None).grant("Reports.Read", "U", str(user.id))
    await Manager().on_after_delete(user)
    assert await backend.user_role_store(None).get_roles(str(user.id), None) == []
    assert not await backend.grant_store(None).get_grants("U", str(user.id), None)


def test_core_imports_without_beanie() -> None:
    script = textwrap.dedent(
        """
        import sys

        class _Block:
            def find_spec(self, name, path=None, target=None):
                if name in ("beanie", "pymongo", "motor") or name.startswith("beanie."):
                    raise ImportError(name + " is blocked")
                return None

        sys.meta_path.insert(0, _Block())

        import fastapi_permission_management as fpm

        assert not [m for m in sys.modules if m == "beanie" or m.startswith("beanie.")]
        fpm.InMemoryBackend()
        try:
            fpm.BeanieBackend
        except ImportError:
            print("ok")
        """
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
