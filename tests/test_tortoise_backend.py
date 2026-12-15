"""Tortoise-specific behaviour beyond the shared conformance suite."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from collections.abc import AsyncIterator

import pytest
from backend_conformance import tortoise_database
from tortoise.exceptions import IntegrityError

from fastapi_permission_management.stores import PermissionGrant, Role
from fastapi_permission_management.stores.tortoise import (
    MODELS_MODULE,
    PermissionGrantModel,
    RoleModel,
    TortoiseBackend,
    UserRoleModel,
    tenant_key,
    transaction_session,
)


@pytest.fixture
async def db() -> AsyncIterator[None]:
    async with tortoise_database():
        yield


def test_tenant_key_separates_host_from_tenants() -> None:
    assert tenant_key(None) == "host"
    assert tenant_key("a") == "t:a"
    assert tenant_key(None) != tenant_key("host")  # a tenant named "host" is not the host
    assert RoleModel.__module__ == MODELS_MODULE


async def test_unique_rules_hold_for_a_null_tenant(db: None) -> None:
    def role(tenant: str | None) -> dict[str, object]:
        return {"name": "editor", "tenant_id": tenant, "tenant_key": tenant_key(tenant)}

    await RoleModel.create(id="1", **role(None))
    await RoleModel.create(id="2", **role("a"))  # same name, other tenant: allowed
    with pytest.raises(IntegrityError):
        await RoleModel.create(id="3", **role(None))
    with pytest.raises(IntegrityError):
        await RoleModel.create(id="4", **role("a"))

    grant = {"name": "A.B", "provider_name": "R", "provider_key": "editor"}
    await PermissionGrantModel.create(**grant, tenant_id=None, tenant_key=tenant_key(None))
    await PermissionGrantModel.create(**grant, tenant_id="a", tenant_key=tenant_key("a"))
    with pytest.raises(IntegrityError):
        await PermissionGrantModel.create(**grant, tenant_id=None, tenant_key=tenant_key(None))

    row = {"user_id": "u", "role_name": "editor"}
    await UserRoleModel.create(**row, tenant_id=None, tenant_key=tenant_key(None))
    await UserRoleModel.create(**row, tenant_id="a", tenant_key=tenant_key("a"))
    with pytest.raises(IntegrityError):
        await UserRoleModel.create(**row, tenant_id=None, tenant_key=tenant_key(None))


async def test_store_level_duplicates(db: None) -> None:
    backend = TortoiseBackend()
    roles = backend.role_store(None)
    created = await roles.add(Role(name="editor"))
    with pytest.raises(ValueError, match="already exists"):
        await roles.add(Role(name="editor"))
    with pytest.raises(KeyError):
        await roles.update(Role(name="ghost"))
    assert await roles.get("missing") is None
    assert await roles.delete(created.id) is True
    assert await roles.delete(created.id) is False

    grants = backend.grant_store(None)
    grant = PermissionGrant("A.B", "R", "editor", None)
    assert await grants.add(grant) is True
    assert await grants.add(grant) is False
    assert await PermissionGrantModel.all().count() == 1


async def test_rename_merges_with_users_who_already_hold_the_new_name(db: None) -> None:
    store = TortoiseBackend().user_role_store(None)
    await store.set_roles("u1", None, ["old", "new"])
    await store.set_roles("u2", None, ["old"])
    await store.rename_role("old", "new", None)
    assert await store.get_roles("u1", None) == ["new"]
    assert await store.get_roles("u2", None) == ["new"]


async def test_rename_role_is_tenant_scoped(db: None) -> None:
    store = TortoiseBackend().user_role_store(None)
    await store.set_roles("host-user", None, ["old"])
    await store.set_roles("a-user", "a", ["old"])
    await store.set_roles("b-user", "b", ["old", "new"])
    await store.rename_role("old", "new", "a")
    assert await store.get_roles("a-user", "a") == ["new"]
    assert await store.get_roles("host-user", None) == ["old"]  # same name, host: untouched
    assert sorted(await store.get_roles("b-user", "b")) == ["new", "old"]  # other tenant too


async def test_transaction_session_with_a_connection_name(db: None) -> None:
    backend = TortoiseBackend()
    async with transaction_session(connection_name="default") as session:
        assert session.connection is not None
        await backend.role_store(session).add(Role(name="kept"))
        await backend.commit(session)
        await backend.role_store(session).add(Role(name="dropped"))
        await backend.rollback(session)
        await backend.grant_store(session).add(PermissionGrant("A.B", "R", "kept", None))
    assert [r.name for r in await backend.role_store(None).list(None)] == ["kept"]
    assert await backend.grant_store(None).is_granted("A.B", "R", "kept", None)

    with pytest.raises(RuntimeError):
        async with transaction_session("default") as session:
            await backend.role_store(session).add(Role(name="lost"))
            raise RuntimeError("request failed")
    assert [r.name for r in await backend.role_store(None).list(None)] == ["kept"]


async def test_duplicate_add_inside_a_transaction_returns_false(db: None) -> None:
    """The savepoint path also works on SQLite: the insert really violates the constraint."""
    backend = TortoiseBackend()
    grant = PermissionGrant("A.B", "R", "editor", None)
    async with transaction_session() as session:
        store = backend.grant_store(session)
        assert await store.add(grant) is True

        async def _free(_: PermissionGrant) -> bool:
            return False

        store._exists = _free  # type: ignore[method-assign]  # the pre-check loses the race
        assert await store.add(grant) is False
        assert await backend.role_store(session).add(Role(name="still-works"))
    assert await PermissionGrantModel.all().count() == 1
    assert [r.name for r in await backend.role_store(None).list(None)] == ["still-works"]


async def test_transaction_session_commit_rollback_and_exit(db: None) -> None:
    backend = TortoiseBackend()
    async with transaction_session() as session:
        await backend.role_store(session).add(Role(name="kept"))
        await backend.commit(session)
        await backend.role_store(session).add(Role(name="dropped"))
        await backend.user_role_store(session).set_roles("u", None, ["dropped"])
        await backend.rollback(session)
        # The session stays usable after commit/rollback (a fresh transaction is open).
        await backend.role_store(session).add(Role(name="committed-at-exit"))
    names = [r.name for r in await backend.role_store(None).list(None)]
    assert names == ["committed-at-exit", "kept"]
    assert await backend.user_role_store(None).get_roles("u", None) == []


async def test_an_exception_rolls_back_what_is_pending(db: None) -> None:
    backend = TortoiseBackend()
    with pytest.raises(RuntimeError):
        async with transaction_session() as session:
            await backend.role_store(session).add(Role(name="lost"))
            raise RuntimeError("request failed")
    assert await backend.role_store(None).list(None) == []


async def test_failure_midway_through_a_delete_rolls_everything_back(db: None) -> None:
    backend = TortoiseBackend()
    async with transaction_session() as session:
        role = await backend.role_store(session).add(Role(name="editor"))
        await backend.grant_store(session).add(PermissionGrant("A.B", "R", "editor", None))
        await backend.user_role_store(session).set_roles("u", None, ["editor"])
        await backend.commit(session)

        await backend.user_role_store(session).remove_role_from_all_users("editor", None)
        await backend.role_store(session).delete(role.id)
        await backend.rollback(session)  # e.g. a later step failed

    assert await backend.role_store(None).get(role.id) is not None
    assert await backend.user_role_store(None).get_roles("u", None) == ["editor"]


def test_core_imports_without_tortoise() -> None:
    script = textwrap.dedent(
        """
        import sys

        class _Block:
            def find_spec(self, name, path=None, target=None):
                if name == "tortoise" or name.startswith("tortoise."):
                    raise ImportError(name + " is blocked")
                return None

        sys.meta_path.insert(0, _Block())

        import fastapi_permission_management as fpm

        assert not [m for m in sys.modules if m == "tortoise" or m.startswith("tortoise.")]
        fpm.InMemoryBackend()
        try:
            fpm.TortoiseBackend
        except ImportError:
            print("ok")
        """
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
