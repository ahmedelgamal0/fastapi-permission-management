"""Piccolo-specific behaviour beyond the shared conformance suite."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from backend_conformance import piccolo_database, piccolo_postgres_database

from fastapi_permission_management.stores import PermissionGrant, Role
from fastapi_permission_management.stores.piccolo import (
    APP_MODULE,
    PermissionGrantTable,
    PiccoloBackend,
    RoleTable,
    UserRoleTable,
    tenant_key,
    transaction_session,
)
from fastapi_permission_management.stores.piccolo.models import (
    grant_unique_key,
    role_unique_key,
    user_role_unique_key,
)
from fastapi_permission_management.stores.piccolo.stores import is_integrity_error


@pytest.fixture
async def db() -> AsyncIterator[None]:
    async with piccolo_database():
        yield


def test_tenant_key_separates_host_from_tenants() -> None:
    assert tenant_key(None) == "host"
    assert tenant_key("a") == "t:a"
    assert tenant_key(None) != tenant_key("host")  # a tenant named "host" is not the host
    assert role_unique_key("r", None) != role_unique_key("r", "host")


async def test_unique_rules_hold_for_a_null_tenant(db: None) -> None:
    def role(id_: str, tenant: str | None) -> RoleTable:
        return RoleTable(
            id=id_,
            name="editor",
            tenant_id=tenant,
            tenant_key=tenant_key(tenant),
            unique_key=role_unique_key("editor", tenant),
        )

    await RoleTable.insert(role("1", None)).run()
    await RoleTable.insert(role("2", "a")).run()  # same name, other tenant: allowed
    for id_, tenant in (("3", None), ("4", "a")):
        with pytest.raises(Exception) as err:
            await RoleTable.insert(role(id_, tenant)).run()
        assert is_integrity_error(err.value)

    def grant(tenant: str | None) -> PermissionGrantTable:
        return PermissionGrantTable(
            name="A.B",
            provider_name="R",
            provider_key="editor",
            tenant_id=tenant,
            tenant_key=tenant_key(tenant),
            unique_key=grant_unique_key("A.B", "R", "editor", tenant),
        )

    await PermissionGrantTable.insert(grant(None)).run()
    await PermissionGrantTable.insert(grant("a")).run()
    with pytest.raises(Exception) as err:
        await PermissionGrantTable.insert(grant(None)).run()
    assert is_integrity_error(err.value)

    def user_role(tenant: str | None) -> UserRoleTable:
        return UserRoleTable(
            user_id="u",
            role_name="editor",
            tenant_id=tenant,
            tenant_key=tenant_key(tenant),
            unique_key=user_role_unique_key("u", tenant, "editor"),
        )

    await UserRoleTable.insert(user_role(None)).run()
    await UserRoleTable.insert(user_role("a")).run()
    with pytest.raises(Exception) as err:
        await UserRoleTable.insert(user_role(None)).run()
    assert is_integrity_error(err.value)


async def test_is_integrity_error_matches_the_real_asyncpg_errors() -> None:
    async with piccolo_postgres_database():
        row = RoleTable(
            id="1",
            name="editor",
            tenant_key=tenant_key(None),
            unique_key=role_unique_key("editor", None),
        )
        await RoleTable.insert(row).run()
        duplicate = RoleTable(
            id="2",
            name="editor",
            tenant_key=tenant_key(None),
            unique_key=role_unique_key("editor", None),
        )
        with pytest.raises(Exception) as err:  # asyncpg.exceptions.UniqueViolationError
            await RoleTable.insert(duplicate).run()
        assert type(err.value).__name__ == "UniqueViolationError"
        assert is_integrity_error(err.value)
        # Other errors are not mistaken for one.
        assert not is_integrity_error(RuntimeError("boom"))


async def test_store_level_duplicates(db: None) -> None:
    backend = PiccoloBackend()
    roles = backend.role_store(None)
    created = await roles.add(Role(name="editor"))
    with pytest.raises(ValueError, match="already exists"):
        await roles.add(Role(name="editor"))
    other = await roles.add(Role(name="viewer"))
    other.name = "editor"
    with pytest.raises(ValueError, match="already exists"):
        await roles.update(other)
    with pytest.raises(KeyError):
        await roles.update(Role(name="ghost"))
    assert await roles.get("missing") is None
    assert await roles.delete(created.id) is True
    assert await roles.delete(created.id) is False

    grants = backend.grant_store(None)
    grant = PermissionGrant("A.B", "R", "editor", None)
    assert await grants.add(grant) is True
    assert await grants.add(grant) is False
    assert await PermissionGrantTable.count().run() == 1
    assert await grants.delete(grant) is True
    assert await grants.delete(grant) is False


async def test_rename_merges_with_users_who_already_hold_the_new_name(db: None) -> None:
    store = PiccoloBackend().user_role_store(None)
    await store.set_roles("u1", None, ["old", "new"])
    await store.set_roles("u2", None, ["old"])
    await store.set_roles("u3", "t", ["old"])  # another tenant is untouched
    await store.rename_role("old", "new", None)
    assert await store.get_roles("u1", None) == ["new"]
    assert await store.get_roles("u2", None) == ["new"]
    assert await store.get_roles("u3", "t") == ["old"]
    await store.set_roles("u2", None, ["new"])  # the unique key followed the rename


async def test_transaction_session_commit_rollback_and_exit(db: None) -> None:
    backend = PiccoloBackend()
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
    backend = PiccoloBackend()
    with pytest.raises(RuntimeError):
        async with transaction_session() as session:
            await backend.role_store(session).add(Role(name="lost"))
            raise RuntimeError("request failed")
    assert await backend.role_store(None).list(None) == []


async def test_failure_midway_through_a_delete_rolls_everything_back(db: None) -> None:
    backend = PiccoloBackend()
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


async def test_the_shipped_migration_creates_working_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``piccolo migrations forwards`` on the package's app yields tables the stores can use."""
    from piccolo.apps.migrations.commands.forwards import run_forwards
    from piccolo.apps.migrations.tables import Migration
    from piccolo.engine import engine_finder

    from fastapi_permission_management.stores.piccolo import TABLES
    from fastapi_permission_management.stores.piccolo.piccolo_app import APP_CONFIG, APP_NAME

    assert APP_MODULE.endswith("piccolo_app")
    assert {t._meta.tablename for t in APP_CONFIG.table_classes} == {
        "perm_roles",
        "perm_user_roles",
        "perm_grants",
    }
    # A user's piccolo_conf.py that registers the package's app.
    db_path = str(tmp_path / "migrated.sqlite")
    (tmp_path / "piccolo_conf_under_test.py").write_text(
        "from piccolo.conf.apps import AppRegistry\n"
        "from piccolo.engine.sqlite import SQLiteEngine\n"
        f"DB = SQLiteEngine(path={db_path!r})\n"
        f"APP_REGISTRY = AppRegistry(apps=[{APP_MODULE!r}])\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("PICCOLO_CONF", "piccolo_conf_under_test")
    engine = engine_finder()
    assert engine is not None
    for table in (*TABLES, Migration):
        table._meta.db = engine
    result = await run_forwards(app_name=APP_NAME)
    assert result.success, result.message

    backend = PiccoloBackend()
    await backend.role_store(None).add(Role(name="admin"))
    await backend.grant_store(None).add(PermissionGrant("A.B", "R", "admin", None))
    assert [r.name for r in await backend.role_store(None).list(None)] == ["admin"]
    assert await backend.grant_store(None).is_granted("A.B", "R", "admin", None)


def test_core_imports_without_piccolo() -> None:
    script = textwrap.dedent(
        """
        import sys

        class _Block:
            def find_spec(self, name, path=None, target=None):
                if name == "piccolo" or name.startswith("piccolo."):
                    raise ImportError(name + " is blocked")
                return None

        sys.meta_path.insert(0, _Block())

        import fastapi_permission_management as fpm

        assert not [m for m in sys.modules if m == "piccolo" or m.startswith("piccolo.")]
        fpm.InMemoryBackend()
        try:
            fpm.PiccoloBackend
        except ImportError:
            print("ok")
        """
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"
