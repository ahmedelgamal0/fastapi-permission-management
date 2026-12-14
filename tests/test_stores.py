"""Store behaviour tests, run against every backend (in-memory and SQLite via aiosqlite)."""

from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from sqlalchemy import MetaData, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management.stores import (
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
    PermissionGrant,
    PermissionGrantStore,
    Role,
    RoleStore,
    UserRoleStore,
)
from fastapi_permission_management.stores.sqlalchemy import (
    PermissionGrantModel,
    SqlAlchemyPermissionGrantStore,
    SqlAlchemyRoleStore,
    SqlAlchemyUserRoleStore,
    create_all,
    merge_metadata,
)


@dataclass
class Backend:
    grants: PermissionGrantStore
    roles: RoleStore
    user_roles: UserRoleStore
    session: AsyncSession | None = None


@pytest.fixture(params=["memory", "sqlalchemy"])
async def backend(request: pytest.FixtureRequest) -> AsyncIterator[Backend]:
    if request.param == "memory":
        yield Backend(InMemoryPermissionGrantStore(), InMemoryRoleStore(), InMemoryUserRoleStore())
        return
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    await create_all(engine)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        yield Backend(
            SqlAlchemyPermissionGrantStore(session),
            SqlAlchemyRoleStore(session),
            SqlAlchemyUserRoleStore(session),
            session,
        )
    await engine.dispose()


def test_protocol_conformance(backend: Backend) -> None:
    assert isinstance(backend.grants, PermissionGrantStore)
    assert isinstance(backend.roles, RoleStore)
    assert isinstance(backend.user_roles, UserRoleStore)


async def test_grant_add_is_idempotent(backend: Backend) -> None:
    store = backend.grants
    grant = PermissionGrant("A.B", "R", "admin", None)
    assert await store.add(grant) is True
    assert await store.add(grant) is False
    assert await store.get_grants("R", "admin", None) == [grant]


async def test_grant_unique_for_host_null_tenant(backend: Backend) -> None:
    for _ in range(3):
        await backend.grants.add(PermissionGrant("A.B", "R", "admin", None))
    assert len(await backend.grants.get_grants("R", "admin", None)) == 1


async def test_grant_lookup_and_delete(backend: Backend) -> None:
    store = backend.grants
    await store.add(PermissionGrant("A.B", "R", "admin"))
    await store.add(PermissionGrant("A.C", "R", "admin"))
    assert await store.is_granted("A.B", "R", "admin", None)
    assert not await store.is_granted("A.B", "U", "admin", None)
    granted = await store.get_granted_names(["A.B", "A.C", "A.D"], "R", "admin", None)
    assert granted == {"A.B", "A.C"}
    assert await store.get_granted_names([], "R", "admin", None) == set()
    assert await store.delete(PermissionGrant("A.B", "R", "admin")) is True
    assert await store.delete(PermissionGrant("A.B", "R", "admin")) is False
    assert not await store.is_granted("A.B", "R", "admin", None)


async def test_grants_host_and_tenant_isolated(backend: Backend) -> None:
    store = backend.grants
    await store.add(PermissionGrant("A.B", "R", "admin", None))
    await store.add(PermissionGrant("A.C", "R", "admin", "t1"))
    assert not await store.is_granted("A.B", "R", "admin", "t1")
    assert not await store.is_granted("A.C", "R", "admin", None)
    assert await store.get_granted_names(["A.B", "A.C"], "R", "admin", None) == {"A.B"}
    assert [g.name for g in await store.get_grants("R", "admin", "t1")] == ["A.C"]
    assert await store.get_grants("R", "admin", "t2") == []
    assert await store.delete(PermissionGrant("A.B", "R", "admin", "t1")) is False
    assert await store.is_granted("A.B", "R", "admin", None)


async def test_same_grant_allowed_in_host_and_tenant(backend: Backend) -> None:
    assert await backend.grants.add(PermissionGrant("A.B", "R", "admin", None)) is True
    assert await backend.grants.add(PermissionGrant("A.B", "R", "admin", "t1")) is True
    assert await backend.grants.add(PermissionGrant("A.B", "R", "admin", "t1")) is False


async def test_role_crud(backend: Backend) -> None:
    store = backend.roles
    role = await store.add(Role("admin", is_static=True, is_public=True))
    fetched = await store.get(role.id)
    assert fetched == role
    assert fetched is not None and fetched.is_static and fetched.is_public
    assert fetched.is_default is False
    assert await store.get_by_name("admin", None) == role
    assert await store.get("missing") is None

    role.name = "root"
    await store.update(role)
    assert await store.get_by_name("admin", None) is None
    assert await store.get_by_name("root", None) is not None

    assert await store.delete(role.id) is True
    assert await store.delete(role.id) is False
    assert await store.list(None) == []


async def test_role_returns_copies(backend: Backend) -> None:
    role = await backend.roles.add(Role("a"))
    role.name = "mutated"
    assert await backend.roles.get(role.id) == Role("a", id=role.id)


async def test_role_duplicate_and_tenant_isolation(backend: Backend) -> None:
    store = backend.roles
    await store.add(Role("a"))
    with pytest.raises(ValueError):
        await store.add(Role("a"))
    await store.add(Role("a", tenant_id="t1"))
    with pytest.raises(ValueError):
        await store.add(Role("a", tenant_id="t1"))
    assert len(await store.list(None)) == 1
    assert len(await store.list("t1")) == 1
    assert await store.get_by_name("a", "t2") is None

    other = await store.add(Role("b"))
    other.name = "a"
    with pytest.raises(ValueError):
        await store.update(other)
    with pytest.raises(KeyError):
        await store.update(Role("zzz"))


async def test_failed_role_add_keeps_session_usable(backend: Backend) -> None:
    await backend.roles.add(Role("a"))
    with pytest.raises(ValueError):
        await backend.roles.add(Role("a"))
    assert [r.name for r in await backend.roles.list(None)] == ["a"]


async def test_user_roles_set_get_and_isolation(backend: Backend) -> None:
    store = backend.user_roles
    assert await store.get_roles("u1", None) == []
    await store.set_roles("u1", None, ["admin", "admin", "dev"])
    assert await store.get_roles("u1", None) == ["admin", "dev"]
    assert await store.get_roles("u1", "t1") == []
    await store.set_roles("u1", None, ["dev"])
    assert await store.get_roles("u1", None) == ["dev"]
    await store.set_roles("u1", None, [])
    assert await store.get_roles("u1", None) == []


async def test_user_roles_can_be_reassigned_same_role(backend: Backend) -> None:
    await backend.user_roles.set_roles("u1", None, ["admin"])
    await backend.user_roles.set_roles("u1", None, ["admin", "dev"])
    assert await backend.user_roles.get_roles("u1", None) == ["admin", "dev"]


async def test_list_default_roles_per_tenant(backend: Backend) -> None:
    roles = backend.roles
    await roles.add(Role(name="member", is_default=True))
    await roles.add(Role(name="zeta", is_default=True))
    await roles.add(Role(name="admin"))
    await roles.add(Role(name="member", tenant_id="t1", is_default=True))
    await roles.add(Role(name="plain", tenant_id="t2"))
    assert [r.name for r in await roles.list_default(None)] == ["member", "zeta"]
    assert [r.name for r in await roles.list_default("t1")] == ["member"]
    assert await roles.list_default("t2") == []


async def test_user_roles_delete_all_for_user_is_tenant_scoped(backend: Backend) -> None:
    store = backend.user_roles
    await store.set_roles("u1", None, ["a"])
    await store.set_roles("u1", "t1", ["b"])
    await store.set_roles("u2", None, ["c"])
    await store.delete_all_for_user("u1", None)
    await store.delete_all_for_user("nobody", None)  # no-op
    assert await store.get_roles("u1", None) == []
    assert await store.get_roles("u1", "t1") == ["b"]
    assert await store.get_roles("u2", None) == ["c"]


async def test_grants_delete_all_for_provider_is_scoped(backend: Backend) -> None:
    grants = backend.grants
    for g in [
        PermissionGrant("P1", "U", "u1", None),
        PermissionGrant("P2", "U", "u1", None),
        PermissionGrant("P1", "U", "u1", "t1"),
        PermissionGrant("P1", "U", "u2", None),
        PermissionGrant("P1", "R", "u1", None),
    ]:
        await grants.add(g)
    assert await grants.delete_all_for_provider("U", "u1", None) == 2
    assert await grants.delete_all_for_provider("U", "u1", None) == 0
    assert await grants.get_grants("U", "u1", None) == []
    assert len(await grants.get_grants("U", "u1", "t1")) == 1
    assert len(await grants.get_grants("U", "u2", None)) == 1
    assert len(await grants.get_grants("R", "u1", None)) == 1


# --- SQL-only: the database itself must enforce uniqueness, including NULL tenants ---


async def test_db_rejects_duplicate_host_grant(backend: Backend) -> None:
    session = backend.session
    if session is None:
        pytest.skip("database-level check")

    def row(tenant_id: str | None) -> PermissionGrantModel:
        return PermissionGrantModel(
            name="A", provider_name="R", provider_key="x", tenant_id=tenant_id
        )

    session.add(row(None))
    await session.flush()
    session.add(row(None))
    with pytest.raises(IntegrityError):
        await session.flush()
    await session.rollback()
    assert (await session.execute(select(PermissionGrantModel))).first() is None


async def test_db_rejects_duplicate_tenant_grant(backend: Backend) -> None:
    session = backend.session
    if session is None:
        pytest.skip("database-level check")
    for _ in range(2):
        session.add(
            PermissionGrantModel(name="A", provider_name="R", provider_key="x", tenant_id="t1")
        )
    with pytest.raises(IntegrityError):
        await session.flush()
    await session.rollback()


def test_merge_metadata_is_idempotent() -> None:
    target = MetaData()
    merge_metadata(target)
    merge_metadata(target)
    assert set(target.tables) == {"perm_roles", "perm_user_roles", "perm_grants"}
