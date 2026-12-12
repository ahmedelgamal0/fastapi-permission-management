import pytest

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


def test_protocol_conformance() -> None:
    assert isinstance(InMemoryPermissionGrantStore(), PermissionGrantStore)
    assert isinstance(InMemoryRoleStore(), RoleStore)
    assert isinstance(InMemoryUserRoleStore(), UserRoleStore)


async def test_grant_add_is_idempotent() -> None:
    store = InMemoryPermissionGrantStore()
    grant = PermissionGrant("A.B", "R", "admin", None)
    assert await store.add(grant) is True
    assert await store.add(grant) is False
    assert await store.get_grants("R", "admin", None) == [grant]


async def test_grant_lookup_and_delete() -> None:
    store = InMemoryPermissionGrantStore()
    await store.add(PermissionGrant("A.B", "R", "admin"))
    await store.add(PermissionGrant("A.C", "R", "admin"))
    assert await store.is_granted("A.B", "R", "admin", None)
    assert not await store.is_granted("A.B", "U", "admin", None)
    granted = await store.get_granted_names(["A.B", "A.C", "A.D"], "R", "admin", None)
    assert granted == {"A.B", "A.C"}
    assert await store.delete(PermissionGrant("A.B", "R", "admin")) is True
    assert await store.delete(PermissionGrant("A.B", "R", "admin")) is False
    assert not await store.is_granted("A.B", "R", "admin", None)


async def test_grants_host_and_tenant_isolated() -> None:
    store = InMemoryPermissionGrantStore()
    await store.add(PermissionGrant("A.B", "R", "admin", None))
    await store.add(PermissionGrant("A.C", "R", "admin", "t1"))
    assert not await store.is_granted("A.B", "R", "admin", "t1")
    assert not await store.is_granted("A.C", "R", "admin", None)
    assert await store.get_granted_names(["A.B", "A.C"], "R", "admin", None) == {"A.B"}
    assert [g.name for g in await store.get_grants("R", "admin", "t1")] == ["A.C"]
    assert await store.get_grants("R", "admin", "t2") == []
    assert await store.delete(PermissionGrant("A.B", "R", "admin", "t1")) is False
    assert await store.is_granted("A.B", "R", "admin", None)


async def test_role_crud() -> None:
    store = InMemoryRoleStore()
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


async def test_role_returns_copies() -> None:
    store = InMemoryRoleStore()
    role = await store.add(Role("a"))
    role.name = "mutated"
    assert await store.get(role.id) == Role("a", id=role.id)


async def test_role_duplicate_and_tenant_isolation() -> None:
    store = InMemoryRoleStore()
    await store.add(Role("a"))
    with pytest.raises(ValueError):
        await store.add(Role("a"))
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


async def test_user_roles_set_get_and_isolation() -> None:
    store = InMemoryUserRoleStore()
    assert await store.get_roles("u1", None) == []
    await store.set_roles("u1", None, ["admin", "admin", "dev"])
    assert await store.get_roles("u1", None) == ["admin", "dev"]
    assert await store.get_roles("u1", "t1") == []
    await store.set_roles("u1", None, ["dev"])
    assert await store.get_roles("u1", None) == ["dev"]
    await store.set_roles("u1", None, [])
    assert await store.get_roles("u1", None) == []
