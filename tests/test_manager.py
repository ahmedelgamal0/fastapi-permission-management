"""PermissionManager tests, run against the in-memory and SQLAlchemy (SQLite) grant stores."""

from __future__ import annotations

from collections.abc import AsyncIterator, Collection
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryPermissionCache,
    InMemoryPermissionGrantStore,
    MultiTenancySide,
    PermissionChecker,
    PermissionDefinitionContext,
    PermissionDefinitionManager,
    PermissionDefinitionProvider,
    PermissionGrant,
    PermissionGrantResult,
    PermissionGrantStore,
    PermissionManager,
    PermissionNotDefinedError,
    PermissionSideMismatchError,
    PermissionValueProvider,
    RolePermissionValueProvider,
    UserPermissionValueProvider,
)
from fastapi_permission_management.stores.sqlalchemy import (
    SqlAlchemyPermissionGrantStore,
    create_all,
)


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("Book")
        books = g.add_permission("Book.Books")
        books.add_child("Book.Books.Create")
        books.add_child("Book.Books.Delete", multi_tenancy_side=MultiTenancySide.HOST)
        books.add_child("Book.Books.Export", multi_tenancy_side=MultiTenancySide.TENANT)
        g.add_permission("Book.Other")
        off = g.add_permission("Book.Off", is_enabled=False)
        off.add_child("Book.Off.Child")
        host = g.add_permission("Book.HostOnly", multi_tenancy_side=MultiTenancySide.HOST)
        host.add_child("Book.HostOnly.Child")


class RecordingCache(InMemoryPermissionCache):
    def __init__(self) -> None:
        super().__init__()
        self.invalidated: list[tuple[str, str, str | None]] = []

    async def invalidate(
        self, provider_name: str, provider_key: str, tenant_id: str | None
    ) -> None:
        self.invalidated.append((provider_name, provider_key, tenant_id))
        await super().invalidate(provider_name, provider_key, tenant_id)


class ProhibitParent(PermissionValueProvider):
    name = "X"

    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        return []

    async def check_many(  # type: ignore[override]
        self, principal: CurrentPrincipal, names: Collection[str], cache: Any = None
    ) -> dict[str, PermissionGrantResult]:
        return {
            n: PermissionGrantResult.PROHIBITED
            if n == "Book.Books"
            else PermissionGrantResult.UNDEFINED
            for n in names
        }


@pytest.fixture(params=["memory", "sqlalchemy"])
async def store(request: pytest.FixtureRequest) -> AsyncIterator[PermissionGrantStore]:
    if request.param == "memory":
        yield InMemoryPermissionGrantStore()
        return
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    await create_all(engine)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        yield SqlAlchemyPermissionGrantStore(session)
    await engine.dispose()


@pytest.fixture
def defs() -> PermissionDefinitionManager:
    return PermissionDefinitionManager([Defs()])


def checker_for(
    defs: PermissionDefinitionManager, store: PermissionGrantStore, cache: InMemoryPermissionCache
) -> PermissionChecker:
    providers = [UserPermissionValueProvider(store), RolePermissionValueProvider(store)]
    return PermissionChecker(defs, providers, cache)


user = CurrentPrincipal(user_id="u1")


async def test_grant_check_revoke_check_with_cache(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = RecordingCache()
    manager = PermissionManager(defs, store, cache)
    checker = checker_for(defs, store, cache)

    await manager.grant("Book.Books", "U", "u1")
    await manager.grant("Book.Books.Create", "U", "u1")
    assert await checker.is_granted(user, "Book.Books.Create")  # now cached
    await manager.revoke("Book.Books.Create", "U", "u1")
    assert not await checker.is_granted(user, "Book.Books.Create")


async def test_set_true_and_false(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    manager = PermissionManager(defs, store)
    await manager.set("Book.Books", "R", "admin", True)
    await manager.set("Book.Books", "R", "admin", True)  # idempotent
    assert await store.is_granted("Book.Books", "R", "admin", None)
    await manager.set("Book.Books", "R", "admin", False)
    await manager.set("Book.Books", "R", "admin", False)  # idempotent
    assert not await store.is_granted("Book.Books", "R", "admin", None)


async def test_undefined_raises(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = RecordingCache()
    manager = PermissionManager(defs, store, cache)
    with pytest.raises(PermissionNotDefinedError):
        await manager.grant("Nope", "U", "u1")
    with pytest.raises(PermissionNotDefinedError):
        await manager.revoke("Nope", "U", "u1")
    assert cache.invalidated == []


async def test_side_mismatch_raises(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = RecordingCache()
    manager = PermissionManager(defs, store, cache)
    with pytest.raises(PermissionSideMismatchError):
        await manager.grant("Book.Books.Delete", "U", "u1", "t1")  # host-only in a tenant
    with pytest.raises(PermissionSideMismatchError):
        await manager.grant("Book.Books.Export", "U", "u1")  # tenant-only on the host
    assert not await store.is_granted("Book.Books.Delete", "U", "u1", "t1")
    assert not await store.is_granted("Book.Books.Export", "U", "u1", None)
    assert cache.invalidated == []
    await manager.grant("Book.Books.Delete", "U", "u1")
    await manager.grant("Book.Books.Export", "U", "u1", "t1")


async def test_revoke_ignores_side(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    await store.add(PermissionGrant("Book.Books.Delete", "U", "u1", "t1"))
    manager = PermissionManager(defs, store)
    await manager.revoke("Book.Books.Delete", "U", "u1", "t1")
    assert not await store.is_granted("Book.Books.Delete", "U", "u1", "t1")


async def test_every_write_invalidates_exactly_affected_key(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = RecordingCache()
    manager = PermissionManager(defs, store, cache)
    await manager.grant("Book.Books", "U", "u1")
    await manager.revoke("Book.Books", "R", "admin", "t1")
    await manager.set("Book.Other", "C", "svc", True, "t2")
    await manager.set("Book.Other", "C", "svc", False, "t2")
    assert cache.invalidated == [
        ("U", "u1", None),
        ("R", "admin", "t1"),
        ("C", "svc", "t2"),
        ("C", "svc", "t2"),
    ]


async def test_get_all(defs: PermissionDefinitionManager, store: PermissionGrantStore) -> None:
    manager = PermissionManager(defs, store)
    await manager.grant("Book.Books", "R", "admin")
    await manager.grant("Book.Books.Create", "R", "admin")
    await manager.grant("Book.Other", "R", "admin", "t1")
    infos = {i.name: i for i in await manager.get_all("R", "admin", None)}
    assert set(infos) == {d.name for d in defs.get_all()}
    assert infos["Book.Books"].is_granted
    assert [(p.provider_name, p.provider_key) for p in infos["Book.Books"].granted_providers] == [
        ("R", "admin")
    ]
    assert infos["Book.Books.Create"].parent_name == "Book.Books"
    assert not infos["Book.Other"].is_granted  # granted only in t1
    assert infos["Book.Other"].granted_providers == []
    tenant = {i.name: i for i in await manager.get_all("R", "admin", "t1")}
    assert tenant["Book.Other"].is_granted
    assert not tenant["Book.Books"].is_granted


async def test_cached_grant_not_served_across_tenants_or_host(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = InMemoryPermissionCache()
    manager = PermissionManager(defs, store, cache)
    checker = checker_for(defs, store, cache)
    tenant_a = CurrentPrincipal(user_id="u1", tenant_id="A")
    tenant_b = CurrentPrincipal(user_id="u1", tenant_id="B")
    await manager.grant("Book.Books", "U", "u1", "A")
    assert await checker.is_granted(tenant_a, "Book.Books")  # populates the cache
    assert await checker.is_granted(tenant_a, "Book.Books")  # served from the cache
    assert not await checker.is_granted(tenant_b, "Book.Books")
    assert not await checker.is_granted(user, "Book.Books")
    # Revoking in A must not touch or leak into other contexts.
    await manager.grant("Book.Books", "U", "u1", "B")
    await manager.revoke("Book.Books", "U", "u1", "A")
    assert not await checker.is_granted(tenant_a, "Book.Books")
    assert await checker.is_granted(tenant_b, "Book.Books")


async def test_prohibited_parent_denies_child(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = InMemoryPermissionCache()
    manager = PermissionManager(defs, store, cache)
    await manager.grant("Book.Books", "U", "u1")
    await manager.grant("Book.Books.Create", "U", "u1")
    providers = [UserPermissionValueProvider(store), ProhibitParent(store)]
    checker = PermissionChecker(defs, providers, cache)
    assert not await checker.is_granted(user, "Book.Books")
    assert not await checker.is_granted(user, "Book.Books.Create")
    many = await checker.is_granted_many(user, ["Book.Books", "Book.Books.Create", "Book.Other"])
    assert many == {"Book.Books": False, "Book.Books.Create": False, "Book.Other": False}


async def test_disabled_or_mismatched_ancestor_denies_child_in_many(
    defs: PermissionDefinitionManager, store: PermissionGrantStore
) -> None:
    cache = InMemoryPermissionCache()
    manager = PermissionManager(defs, store, cache)
    await manager.grant("Book.HostOnly", "U", "u1")
    await manager.grant("Book.HostOnly.Child", "U", "u1")
    # The disabled parent is granted directly in the store (the manager has no enabled check).
    await store.add(PermissionGrant("Book.Off", "U", "u1", None))
    await manager.grant("Book.Off.Child", "U", "u1")
    checker = checker_for(defs, store, cache)
    names = ["Book.Off", "Book.Off.Child", "Book.HostOnly", "Book.HostOnly.Child"]
    assert await checker.is_granted_many(user, names) == {
        "Book.Off": False,
        "Book.Off.Child": False,
        "Book.HostOnly": True,
        "Book.HostOnly.Child": True,
    }
    # In a tenant the host-only parent mismatches, so its child is denied as well.
    tenant = CurrentPrincipal(user_id="u1", tenant_id="t1")
    await store.add(PermissionGrant("Book.HostOnly", "U", "u1", "t1"))
    await manager.grant("Book.HostOnly.Child", "U", "u1", "t1")
    result = await checker.is_granted_many(tenant, ["Book.HostOnly", "Book.HostOnly.Child"])
    assert result == {"Book.HostOnly": False, "Book.HostOnly.Child": False}
