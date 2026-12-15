from __future__ import annotations

from collections.abc import Collection
from typing import Any

import pytest

from fastapi_permission_management import (
    ClientPermissionValueProvider,
    CurrentPrincipal,
    InMemoryPermissionCache,
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    InMemoryUserRoleStore,
    MultiTenancySide,
    PermissionChecker,
    PermissionDefinitionContext,
    PermissionDefinitionManager,
    PermissionDefinitionProvider,
    PermissionGrant,
    PermissionGrantResult,
    PermissionNotDefinedError,
    PermissionValueProvider,
    RedisPermissionCache,
    Role,
    RolePermissionValueProvider,
    UserPermissionValueProvider,
)


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("Book")
        books = g.add_permission("Book.Books")
        books.add_child("Book.Books.Create")
        books.add_child("Book.Books.Delete", multi_tenancy_side=MultiTenancySide.HOST)
        books.add_child("Book.Books.Export", multi_tenancy_side=MultiTenancySide.TENANT)
        books.add_child("Book.Books.Off", is_enabled=False)
        g.add_permission("Book.Other")


class CountingStore(InMemoryPermissionGrantStore):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def get_granted_names(
        self, names: Collection[str], provider_name: str, provider_key: str, tenant_id: str | None
    ) -> set[str]:
        self.calls += 1
        return await super().get_granted_names(names, provider_name, provider_key, tenant_id)


class Prohibit(PermissionValueProvider):
    name = "X"

    async def get_provider_keys(self, principal: CurrentPrincipal) -> list[str]:
        return []

    async def check_many(  # type: ignore[override]
        self, principal: CurrentPrincipal, names: Collection[str], cache: Any = None
    ) -> dict[str, PermissionGrantResult]:
        return {n: PermissionGrantResult.PROHIBITED for n in names}


async def grant(
    store: InMemoryPermissionGrantStore,
    *names: str,
    p: str = "U",
    key: str = "u1",
    tenant: str | None = None,
) -> None:
    for n in names:
        await store.add(PermissionGrant(n, p, key, tenant))


@pytest.fixture
def defs() -> PermissionDefinitionManager:
    return PermissionDefinitionManager([Defs()])


def make(defs: PermissionDefinitionManager, store: InMemoryPermissionGrantStore, **kw: Any):
    providers = [
        UserPermissionValueProvider(store),
        RolePermissionValueProvider(store),
        ClientPermissionValueProvider(store),
    ]
    return PermissionChecker(defs, providers, **kw)


user = CurrentPrincipal(user_id="u1")


async def test_undefined_raises(defs: PermissionDefinitionManager) -> None:
    checker = make(defs, InMemoryPermissionGrantStore())
    with pytest.raises(PermissionNotDefinedError):
        await checker.is_granted(user, "Nope")
    with pytest.raises(PermissionNotDefinedError):
        await checker.is_granted_many(user, ["Book.Books", "Nope"])


async def test_disabled_denied(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(store, "Book.Books", "Book.Books.Off")
    assert not await make(defs, store).is_granted(user, "Book.Books.Off")


async def test_sides(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    names = ("Book.Books", "Book.Books.Delete", "Book.Books.Export")
    await grant(store, *names)
    await grant(store, *names, tenant="t1")
    checker = make(defs, store)
    host = await checker.is_granted_many(user, names)
    assert host == {"Book.Books": True, "Book.Books.Delete": True, "Book.Books.Export": False}
    tenant = await checker.is_granted_many(CurrentPrincipal(user_id="u1", tenant_id="t1"), names)
    assert tenant == {"Book.Books": True, "Book.Books.Delete": False, "Book.Books.Export": True}


async def test_parent_required(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(store, "Book.Books.Create")
    checker = make(defs, store)
    assert not await checker.is_granted(user, "Book.Books.Create")
    await grant(store, "Book.Books")
    assert await checker.is_granted(user, "Book.Books.Create")


async def test_prohibited_wins(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(store, "Book.Other")
    checker = PermissionChecker(defs, [UserPermissionValueProvider(store), Prohibit(store)])
    assert not await checker.is_granted(user, "Book.Other")


async def test_tenant_isolation(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(store, "Book.Other", tenant="t1")
    checker = make(defs, store)
    assert not await checker.is_granted(user, "Book.Other")
    assert await checker.is_granted(CurrentPrincipal(user_id="u1", tenant_id="t1"), "Book.Other")


async def test_role_and_client_providers(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(store, "Book.Other", p="R", key="admin")
    await grant(store, "Book.Books", p="C", key="svc")
    checker = make(defs, store)
    assert await checker.is_granted(CurrentPrincipal(roles=["admin"]), "Book.Other")
    assert not await checker.is_granted(CurrentPrincipal(roles=["user"]), "Book.Other")
    assert await checker.is_granted(CurrentPrincipal(client_id="svc"), "Book.Books")
    assert not await checker.is_granted(CurrentPrincipal(), "Book.Books")


async def test_role_source(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    user_roles = InMemoryUserRoleStore()
    await user_roles.set_roles("u1", None, ["stored"])
    roles = InMemoryRoleStore()
    await roles.add(Role(name="stored"))
    await grant(store, "Book.Other", p="R", key="stored")
    await grant(store, "Book.Books", p="R", key="claimed")
    p = CurrentPrincipal(user_id="u1", roles=["claimed"])

    async def check(source: Any, name: str) -> bool:
        provider = RolePermissionValueProvider(store, user_roles, roles, role_source=source)
        return await PermissionChecker(defs, [provider]).is_granted(p, name)

    assert await check("principal", "Book.Books") and not await check("principal", "Book.Other")
    assert await check("store", "Book.Other") and not await check("store", "Book.Books")
    assert await check("both", "Book.Other") and await check("both", "Book.Books")


async def test_store_assigned_role_without_a_role_grants_nothing(
    defs: PermissionDefinitionManager,
) -> None:
    store = InMemoryPermissionGrantStore()
    user_roles = InMemoryUserRoleStore()
    roles = InMemoryRoleStore()
    await roles.add(
        Role(name="elsewhere", tenant_id="a")
    )  # same name, other tenant: not a role here
    await user_roles.set_roles("u1", None, ["orphan", "elsewhere"])
    await grant(store, "Book.Other", p="R", key="orphan")
    await grant(store, "Book.Other", p="R", key="elsewhere")
    user = CurrentPrincipal(user_id="u1", roles=["claimed"])
    await grant(store, "Book.Books", p="R", key="claimed")

    for source in ("store", "both"):
        provider = RolePermissionValueProvider(store, user_roles, roles, role_source=source)  # type: ignore[arg-type]
        checker = PermissionChecker(defs, [provider])
        assert not await checker.is_granted(user, "Book.Other")
        # Principal-sourced roles need no role row.
        assert await checker.is_granted(user, "Book.Books") is (source == "both")

    await roles.add(Role(name="orphan"))  # repaired: the role exists again
    provider = RolePermissionValueProvider(store, user_roles, roles, role_source="store")
    assert await PermissionChecker(defs, [provider]).is_granted(user, "Book.Other")


def test_role_provider_validation() -> None:
    store = InMemoryPermissionGrantStore()
    with pytest.raises(ValueError):
        RolePermissionValueProvider(store, role_source="store")
    with pytest.raises(ValueError):
        RolePermissionValueProvider(store, InMemoryUserRoleStore(), role_source="store")
    with pytest.raises(ValueError):
        RolePermissionValueProvider(store, role_source="bogus")  # type: ignore[arg-type]


async def test_cache_hits_avoid_store_calls(defs: PermissionDefinitionManager) -> None:
    store = CountingStore()
    await grant(store, "Book.Books", "Book.Books.Create")
    checker = make(defs, store, cache=InMemoryPermissionCache(ttl=60))
    assert await checker.is_granted(user, "Book.Books.Create")
    first = store.calls
    assert first > 0
    assert await checker.is_granted(user, "Book.Books.Create")
    assert store.calls == first
    # Negative results are cached too.
    assert not await checker.is_granted(user, "Book.Other")
    after = store.calls
    assert not await checker.is_granted(user, "Book.Other")
    assert store.calls == after


async def test_get_granted_names_applies_all_rules(defs: PermissionDefinitionManager) -> None:
    store = InMemoryPermissionGrantStore()
    await grant(
        store,
        "Book.Books.Create",
        "Book.Books.Delete",
        "Book.Books.Export",
        "Book.Books.Off",
        "Book.Other",
    )
    checker = make(defs, store)
    # No parent grant: only the parentless permission survives.
    assert await checker.get_granted_names(user) == {"Book.Other"}
    await grant(store, "Book.Books")
    assert await checker.get_granted_names(user) == {
        "Book.Books",
        "Book.Books.Create",
        "Book.Books.Delete",  # host side
        "Book.Other",
    }
    tenant_user = CurrentPrincipal(user_id="u1", tenant_id="t")
    await grant(store, "Book.Books", "Book.Books.Export", "Book.Books.Delete", tenant="t")
    assert await checker.get_granted_names(tenant_user) == {"Book.Books", "Book.Books.Export"}


async def test_get_granted_names_uses_cache(defs: PermissionDefinitionManager) -> None:
    store = CountingStore()
    await grant(store, "Book.Books", "Book.Other")
    checker = make(defs, store, cache=InMemoryPermissionCache(ttl=60))
    first = await checker.get_granted_names(user)
    assert first == {"Book.Books", "Book.Other"}
    calls = store.calls
    assert await checker.get_granted_names(user) == first
    assert store.calls == calls


async def test_no_cache_hits_store_every_time(defs: PermissionDefinitionManager) -> None:
    store = CountingStore()
    checker = make(defs, store)
    await checker.is_granted(user, "Book.Other")
    await checker.is_granted(user, "Book.Other")
    assert store.calls == 2


async def test_is_granted_many_single_query_per_provider(defs: PermissionDefinitionManager) -> None:
    store = CountingStore()
    await grant(store, "Book.Books", "Book.Books.Create", "Book.Other")
    checker = make(defs, store)
    principal = CurrentPrincipal(user_id="u1", roles=["r"], client_id="c")
    result = await checker.is_granted_many(
        principal, ["Book.Books", "Book.Books.Create", "Book.Other", "Book.Books"]
    )
    assert result == {"Book.Books": True, "Book.Books.Create": True, "Book.Other": True}
    assert store.calls == 3  # U, R (one role), C


async def test_cache_invalidate_and_ttl() -> None:
    now = [0.0]
    cache = InMemoryPermissionCache(ttl=10, clock=lambda: now[0])
    await cache.set_many("U", "u1", None, {"a": True, "b": False})
    assert await cache.get_many("U", "u1", None, ["a", "b", "c"]) == {"a": True, "b": False}
    assert await cache.get_many("U", "u1", "t", ["a"]) == {}
    await cache.invalidate("U", "u1", None)
    assert await cache.get_many("U", "u1", None, ["a"]) == {}
    await cache.set_many("U", "u1", None, {"a": True})
    now[0] = 11
    assert await cache.get_many("U", "u1", None, ["a"]) == {}
    assert await cache.get_many("U", "nobody", None, ["a"]) == {}


class FakeRedis:
    def __init__(self) -> None:
        self.hashes: dict[str, dict[str, bytes]] = {}
        self.ttls: dict[str, int] = {}

    def pipeline(self, transaction: bool = True) -> FakePipeline:
        return FakePipeline(self)

    async def hmget(self, key: str, fields: list[str]) -> list[bytes | None]:
        return [self.hashes.get(key, {}).get(f) for f in fields]

    def hset(self, key: str, mapping: dict[str, str]) -> None:
        self.hashes.setdefault(key, {}).update({k: v.encode() for k, v in mapping.items()})

    def expire(self, key: str, ttl: int) -> None:
        self.ttls[key] = ttl

    async def delete(self, key: str) -> None:
        self.hashes.pop(key, None)


class FakePipeline:
    def __init__(self, client: FakeRedis) -> None:
        self._client = client
        self._ops: list[Any] = []

    async def __aenter__(self) -> FakePipeline:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    def hset(self, key: str, mapping: dict[str, str]) -> None:
        self._ops.append(lambda: self._client.hset(key, mapping))

    def expire(self, key: str, ttl: int) -> None:
        self._ops.append(lambda: self._client.expire(key, ttl))

    async def execute(self) -> None:
        for op in self._ops:
            op()


async def test_redis_cache() -> None:
    client = FakeRedis()
    cache = RedisPermissionCache(client, ttl=30)
    assert await cache.get_many("U", "u1", None, []) == {}
    await cache.set_many("U", "u1", None, {})
    await cache.set_many("U", "u1", None, {"a": True, "b": False})
    assert set(client.ttls.values()) == {30}
    assert await cache.get_many("U", "u1", None, ["a", "b", "c"]) == {"a": True, "b": False}
    assert await cache.get_many("U", "u1", "t1", ["a"]) == {}
    await cache.invalidate("U", "u1", None)
    assert await cache.get_many("U", "u1", None, ["a"]) == {}
