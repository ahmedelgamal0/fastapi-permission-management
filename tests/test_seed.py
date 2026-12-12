"""The data seeder: static roles, admin grants, idempotency, tenancy sides."""

from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    InMemoryPermissionCache,
    InMemoryPermissionGrantStore,
    InMemoryRoleStore,
    MultiTenancySide,
    PermissionDataSeeder,
    PermissionDefinitionContext,
    PermissionDefinitionManager,
    PermissionDefinitionProvider,
    PermissionsModule,
)
from fastapi_permission_management.stores.sqlalchemy import (
    SqlAlchemyPermissionGrantStore,
    create_all,
)


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("G")
        a = g.add_permission("G.A")
        a.add_child("G.A.Child")
        g.add_permission("G.Host", multi_tenancy_side=MultiTenancySide.HOST)
        g.add_permission("G.Tenant", multi_tenancy_side=MultiTenancySide.TENANT)


def make_seeder(
    **kwargs: object,
) -> tuple[PermissionDataSeeder, InMemoryRoleStore, InMemoryPermissionGrantStore]:
    roles, grants = InMemoryRoleStore(), InMemoryPermissionGrantStore()
    seeder = PermissionDataSeeder(
        PermissionDefinitionManager([Defs()]),
        roles,
        grants,
        **kwargs,  # type: ignore[arg-type]
    )
    return seeder, roles, grants


async def granted(grants: InMemoryPermissionGrantStore, tenant: str | None) -> set[str]:
    return {g.name for g in await grants.get_grants("R", "admin", tenant)}


async def test_host_seed_creates_static_admin_and_matching_grants() -> None:
    seeder, roles, grants = make_seeder()
    result = await seeder.seed()
    admin = await roles.get_by_name("admin", None)
    assert admin is not None and admin.is_static
    assert result.roles_created == ["admin"]
    assert await granted(grants, None) == {"G.A", "G.A.Child", "G.Host"}


async def test_tenant_seed_skips_host_only_and_stays_isolated() -> None:
    seeder, roles, grants = make_seeder()
    await seeder.seed("t1")
    assert await granted(grants, "t1") == {"G.A", "G.A.Child", "G.Tenant"}
    assert await granted(grants, None) == set()
    assert await roles.get_by_name("admin", None) is None


async def test_seed_twice_changes_nothing() -> None:
    seeder, roles, grants = make_seeder(static_roles=["auditor"])
    first = await seeder.seed()
    assert first.changed
    roles_before = [(r.id, r.name) for r in await roles.list(None)]
    grants_before = await granted(grants, None)
    second = await seeder.seed()
    assert not second.changed
    assert [(r.id, r.name) for r in await roles.list(None)] == roles_before
    assert await granted(grants, None) == grants_before
    assert sorted(n for _, n in roles_before) == ["admin", "auditor"]


async def test_seed_adds_only_new_permissions_and_keeps_existing_role() -> None:
    seeder, _roles, grants = make_seeder()
    await seeder.seed()
    await grants.delete(next(iter(await grants.get_grants("R", "admin", None))))
    result = await seeder.seed()
    assert result.roles_created == [] and len(result.permissions_granted) == 1


async def test_custom_admin_role_name() -> None:
    seeder, roles, grants = make_seeder(admin_role="root")
    await seeder.seed()
    assert await roles.get_by_name("root", None) is not None
    assert await roles.get_by_name("admin", None) is None
    assert {g.name for g in await grants.get_grants("R", "root", None)} >= {"G.A"}


async def test_seed_invalidates_cache() -> None:
    cache = InMemoryPermissionCache()
    await cache.set_many("R", "admin", None, {"G.A": False})
    seeder, _, _ = make_seeder(cache=cache)
    await seeder.seed()
    assert await cache.get_many("R", "admin", None, ["G.A"]) == {}


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    eng = create_async_engine("sqlite+aiosqlite:///:memory:")
    await create_all(eng)
    yield eng
    await eng.dispose()


async def test_sqlalchemy_seed_is_idempotent(engine: AsyncEngine) -> None:
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    module = PermissionsModule(
        definitions=PermissionDefinitionManager([Defs()]), cache=None, role_source="principal"
    )
    for _ in range(2):
        async with sessions() as session:
            await module.create_seeder(session).seed()
            await session.commit()
    async with sessions() as session:
        again = await module.create_seeder(session).seed()
        assert not again.changed
        grants = await SqlAlchemyPermissionGrantStore(session).get_grants("R", "admin", None)
        assert {g.name for g in grants} == {"G.A", "G.A.Child", "G.Host"}
        roles = await module.create_role_store(session).list(None)
        assert [r.name for r in roles] == ["admin"]
