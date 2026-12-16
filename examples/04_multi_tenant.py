"""Shows host vs tenants: HOST-only and TENANT-only permissions, and per-tenant isolation.

Run:  uvicorn examples.04_multi_tenant:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

The host and the tenants ``acme`` and ``globex`` are seeded, so each has its own ``admin`` role.
Header auth is for demos only: ``X-User``, ``X-Roles`` and ``X-Tenant`` (absent means the host).

Try it:
  curl -i -H "X-User: root" -H "X-Roles: admin" localhost:8000/platform                  # 200
  curl -i -H "X-User: ann" -H "X-Roles: admin" -H "X-Tenant: acme" localhost:8000/platform  # 403
  curl -i -H "X-User: ann" -H "X-Roles: admin" -H "X-Tenant: acme" localhost:8000/reports   # 200
  # acme's admin lets the "editor" role read articles; only acme is affected:
  curl -i -X PUT -H "X-User: ann" -H "X-Roles: admin" -H "X-Tenant: acme" \
    -H "Content-Type: application/json" -d '[{"name":"Content.Articles","is_granted":true}]' \
    "localhost:8000/api/permission-management/permissions?provider_name=R&provider_key=editor"
    # ^ 204
  curl -i -H "X-User: e" -H "X-Roles: editor" -H "X-Tenant: acme" localhost:8000/articles    # 200
  curl -i -H "X-User: e" -H "X-Roles: editor" -H "X-Tenant: globex" localhost:8000/articles  # 403
  curl -i -H "X-User: e" -H "X-Roles: editor" localhost:8000/articles                        # 403
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    MultiTenancySide,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)


class AppPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Platform")
        group.add_permission("Platform.Admin", multi_tenancy_side=MultiTenancySide.HOST)
        group.add_permission("Tenant.Reports", multi_tenancy_side=MultiTenancySide.TENANT)
        group.add_permission("Content.Articles")  # both sides (the default)


async def current_principal(
    x_user: str | None = Header(default=None),
    x_roles: str = Header(default=""),
    x_tenant: str | None = Header(default=None),
) -> CurrentPrincipal | None:
    if x_user is None:  # fake auth: trust the headers. Never do this in a real app.
        return None
    roles = [r.strip() for r in x_roles.split(",") if r.strip()]
    return CurrentPrincipal(user_id=x_user, roles=roles, tenant_id=x_tenant)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    async with sessions() as session:
        seeder = perms.create_seeder(session)
        for tenant in (None, "acme", "globex"):  # None is the host
            await seeder.seed(tenant)  # skips permissions of the other side
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[AppPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/platform", dependencies=[Depends(require_permission("Platform.Admin"))])
async def platform() -> dict[str, str]:  # host only
    return {"area": "host"}


@app.get("/reports", dependencies=[Depends(require_permission("Tenant.Reports"))])
async def reports() -> dict[str, str]:  # tenants only
    return {"area": "tenant"}


@app.get("/articles", dependencies=[Depends(require_permission("Content.Articles"))])
async def articles() -> list[str]:
    return ["hello"]
