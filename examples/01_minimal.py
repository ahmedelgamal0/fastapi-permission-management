"""Shows the smallest possible app: one permission, roles from the principal, one route.

Run:  uvicorn examples.01_minimal:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

Try it (header auth is for demos only):
  curl -i localhost:8000/reports                        # 401 no principal
  curl -i -H "X-Roles: viewer" localhost:8000/reports   # 403 role holds nothing
  curl -i -H "X-Roles: admin" localhost:8000/reports    # 200 the seeder grants admin everything
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def current_principal(x_roles: str | None = Header(default=None)) -> CurrentPrincipal | None:
    if x_roles is None:  # fake auth: trust the header. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id="demo", roles=[r.strip() for r in x_roles.split(",")])


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # the "admin" role gets every permission
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",  # roles come from the principal (here: the X-Roles header)
)


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
async def reports() -> dict[str, str]:
    return {"report": "ok"}
