"""Mode B: built-in API keys. An admin creates a key, grants it a permission, then revokes it.

Keys look like ``fpm_<prefix>_<secret>``; only a hash is stored and the full key is returned
once. Grants go to the key's client id exactly as in mode A (provider ``C``).

Run:  uvicorn examples.14_api_keys:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

Try it (the admin's X-Roles header is a demo stand-in for real user auth):
  A=localhost:8000/api/permission-management; J="content-type: application/json"
  # 201: copy "key" and "id" from the response (the key is shown only once)
  curl -s -X POST $A/api-keys -H "X-Roles: admin" -H "$J" \\
       -d '{"name":"report script","client_id":"report-script"}'
  # 204: grant the key's client id (provider C) a permission
  curl -i -X PUT "$A/permissions?provider_name=C&provider_key=report-script" \\
       -H "X-Roles: admin" -H "$J" -d '[{"name":"Reports.View","is_granted":true}]'
  curl -i -H "X-API-Key: <key>" localhost:8000/reports      # 200
  curl -i -X DELETE $A/api-keys/<id> -H "X-Roles: admin"    # 204 revoked
  curl -i -H "X-API-Key: <key>" localhost:8000/reports      # 401 immediately
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryPermissionCache,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    first_principal,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.api_keys import api_keys_router, builtin_api_key_principal
from fastapi_permission_management.api_keys.sqlalchemy import create_api_keys_table
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def user_principal(x_roles: str | None = Header(default=None)) -> CurrentPrincipal | None:
    if x_roles is None:  # fake user auth: trust the header. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id="demo", roles=[r.strip() for r in x_roles.split(",")])


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    await create_api_keys_table(engine)  # the only extra table, and only for built-in keys
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # admin holds PermissionManagement.ApiKeys.*
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=first_principal(user_principal, builtin_api_key_principal()),
    session_dependency=get_db,
    cache=InMemoryPermissionCache(ttl=300),  # revoking a key still takes effect at once
)
app.include_router(perms.router, prefix="/api/permission-management")
app.include_router(api_keys_router(), prefix="/api/permission-management")


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
async def reports() -> dict[str, str]:
    return {"report": "ok"}
