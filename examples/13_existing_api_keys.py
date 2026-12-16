"""Mode A: permissions for API keys your app already authenticates (nothing new is stored).

The app owns its key table (here a dict) and its ``verify_api_key`` dependency, which is left
as is. ``api_key_principal_from`` turns whatever it returns into a client principal; the key's
existing scopes become roles. ``first_principal`` accepts a demo user *or* a key on every route.

Run:  uvicorn examples.13_existing_api_keys:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

Try it (header auth for users is for demos only):
  curl -i localhost:8000/reports                              # 401 no credential
  curl -i -H "X-API-Key: not-a-key" localhost:8000/reports    # 401 unknown key
  curl -i -H "X-API-Key: key-reader" localhost:8000/reports   # 403 valid key, no grant
  curl -i -H "X-API-Key: key-billing" localhost:8000/reports  # 200 scope "integration" = a role
  curl -i -H "X-API-Key: key-direct" localhost:8000/reports   # 200 granted to client "metrics"
  curl -i -H "X-Roles: admin" localhost:8000/reports          # 200 a user, same route
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, Security
from fastapi.security import APIKeyHeader
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    first_principal,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.api_keys import api_key_principal_from, grant_client_permissions
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)

# --- the app's existing API key system: untouched by the package -----------------------------
MY_KEYS: dict[str, dict[str, Any]] = {
    "key-billing": {"owner": "billing-bot", "scopes": ["integration"]},
    "key-reader": {"owner": "reader-bot", "scopes": []},
    "key-direct": {"owner": "metrics", "scopes": []},
}


async def verify_api_key(
    x_api_key: str | None = Security(APIKeyHeader(name="X-API-Key", auto_error=False)),
) -> dict[str, Any] | None:
    return MY_KEYS.get(x_api_key) if x_api_key else None  # None means anonymous


# --- plugging it in -------------------------------------------------------------------------
api_key_principal = api_key_principal_from(
    verify_api_key,
    client_id=lambda key: key["owner"],  # grants are stored under this id (provider "C")
    roles=lambda key: key["scopes"],  # existing scopes become roles
)


async def user_principal(x_roles: str | None = Header(default=None)) -> CurrentPrincipal | None:
    if x_roles is None:  # fake user auth: trust the header. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id="demo", roles=[r.strip() for r in x_roles.split(",")])


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)  # the package's core tables only: no API key table in mode A
    async with sessions() as session:
        await perms.create_seeder(session).seed()
        manager = perms.create_manager(session)
        await manager.grant("Reports.View", "R", "integration")  # one grant for many keys
        await grant_client_permissions(manager, "metrics", ["Reports.View"])  # or per client
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=first_principal(user_principal, api_key_principal),
    session_dependency=get_db,
    role_source="principal",  # key scopes arrive as principal roles
)


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
async def reports() -> dict[str, str]:
    return {"report": "ok"}
