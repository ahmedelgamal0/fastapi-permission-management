"""Shows granting a permission to one user (provider ``U``) on top of role grants, then revoking.

Run:  uvicorn examples.05_user_grants:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

The ``reader`` role holds ``Notes.Read``. Header auth is for demos only: ``X-User`` and ``X-Roles``.
Revoking is the same call with ``"is_granted": false``; it removes only the user grant.

Try it:
  curl -i -H "X-User: alice" -H "X-Roles: reader" localhost:8000/notes                       # 200
  curl -i -X POST -H "X-User: alice" -H "X-Roles: reader" "localhost:8000/notes?text=hi"      # 403
  curl -i -X PUT -H "X-User: boss" -H "X-Roles: admin" -H "Content-Type: application/json" \
    -d '[{"name":"Notes.Write","is_granted":true}]' \
    "localhost:8000/api/permission-management/permissions?provider_name=U&provider_key=alice"  # 204
  curl -i -X POST -H "X-User: alice" -H "X-Roles: reader" "localhost:8000/notes?text=hi"      # 201
  curl -i -X PUT -H "X-User: boss" -H "X-Roles: admin" -H "Content-Type: application/json" \
    -d '[{"name":"Notes.Write","is_granted":false}]' \
    "localhost:8000/api/permission-management/permissions?provider_name=U&provider_key=alice"  # 204
  curl -i -X POST -H "X-User: alice" -H "X-Roles: reader" "localhost:8000/notes?text=hi"      # 403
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
notes: list[str] = []


class NotePermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Notes")
        group.add_permission("Notes.Read")
        group.add_permission("Notes.Write")


async def current_principal(
    x_user: str | None = Header(default=None), x_roles: str = Header(default="")
) -> CurrentPrincipal | None:
    if x_user is None:  # fake auth: trust the headers. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id=x_user, roles=[r.strip() for r in x_roles.split(",") if r])


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # admin gets everything
        await perms.create_manager(session).grant("Notes.Read", "R", "reader")  # a role grant
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[NotePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/notes", dependencies=[Depends(require_permission("Notes.Read"))])
async def list_notes() -> list[str]:
    return notes


@app.post("/notes", status_code=201, dependencies=[Depends(require_permission("Notes.Write"))])
async def add_note(text: str) -> dict[str, str]:
    notes.append(text)
    return {"text": text}
