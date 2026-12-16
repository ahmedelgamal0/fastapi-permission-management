"""Shows ``@permission_required``, ``require_any_permission`` and ``require_all=False``.

Run:  uvicorn examples.07_decorators_and_any:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

Roles: ``editor`` holds Blog.Edit, ``moderator`` holds Blog.Moderate, ``admin`` holds all.
Header auth is for demos only: ``X-User`` and ``X-Roles``.

Try it:
  curl -i -X POST -H "X-User: e" -H "X-Roles: editor" localhost:8000/posts          # 201 decorator
  curl -i -X POST -H "X-User: e" -H "X-Roles: editor" localhost:8000/posts/publish  # 403 needs both
  curl -i -X POST -H "X-User: a" -H "X-Roles: admin" localhost:8000/posts/publish   # 200
  curl -i -H "X-User: m" -H "X-Roles: moderator" localhost:8000/moderation          # 200 any of two
  curl -i -H "X-User: v" -H "X-Roles: viewer" localhost:8000/moderation             # 403
  curl -i -H "X-User: m" -H "X-Roles: moderator" localhost:8000/dashboard           # 200 user "m"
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
    permission_required,
    require_any_permission,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

EDIT, PUBLISH, MODERATE = "Blog.Edit", "Blog.Publish", "Blog.Moderate"

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)


class BlogPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Blog")
        for name in (EDIT, PUBLISH, MODERATE):
            group.add_permission(name)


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
        manager = perms.create_manager(session)
        await manager.grant(EDIT, "R", "editor")
        await manager.grant(MODERATE, "R", "moderator")
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BlogPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",
)


@app.post("/posts", status_code=201)
@permission_required(EDIT)  # put it below the route decorator
async def create_post() -> dict[str, str]:
    return {"status": "created"}


@app.post("/posts/publish")
@permission_required(EDIT, PUBLISH)  # all listed permissions are required
async def publish_post() -> dict[str, str]:
    return {"status": "published"}


@app.get("/moderation", dependencies=[Depends(require_any_permission(EDIT, MODERATE))])
async def moderation() -> dict[str, str]:  # one of the two is enough
    return {"queue": "empty"}


edit_or_moderate = require_permission(EDIT, MODERATE, require_all=False)


@app.get("/dashboard")
async def dashboard(
    principal: CurrentPrincipal = Depends(edit_or_moderate),
) -> dict[str, str | None]:  # the dependency returns the principal
    return {"hello": principal.user_id}
