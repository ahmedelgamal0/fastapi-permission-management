"""Shows the built-in permission flags endpoint for a frontend and checks inside a route.

Run:  uvicorn examples.06_ui_flags:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

``GET /api/permissions/me`` returns ``{"granted": ["BookStore.Books", ...]}`` so a UI can show
or hide buttons; ``?names=...`` returns ``{"BookStore.Books.Create": true}`` for just those
names. Header auth is for demos only: ``X-User`` and ``X-Roles``.

Try it:
  curl -i localhost:8000/api/permissions/me                                       # 401
  curl -i -H "X-User: rita" -H "X-Roles: reader" localhost:8000/api/permissions/me   # no Create
  curl -i -H "X-User: lee" -H "X-Roles: librarian" localhost:8000/api/permissions/me # has Create
  curl -i -H "X-User: rita" -H "X-Roles: reader" localhost:8000/books            # 200 no notes
  curl -i -H "X-User: root" -H "X-Roles: admin" localhost:8000/books             # 200 with notes
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionChecker,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    get_permission_checker,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all

BOOKS = "BookStore.Books"
CREATE = "BookStore.Books.Create"
DELETE = "BookStore.Books.Delete"

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)


class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        books = ctx.add_group("BookStore").add_permission(BOOKS)
        books.add_child(CREATE)
        books.add_child(DELETE)


async def current_principal(
    x_user: str | None = Header(default=None), x_roles: str = Header(default="")
) -> CurrentPrincipal | None:
    if x_user is None:  # fake auth: trust the headers. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id=x_user, roles=[r.strip() for r in x_roles.split(",") if r])


async def require_login(principal: CurrentPrincipal | None = Depends(current_principal)) -> Any:
    if principal is None:
        raise HTTPException(401, "Not authenticated.")
    return principal


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # admin gets everything
        manager = perms.create_manager(session)
        await manager.grant(BOOKS, "R", "reader")
        await manager.grant(BOOKS, "R", "librarian")
        await manager.grant(CREATE, "R", "librarian")
        await session.commit()
    yield


app = FastAPI(lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="principal",
)


# Built-in endpoint for frontends: GET /api/permissions/me and
# GET /api/permissions/me?names=BookStore.Books.Create. It needs only a logged-in principal.
app.include_router(perms.router, prefix="/api")


@app.get("/books")
async def list_books(
    principal: CurrentPrincipal = Depends(require_login),
    checker: PermissionChecker = Depends(get_permission_checker),
) -> dict[str, Any]:
    result: dict[str, Any] = {"books": ["Dune"]}
    if await checker.is_granted(principal, DELETE):  # conditional logic inside a route
        result["admin_notes"] = ["Dune is out of print"]
    return result
