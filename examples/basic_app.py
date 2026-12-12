"""A new app using SQLite: permissions, seeded admin, management API.

Run it with ``uvicorn examples.basic_app:app`` and open ``/docs``.

Authentication is faked so the example stays self-contained: send ``X-User: <id>`` (and
optionally ``X-Tenant: <id>``). The user ``admin`` is seeded into the static ``admin`` role,
which holds every permission. Replace ``current_principal`` with your real auth.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    InMemoryPermissionCache,
    MultiTenancySide,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyUserRoleStore, create_all


class Perms:
    """Constants avoid typos in permission names."""

    BOOKS = "Library.Books"
    BOOKS_CREATE = "Library.Books.Create"
    BOOKS_DELETE = "Library.Books.Delete"


class LibraryPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Library", display_name="Library")
        books = group.add_permission(Perms.BOOKS, display_name="Books")
        books.add_child(Perms.BOOKS_CREATE, display_name="Create books")
        books.add_child(
            Perms.BOOKS_DELETE,
            display_name="Delete books (host only)",
            multi_tenancy_side=MultiTenancySide.HOST,
        )


async def current_principal(
    x_user: str | None = Header(default=None),
    x_tenant: str | None = Header(default=None),
) -> CurrentPrincipal | None:
    """Fake authentication: trust the headers. Never do this in a real app."""
    if x_user is None:
        return None
    return CurrentPrincipal(user_id=x_user, tenant_id=x_tenant)


def create_app(database_url: str | None = None) -> FastAPI:
    url = database_url or os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./basic_app.db")
    engine = create_async_engine(url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    books: list[str] = []

    async def get_db() -> AsyncIterator[AsyncSession]:
        async with sessions() as session:
            yield session

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await create_all(engine)  # use Alembic in production, see the README
        async with sessions() as session:
            await perms.create_seeder(session).seed()  # idempotent
            await SqlAlchemyUserRoleStore(session).set_roles("admin", None, ["admin"])
            await session.commit()
        yield
        await engine.dispose()

    app = FastAPI(title="Library", lifespan=lifespan)
    perms = setup_permissions(
        app,
        providers=[LibraryPermissions()],
        principal_dependency=current_principal,
        session_dependency=get_db,
        role_source="store",  # roles come from the package's perm_user_roles table
        cache=InMemoryPermissionCache(ttl=300),
    )
    app.include_router(perms.router, prefix="/api/permission-management")

    @app.get("/books", dependencies=[Depends(require_permission(Perms.BOOKS))])
    async def list_books() -> list[str]:
        return books

    @app.post(
        "/books", status_code=201, dependencies=[Depends(require_permission(Perms.BOOKS_CREATE))]
    )
    async def create_book(title: str) -> dict[str, str]:
        books.append(title)
        return {"title": title}

    @app.delete(
        "/books/{title}",
        status_code=204,
        dependencies=[Depends(require_permission(Perms.BOOKS_DELETE))],
    )
    async def delete_book(title: str) -> None:
        if title in books:
            books.remove(title)

    return app


app = create_app()
