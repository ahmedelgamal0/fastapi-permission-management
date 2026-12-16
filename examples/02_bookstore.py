"""Shows a permission tree, roles stored in the DB, a seeded admin, the management API and a cache.

Run:  uvicorn examples.02_bookstore:app --reload   (then open /docs)
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite

Header auth is for demos only: ``X-User`` is the user id, ``X-Tenant`` the optional tenant. The
user ``admin`` is put in the static ``admin`` role, which the seeder gave every permission.

Try it:
  curl -i localhost:8000/books                                              # 401
  curl -i -H "X-User: alice" localhost:8000/books                           # 403 no grants
  curl -i -H "X-User: admin" -X POST "localhost:8000/books?title=Dune"      # 201
  curl -i -H "X-User: admin" localhost:8000/api/permission-management/roles # 200 role list
  curl -i -H "X-User: admin" -X DELETE localhost:8000/books/Dune            # 204 (host only)
  curl -i -H "X-User: admin" -H "X-Tenant: t1" -X DELETE localhost:8000/books/Dune  # 403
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
    MultiTenancySide,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyUserRoleStore, create_all

BOOKS = "BookStore.Books"
BOOKS_CREATE = "BookStore.Books.Create"
BOOKS_DELETE = "BookStore.Books.Delete"

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)
books: list[str] = []


class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("BookStore", display_name="Book store")
        parent = group.add_permission(BOOKS, display_name="Books")  # the tree: parent...
        parent.add_child(BOOKS_CREATE, display_name="Create books")  # ...and children
        parent.add_child(
            BOOKS_DELETE, display_name="Delete books", multi_tenancy_side=MultiTenancySide.HOST
        )


async def current_principal(
    x_user: str | None = Header(default=None), x_tenant: str | None = Header(default=None)
) -> CurrentPrincipal | None:
    if x_user is None:  # fake auth: trust the headers. Never do this in a real app.
        return None
    return CurrentPrincipal(user_id=x_user, tenant_id=x_tenant)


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


app = FastAPI(title="Book store", lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="store",  # roles come from the package's perm_user_roles table
    cache=InMemoryPermissionCache(ttl=300),
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/books", dependencies=[Depends(require_permission(BOOKS))])
async def list_books() -> list[str]:
    return books


@app.post("/books", status_code=201, dependencies=[Depends(require_permission(BOOKS_CREATE))])
async def create_book(title: str) -> dict[str, str]:
    books.append(title)
    return {"title": title}


@app.delete(
    "/books/{title}", status_code=204, dependencies=[Depends(require_permission(BOOKS_DELETE))]
)
async def delete_book(title: str) -> None:
    if title in books:
        books.remove(title)
