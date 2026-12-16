"""Permissions on a SQLModel app: Hero/Book tables, a seeded admin and the management API.

Run:  uvicorn examples.09_sqlmodel:app --reload   (then open /docs)
Needs: pip install "fastapi-permission-management[sqlalchemy]" sqlmodel aiosqlite

SQLModel's ``AsyncSession`` subclasses SQLAlchemy's, so the SQLAlchemy backend works with it
unchanged: pass the session dependency and you are done. Header auth is for demos only:
``X-User`` is the user id. The user ``admin`` is in the static ``admin`` role.

Try it:
  curl -i localhost:8000/heroes                                             # 401
  curl -i -H "X-User: alice" localhost:8000/heroes                          # 403 no grants
  curl -i -H "X-User: admin" -X POST "localhost:8000/heroes?name=Deadpond"  # 201
  curl -i -H "X-User: admin" localhost:8000/heroes                          # 200 [Deadpond]
  curl -i -H "X-User: admin" -X POST "localhost:8000/books?title=Dune"      # 201
  curl -i -H "X-User: admin" localhost:8000/api/permission-management/roles # 200 role list
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Field, SQLModel, select
from sqlmodel.ext.asyncio.session import AsyncSession

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import (
    SqlAlchemyUserRoleStore,
    merge_metadata,
)

HEROES = "Library.Heroes"
HEROES_CREATE = "Library.Heroes.Create"
BOOKS = "Library.Books"
BOOKS_CREATE = "Library.Books.Create"

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


class Hero(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str


class Book(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    title: str


# The same metadata now holds Hero, Book and the perm_* tables: Alembic autogenerate and
# ``SQLModel.metadata.create_all`` both see everything.
merge_metadata(SQLModel.metadata)


class LibraryPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Library")
        heroes = group.add_permission(HEROES, display_name="Heroes")
        heroes.add_child(HEROES_CREATE, display_name="Create heroes")
        books = group.add_permission(BOOKS, display_name="Books")
        books.add_child(BOOKS_CREATE, display_name="Create books")


async def current_principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    # Fake auth: trust the header. Never do this in a real app.
    return CurrentPrincipal(user_id=x_user) if x_user else None


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    async with engine.begin() as conn:  # use Alembic in production
        await conn.run_sync(SQLModel.metadata.create_all)
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # idempotent
        await SqlAlchemyUserRoleStore(session).set_roles("admin", None, ["admin"])
        await session.commit()
    yield
    await engine.dispose()


app = FastAPI(title="SQLModel library", lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[LibraryPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    role_source="store",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/heroes", dependencies=[Depends(require_permission(HEROES))])
async def list_heroes(session: AsyncSession = Depends(get_db)) -> list[str]:
    result = await session.exec(select(Hero))  # SQLModel's exec works on the same session
    return [hero.name for hero in result.all()]


@app.post("/heroes", status_code=201, dependencies=[Depends(require_permission(HEROES_CREATE))])
async def create_hero(name: str, session: AsyncSession = Depends(get_db)) -> dict[str, str]:
    session.add(Hero(name=name))
    await session.commit()
    return {"name": name}


@app.post("/books", status_code=201, dependencies=[Depends(require_permission(BOOKS_CREATE))])
async def create_book(title: str, session: AsyncSession = Depends(get_db)) -> dict[str, str]:
    session.add(Book(title=title))
    await session.commit()
    return {"title": title}
