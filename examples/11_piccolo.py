"""Permissions with Piccolo ORM: an Article table, a seeded admin, the management API.

Run:  uvicorn examples.11_piccolo:app --reload   (then open /docs)
Needs: pip install "fastapi-permission-management[piccolo]"  (SQLite needs no server)

Environment:
  DATABASE_PATH  default piccolo_example.sqlite

Every request runs in one ``engine.transaction()`` (``transaction_session``), so the router's PUT
and role rename/delete are all-or-nothing. See docs/guide/piccolo.md.

In a real app the engine lives in ``piccolo_conf.py``, the package's app is added to its
``APP_REGISTRY`` and ``piccolo migrations forwards all`` creates the tables. This example is a
single file, so it assigns the engine to the tables itself and creates them at startup.

Header auth is for demos only: ``X-User`` is the user id. The user ``admin`` is in the static
``admin`` role.

Try it:
  curl -i localhost:8000/articles                                              # 401
  curl -i -H "X-User: alice" localhost:8000/articles                           # 403 no grants
  curl -i -H "X-User: admin" -X POST "localhost:8000/articles?title=Hello"     # 201
  curl -i -H "X-User: admin" localhost:8000/articles                           # 200 [Hello]
  curl -i -H "X-User: admin" localhost:8000/api/permission-management/roles    # 200 role list
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header
from piccolo.columns import Serial, Varchar
from piccolo.engine.sqlite import SQLiteEngine
from piccolo.table import Table, create_db_tables

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.piccolo import (
    TABLES,
    PiccoloBackend,
    PiccoloSession,
    transaction_session,
)

ARTICLES = "Blog.Articles"
ARTICLES_CREATE = "Blog.Articles.Create"

DATABASE_PATH = os.environ.get("DATABASE_PATH", "piccolo_example.sqlite")


class Article(Table, tablename="articles"):
    id = Serial(primary_key=True)
    title = Varchar(length=200)


class BlogPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Blog")
        articles = group.add_permission(ARTICLES, display_name="Articles")
        articles.add_child(ARTICLES_CREATE, display_name="Create articles")


async def current_principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    # Fake auth: trust the header. Never do this in a real app.
    return CurrentPrincipal(user_id=x_user) if x_user else None


async def get_session() -> AsyncIterator[PiccoloSession]:
    async with transaction_session() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Real apps: the engine is in piccolo_conf.py and migrations create the tables.
    engine = SQLiteEngine(path=DATABASE_PATH)
    for table in (Article, *TABLES):
        table._meta.db = engine
    await create_db_tables(Article, *TABLES, if_not_exists=True)
    async with transaction_session() as session:
        await perms.create_seeder(session).seed()  # idempotent
        await perms.create_user_role_store(session).set_roles("admin", None, ["admin"])
        await perms.backend.commit(session)
    yield


app = FastAPI(title="Piccolo blog", lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BlogPermissions()],
    principal_dependency=current_principal,
    backend=PiccoloBackend(),
    session_dependency=get_session,
    role_source="store",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/articles", dependencies=[Depends(require_permission(ARTICLES))])
async def list_articles() -> list[str]:
    rows = await Article.select(Article.title).order_by(Article.id).run()
    return [r["title"] for r in rows]


@app.post("/articles", status_code=201, dependencies=[Depends(require_permission(ARTICLES_CREATE))])
async def create_article(title: str) -> dict[str, str]:
    await Article.insert(Article(title=title)).run()
    return {"title": title}
