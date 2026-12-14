"""Permissions with Tortoise ORM: an Article model, a seeded admin, the management API.

Run:  uvicorn examples.10_tortoise:app --reload   (then open /docs)
Needs: pip install "fastapi-permission-management[tortoise]"  (SQLite needs no server)

Environment:
  DATABASE_URL  default sqlite://tortoise_example.sqlite3

Every request runs in one ``in_transaction()`` (``transaction_session``), so the router's PUT and
role rename/delete are all-or-nothing. See docs/guide/tortoise.md.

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
from tortoise import Tortoise, fields, models

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.tortoise import (
    MODELS_MODULE,
    TortoiseBackend,
    TortoiseSession,
    transaction_session,
)

ARTICLES = "Blog.Articles"
ARTICLES_CREATE = "Blog.Articles.Create"

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite://tortoise_example.sqlite3")


class Article(models.Model):
    id = fields.IntField(primary_key=True)
    title = fields.CharField(max_length=200)

    class Meta:
        table = "articles"


class BlogPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Blog")
        articles = group.add_permission(ARTICLES, display_name="Articles")
        articles.add_child(ARTICLES_CREATE, display_name="Create articles")


async def current_principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    # Fake auth: trust the header. Never do this in a real app.
    return CurrentPrincipal(user_id=x_user) if x_user else None


async def get_session() -> AsyncIterator[TortoiseSession]:
    async with transaction_session() as session:
        yield session


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Your models module plus the package's. In a real app use Aerich migrations instead of
    # generate_schemas (docs/guide/tortoise.md).
    await Tortoise.init(db_url=DATABASE_URL, modules={"models": [__name__, MODELS_MODULE]})
    await Tortoise.generate_schemas(safe=True)
    async with transaction_session() as session:
        await perms.create_seeder(session).seed()  # idempotent
        await perms.create_user_role_store(session).set_roles("admin", None, ["admin"])
        await perms.backend.commit(session)
    yield
    await Tortoise.close_connections()


app = FastAPI(title="Tortoise blog", lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BlogPermissions()],
    principal_dependency=current_principal,
    backend=TortoiseBackend(),
    session_dependency=get_session,
    role_source="store",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/articles", dependencies=[Depends(require_permission(ARTICLES))])
async def list_articles() -> list[str]:
    return [a.title for a in await Article.all().order_by("id")]


@app.post("/articles", status_code=201, dependencies=[Depends(require_permission(ARTICLES_CREATE))])
async def create_article(title: str) -> dict[str, str]:
    await Article.create(title=title)
    return {"title": title}
