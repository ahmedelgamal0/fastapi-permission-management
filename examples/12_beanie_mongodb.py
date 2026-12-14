"""Permissions on MongoDB with Beanie: an Article document, a seeded admin, the management API.

Run:  uvicorn examples.12_beanie_mongodb:app --reload   (then open /docs)
Needs: pip install "fastapi-permission-management[beanie]"  and a MongoDB server.

Environment:
  MONGODB_URL           default mongodb://localhost:27017
  MONGODB_DB            default permissions_example
  MONGODB_TRANSACTIONS  set to 1 on a replica set: every request then runs in a transaction, so
                        the router's PUT and role rename/delete are atomic. Without it each
                        write is applied immediately (see docs/guide/beanie-mongodb.md).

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
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any

from beanie import Document, init_beanie
from fastapi import Depends, FastAPI, Header
from pymongo import AsyncMongoClient

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.beanie import (
    BeanieBackend,
    document_models,
    transaction_session,
)

ARTICLES = "Blog.Articles"
ARTICLES_CREATE = "Blog.Articles.Create"
TRANSACTIONS = os.environ.get("MONGODB_TRANSACTIONS") == "1"

client: Any = AsyncMongoClient(os.environ.get("MONGODB_URL", "mongodb://localhost:27017"))
database: Any = client[os.environ.get("MONGODB_DB", "permissions_example")]


class Article(Document):
    title: str

    class Settings:
        name = "articles"


class BlogPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Blog")
        articles = group.add_permission(ARTICLES, display_name="Articles")
        articles.add_child(ARTICLES_CREATE, display_name="Create articles")


async def current_principal(x_user: str | None = Header(default=None)) -> CurrentPrincipal | None:
    # Fake auth: trust the header. Never do this in a real app.
    return CurrentPrincipal(user_id=x_user) if x_user else None


def open_ctx() -> AbstractAsyncContextManager[Any]:
    """A transaction on a replica set, otherwise ``None`` (writes apply immediately)."""
    if TRANSACTIONS:
        return transaction_session(client)

    @asynccontextmanager
    async def no_session() -> AsyncIterator[None]:
        yield None

    return no_session()


async def get_ctx() -> AsyncIterator[Any]:
    async with open_ctx() as ctx:
        yield ctx


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Creates the collections' indexes (unique role names, grants, ...) if they are missing.
    await init_beanie(database=database, document_models=[Article, *document_models()])
    async with open_ctx() as ctx:
        await perms.create_seeder(ctx).seed()  # idempotent
        await perms.create_user_role_store(ctx).set_roles("admin", None, ["admin"])
        await perms.backend.commit(ctx)
    yield
    await client.close()


app = FastAPI(title="Beanie blog", lifespan=lifespan)
perms = setup_permissions(
    app,
    providers=[BlogPermissions()],
    principal_dependency=current_principal,
    backend=BeanieBackend(),
    session_dependency=get_ctx if TRANSACTIONS else None,
    role_source="store",
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/articles", dependencies=[Depends(require_permission(ARTICLES))])
async def list_articles() -> list[str]:
    return [a.title for a in await Article.find_all().sort("_id").to_list()]


@app.post("/articles", status_code=201, dependencies=[Depends(require_permission(ARTICLES_CREATE))])
async def create_article(title: str) -> dict[str, str]:
    await Article(title=title).insert()
    return {"title": title}
