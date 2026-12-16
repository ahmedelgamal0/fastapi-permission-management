"""Adds roles and permissions on top of fastapi-users (JWT login, SQLite), in a few lines.

Run:  export JWT_SECRET=change-me ADMIN_PASSWORD=change-me-too
      uvicorn examples.08_fastapi_users:app --reload
Needs: pip install "fastapi-permission-management[fastapi-users,sqlalchemy]" \
  "fastapi-users[sqlalchemy]" aiosqlite

fastapi-users handles register and login; this package decides what a user may do. Superusers
get the ``admin`` role (``superuser_role``), roles live in the permissions tables
(``role_source="both"``), and ``PermissionsUserManagerMixin`` gives new users every role flagged
``is_default`` (none is seeded here) and cleans up when a user is deleted. The seeded admin is
``admin@example.com`` with ``$ADMIN_PASSWORD``.

Try it:
  ALICE=$(curl -s -X POST localhost:8000/auth/register -H "Content-Type: application/json" \
    -d '{"email":"alice@example.com","password":"alice-pw-123"}' | jq -r .id)
  TOKEN=$(curl -s -d "username=alice@example.com&password=alice-pw-123" \
    localhost:8000/auth/jwt/login | jq -r .access_token)
  curl -i -H "Authorization: Bearer $TOKEN" localhost:8000/reports                     # 403
  ADMIN=$(curl -s -d "username=admin@example.com&password=$ADMIN_PASSWORD" \
    localhost:8000/auth/jwt/login | jq -r .access_token)
  curl -i -X PUT -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
    -d '{"roles":["reader"]}' localhost:8000/api/permission-management/users/$ALICE/roles  # 200
  curl -i -H "Authorization: Bearer $TOKEN" localhost:8000/reports                     # 200
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import Depends, FastAPI
from fastapi_users import BaseUserManager, FastAPIUsers, UUIDIDMixin, schemas
from fastapi_users.authentication import AuthenticationBackend, BearerTransport, JWTStrategy
from fastapi_users.db import SQLAlchemyBaseUserTableUUID, SQLAlchemyUserDatabase
from fastapi_users.exceptions import UserAlreadyExists
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    InMemoryPermissionCache,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.contrib.fastapi_users import (
    PermissionsUserManagerMixin,
    principal_dependency,
)
from fastapi_permission_management.stores import Role
from fastapi_permission_management.stores.sqlalchemy import create_all

SECRET = os.environ.get("JWT_SECRET")
if not SECRET:  # no default: a guessable secret would let anyone forge tokens
    raise RuntimeError("JWT_SECRET environment variable must be set.")

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)
cache = InMemoryPermissionCache(ttl=300)


# --- the app's existing fastapi-users setup (unchanged except the mixin) -------------------
class Base(DeclarativeBase):
    pass


class User(SQLAlchemyBaseUserTableUUID, Base):
    pass


class UserRead(schemas.BaseUser[uuid.UUID]):
    pass


class UserCreate(schemas.BaseUserCreate):
    pass


class UserManager(PermissionsUserManagerMixin, UUIDIDMixin, BaseUserManager[User, uuid.UUID]):
    reset_password_token_secret = SECRET
    verification_token_secret = SECRET
    permissions_cache = cache  # the same cache as setup_permissions below


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


async def get_user_db(session: AsyncSession = Depends(get_db)) -> AsyncIterator[object]:
    yield SQLAlchemyUserDatabase(session, User)


async def get_user_manager(user_db: SQLAlchemyUserDatabase = Depends(get_user_db)) -> UserManager:  # type: ignore[type-arg]
    return UserManager(user_db)


def get_strategy() -> JWTStrategy:  # type: ignore[type-arg]
    return JWTStrategy(secret=SECRET, lifetime_seconds=3600)


backend = AuthenticationBackend("jwt", BearerTransport("auth/jwt/login"), get_strategy)
users = FastAPIUsers[User, uuid.UUID](get_user_manager, [backend])


# --- permissions -------------------------------------------------------------------------
class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.Read")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    admin_password = os.environ.get("ADMIN_PASSWORD")
    if not admin_password:
        raise RuntimeError("ADMIN_PASSWORD environment variable must be set.")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await create_all(engine)
    async with sessions() as session:
        await perms.create_seeder(session).seed()  # admin role gets everything
        if await perms.create_role_store(session).get_by_name("reader", None) is None:
            await perms.create_role_store(session).add(Role(name="reader"))
            await perms.create_manager(session).grant("Reports.Read", "R", "reader")
        await session.commit()
        with suppress(UserAlreadyExists):
            await UserManager(SQLAlchemyUserDatabase(session, User)).create(
                UserCreate(email="admin@example.com", password=admin_password, is_superuser=True),
                safe=False,
            )
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(users.get_auth_router(backend), prefix="/auth/jwt")
app.include_router(users.get_register_router(UserRead, UserCreate), prefix="/auth")
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=principal_dependency(users, superuser_role="admin"),
    session_dependency=get_db,
    cache=cache,
    role_source="both",  # superuser_role comes from the principal, the rest from the DB
)
app.include_router(perms.router, prefix="/api/permission-management")


@app.get("/reports", dependencies=[Depends(require_permission("Reports.Read"))])
async def reports() -> list[str]:
    return ["Q1", "Q2"]
