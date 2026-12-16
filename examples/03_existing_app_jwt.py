"""Shows drop-in permissions for an app that already authenticates with JWTs carrying roles.

Run:  JWT_SECRET=change-me uvicorn examples.03_existing_app_jwt:app --reload
Needs: pip install "fastapi-permission-management[sqlalchemy]" aiosqlite
Roles come from the token's ``roles`` claim (``role_source="principal"``).

.. warning::
   DEMO ONLY. The hand-rolled HS256 helpers below exist only so the example runs without an
   extra dependency. Do NOT copy them into a real app: use your existing authentication, or a
   maintained library such as PyJWT. ``JWT_SECRET`` must be set in the environment; the app
   refuses to start without it.

Try it (TOKEN is signed with roles ["admin"]; with roles ["viewer"] you would get 403):
  TOKEN=$(JWT_SECRET=change-me python -c "import importlib,time; \
m=importlib.import_module('examples.03_existing_app_jwt'); \
print(m.create_token({'sub':'u1','roles':['admin'],'exp':time.time()+600}))")
  curl -i localhost:8000/reports                                             # 401 no token
  curl -i -H "Authorization: Bearer bad.token.here" localhost:8000/reports   # 401 invalid
  curl -i -H "Authorization: Bearer $TOKEN" localhost:8000/reports           # 200
  curl -i -H "Authorization: Bearer $TOKEN" localhost:8000/reports/export    # 200
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.stores.sqlalchemy import create_all


def get_secret() -> str:
    """Read ``JWT_SECRET`` from the environment; there is deliberately no default."""
    secret = os.environ.get("JWT_SECRET")
    if not secret:
        raise RuntimeError("JWT_SECRET environment variable must be set.")
    return secret


# --- the app's existing auth (stand-in for PyJWT / your auth library) ---------------------
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def create_token(claims: dict[str, Any], secret: str | None = None) -> str:
    secret = secret or get_secret()
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


def decode_token(token: str, secret: str | None = None) -> dict[str, Any]:
    secret = secret or get_secret()
    try:
        head, body, sig = token.split(".")
        header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise ValueError("unsupported alg")
        expected = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64(expected), sig):
            raise ValueError("bad signature")
        claims: dict[str, Any] = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            raise ValueError("missing exp")
        if exp <= time.time():
            raise ValueError("expired")
    except (ValueError, AttributeError) as exc:
        raise HTTPException(401, "Invalid token.") from exc
    return claims


@dataclass
class User:
    id: str
    roles: list[str]
    tenant_id: str | None


async def get_current_user(authorization: str | None = Header(default=None)) -> User | None:
    if authorization is None or not authorization.startswith("Bearer "):
        return None
    claims = decode_token(authorization.removeprefix("Bearer "))
    return User(id=claims["sub"], roles=claims.get("roles", []), tenant_id=claims.get("tid"))


# --- the integration: permissions + one adapter dependency ------------------------------
class Perms:
    REPORTS = "Reports.View"
    REPORTS_EXPORT = "Reports.View.Export"


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        group = ctx.add_group("Reports")
        group.add_permission(Perms.REPORTS).add_child(Perms.REPORTS_EXPORT)


async def current_principal(
    user: User | None = Depends(get_current_user),
) -> CurrentPrincipal | None:
    if user is None:
        return None
    return CurrentPrincipal(user_id=user.id, roles=user.roles, tenant_id=user.tenant_id)


def create_app(database_url: str | None = None) -> FastAPI:
    get_secret()  # fail at startup, not on the first request
    url = database_url or os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./jwt_app.db")
    engine = create_async_engine(url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async def get_db() -> AsyncIterator[AsyncSession]:  # the app's own session dependency
        async with sessions() as session:
            yield session

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await create_all(engine)
        async with sessions() as session:
            await perms.create_seeder(session).seed()  # the "admin" role gets every permission
            await session.commit()
        yield
        await engine.dispose()

    app = FastAPI(lifespan=lifespan)
    perms = setup_permissions(
        app,
        providers=[ReportPermissions()],
        principal_dependency=current_principal,
        session_dependency=get_db,
        role_source="principal",
    )
    app.include_router(perms.router, prefix="/api/permission-management")

    @app.get("/reports", dependencies=[Depends(require_permission(Perms.REPORTS))])
    async def reports() -> dict[str, str]:
        return {"report": "ok"}

    @app.get("/reports/export", dependencies=[Depends(require_permission(Perms.REPORTS_EXPORT))])
    async def export() -> dict[str, str]:
        return {"export": "ok"}

    return app


app = create_app()
