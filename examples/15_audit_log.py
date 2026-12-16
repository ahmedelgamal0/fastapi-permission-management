"""Audit log: permission changes show up in auditlog-fastapi's log (needs Python 3.11+).

``AuditMiddleware`` records every request; the permission event handler enriches the entry of a
request that changed permissions with ``action="permission.granted"``, the resource and the
event fields. Install with ``pip install "fastapi-permission-management[auditlog-fastapi]"``.

Run:  uvicorn examples.15_audit_log:app --reload

Try it (the X-User / X-Roles headers are demo stand-ins for real auth):
  A=localhost:8000/api/permission-management; J="content-type: application/json"
  # 403: bob has no permission yet (denied requests are audited too, but without an action)
  curl -i localhost:8000/reports -H "X-User: bob" -H "X-Roles: viewer"
  # 204: grant a permission to the role "editor"
  curl -i -X PUT "$A/permissions?provider_name=R&provider_key=editor" \\
       -H "X-User: alice" -H "X-Roles: admin" -H "$J" \\
       -d '[{"name":"Reports.View","is_granted":true}]'
  # 200: the audit entry has action "permission.granted", resource permission/Reports.View
  # and extra.permission_events, a list with one dict per change (provider, tenant, actor).
  # A request with several grants keeps all of them in that list; mixed events (a role
  # rename) get action "permission.changed".
  curl -s "localhost:8000/audit-logs?action=permission.granted"
  curl -s "localhost:8000/audit-logs?action=permission.changed"
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from auditlog_fastapi import (
    AuditConfig,
    AuditMiddleware,
    add_audit_log_routes,
    create_audit_lifespan,
)
from fastapi import Depends, FastAPI, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from fastapi_permission_management import (
    CurrentPrincipal,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    require_permission,
    setup_permissions,
)
from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler
from fastapi_permission_management.stores.sqlalchemy import create_all

engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool)  # in memory
sessions = async_sessionmaker(engine, expire_on_commit=False)

audit_lifespan = create_audit_lifespan(
    AuditConfig(
        orm="sqlalchemy",
        dsn=os.environ.get("AUDIT_DSN", "sqlite+aiosqlite:///audit_example.db"),
    )
)


class ReportPermissions(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def current_principal(
    x_user: str | None = Header(default=None), x_roles: str | None = Header(default=None)
) -> CurrentPrincipal | None:
    if x_user is None:  # fake auth: trust the headers. Never do this in a real app.
        return None
    roles = [r.strip() for r in (x_roles or "").split(",") if r.strip()]
    return CurrentPrincipal(user_id=x_user, roles=roles)


async def audit_user(request: Request) -> dict[str, Any]:
    return {"user_id": request.headers.get("x-user")}


async def get_db() -> AsyncIterator[AsyncSession]:
    async with sessions() as session:
        yield session


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await create_all(engine)
    async with audit_lifespan(app):
        async with sessions() as session:
            # Seeding emits events too, but outside a request there is no audit entry: no-op.
            await perms.create_seeder(session).seed()
            await session.commit()
        yield


app = FastAPI(lifespan=lifespan)
app.add_middleware(AuditMiddleware, get_user=audit_user)
perms = setup_permissions(
    app,
    providers=[ReportPermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
    event_handlers=[auditlog_event_handler()],
)
app.include_router(perms.router, prefix="/api/permission-management")
add_audit_log_routes(app)


@app.get("/reports", dependencies=[Depends(require_permission("Reports.View"))])
async def reports() -> dict[str, str]:
    return {"report": "ok"}
