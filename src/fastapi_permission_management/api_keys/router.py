"""Management endpoints for built-in API keys. Everything is scoped to the caller's tenant."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from fastapi_permission_management.api.permissions import PermissionManagementPermissionNames
from fastapi_permission_management.api_keys.builtin import (
    ApiKeySource,
    _usable,
    create_api_key,
    resolve_store,
)
from fastapi_permission_management.api_keys.store import ApiKey, ApiKeyStore
from fastapi_permission_management.dependencies import _session_placeholder, require_permission
from fastapi_permission_management.events import ApiKeyCreated, ApiKeyRevoked
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.value_providers import CLIENT_PROVIDER

if TYPE_CHECKING:
    from fastapi_permission_management.setup import PermissionsModule

_N = PermissionManagementPermissionNames
_REQUIRE_LIST = Depends(require_permission(_N.API_KEYS))
_REQUIRE_CREATE = Depends(require_permission(_N.API_KEYS_CREATE))
_REQUIRE_REVOKE = Depends(require_permission(_N.API_KEYS_REVOKE))


class ApiKeyCreateDto(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    client_id: str | None = Field(default=None, min_length=1, max_length=128)
    roles: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None


class ApiKeyDto(BaseModel):
    """A key as listed: never contains the secret or its hash."""

    id: str
    prefix: str
    name: str
    client_id: str
    tenant_id: str | None
    roles: list[str]
    owner_user_id: str | None
    created_at: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class ApiKeyCreatedDto(ApiKeyDto):
    """The creation response: ``key`` is the full key, shown only this once."""

    key: str


def _dto(key: ApiKey) -> ApiKeyDto:
    return ApiKeyDto(
        id=key.id,
        prefix=key.prefix,
        name=key.name,
        client_id=key.client_id,
        tenant_id=key.tenant_id,
        roles=key.roles,
        owner_user_id=key.owner_user_id,
        created_at=key.created_at,
        expires_at=key.expires_at,
        revoked_at=key.revoked_at,
        last_used_at=key.last_used_at,
    )


def _module(request: Request) -> PermissionsModule:
    module: PermissionsModule | None = getattr(request.app.state, "permissions", None)
    if module is None:
        raise RuntimeError("setup_permissions() has not been called on this app.")
    return module


async def _effective_roles(module: PermissionsModule, session: Any, principal: Any) -> set[str]:
    """The roles the principal holds, read the way the role provider reads them."""
    roles: list[str] = []
    if module.role_source in ("principal", "both"):
        roles.extend(principal.roles)
    if module.role_source in ("store", "both") and principal.user_id:
        roles.extend(
            await module.create_user_role_store(session).get_roles(
                principal.user_id, principal.tenant_id
            )
        )
    return set(roles)


async def _authorize_new_key(
    module: PermissionsModule,
    session: Any,
    principal: CurrentPrincipal,
    store: ApiKeyStore,
    body: ApiKeyCreateDto,
) -> None:
    """Refuse keys that would give the creator permissions they do not have.

    Roles must be the creator's own, unless they may update roles (then any existing role of
    the tenant). An explicit ``client_id`` that already has grants or belongs to another
    active key is refused, unless the creator may change grants.
    """
    checker = module.create_checker(session)
    can = await checker.is_granted_many(principal, [_N.ROLES_UPDATE, _N.GRANTS])
    tenant_id = principal.tenant_id

    wanted = list(dict.fromkeys(body.roles))
    foreign = [r for r in wanted if r not in await _effective_roles(module, session, principal)]
    if foreign:
        if not can[_N.ROLES_UPDATE]:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "Cannot give a key roles you do not hold: " + ", ".join(foreign) + ".",
            )
        # Roles may live only in tokens with role_source="principal": the store knows nothing
        # about them, so existence can only be checked when the store is a role source.
        if module.role_source in ("store", "both"):
            role_store = module.create_role_store(session)
            unknown = [r for r in foreign if await role_store.get_by_name(r, tenant_id) is None]
            if unknown:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY,
                    "Unknown roles: " + ", ".join(unknown) + ".",
                )

    if body.client_id is not None and not can[_N.GRANTS]:
        grants = await module.backend.grant_store(session).get_grants(
            CLIENT_PROVIDER, body.client_id, tenant_id
        )
        now = datetime.now(timezone.utc)
        in_use = any(
            k.client_id == body.client_id and _usable(k, now) for k in await store.list(tenant_id)
        )
        if grants or in_use:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"client_id {body.client_id!r} is already in use; omit it to get a fresh one.",
            )


def api_keys_router(*, store: ApiKeySource = None) -> APIRouter:
    """``POST/GET /api-keys`` and ``DELETE /api-keys/{id}`` (include with a prefix).

    Guarded by ``PermissionManagement.ApiKeys``, ``.Create`` and ``.Revoke``. Keys belong to
    the calling principal's tenant; other tenants' keys do not exist here. A new key's roles
    must be the creator's own (or any existing role with ``Roles.Update``) and a ``client_id``
    that already has grants or another active key is refused (409) unless the creator holds
    ``PermissionManagement.Grants``: creating a key cannot grant more than the creator has.
    """
    router = APIRouter()
    tags: list[str | Enum] = ["API keys"]

    @router.post(
        "/api-keys", response_model=ApiKeyCreatedDto, status_code=status.HTTP_201_CREATED, tags=tags
    )
    async def create_key(
        request: Request,
        body: ApiKeyCreateDto,
        principal: CurrentPrincipal = _REQUIRE_CREATE,
        session: Any = Depends(_session_placeholder),
    ) -> ApiKeyCreatedDto:
        expires_at = body.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= datetime.now(timezone.utc):
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "expires_at is past.")
        module = _module(request)
        key_store = resolve_store(store, session)
        await _authorize_new_key(module, session, principal, key_store, body)
        key, full_key = await create_api_key(
            key_store,
            name=body.name,
            client_id=body.client_id,
            roles=body.roles,
            tenant_id=principal.tenant_id,
            owner_user_id=principal.user_id,
            expires_at=expires_at,
        )
        await module.backend.commit(session)
        events = module.events.buffer(principal)
        events.record(
            ApiKeyCreated,
            tenant_id=key.tenant_id,
            key_id=key.id,
            prefix=key.prefix,
            client_id=key.client_id,
            name=key.name,
        )
        await events.flush()
        return ApiKeyCreatedDto(**_dto(key).model_dump(), key=full_key)

    @router.get("/api-keys", response_model=list[ApiKeyDto], tags=tags)
    async def list_keys(
        principal: CurrentPrincipal = _REQUIRE_LIST,
        session: Any = Depends(_session_placeholder),
    ) -> list[ApiKeyDto]:
        keys = await resolve_store(store, session).list(principal.tenant_id)
        return [_dto(k) for k in keys]

    @router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT, tags=tags)
    async def revoke_key(
        request: Request,
        key_id: str,
        principal: CurrentPrincipal = _REQUIRE_REVOKE,
        session: Any = Depends(_session_placeholder),
    ) -> Response:
        module = _module(request)
        key_store = resolve_store(store, session)
        # Revoking is idempotent; only the first revoke is a change worth an event.
        was_active = any(
            k.id == key_id and k.revoked_at is None
            for k in await key_store.list(principal.tenant_id)
        )
        key = await key_store.revoke(key_id, principal.tenant_id, datetime.now(timezone.utc))
        if key is None:  # unknown id, or another tenant's key
            raise HTTPException(status.HTTP_404_NOT_FOUND, "API key not found.")
        await module.backend.commit(session)
        if module.cache is not None:
            await module.cache.invalidate(CLIENT_PROVIDER, key.client_id, key.tenant_id)
        if was_active:
            events = module.events.buffer(principal)
            events.record(
                ApiKeyRevoked,
                tenant_id=key.tenant_id,
                key_id=key.id,
                prefix=key.prefix,
                client_id=key.client_id,
            )
            await events.flush()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router
