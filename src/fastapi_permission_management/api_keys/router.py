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
    create_api_key,
    resolve_store,
)
from fastapi_permission_management.api_keys.store import ApiKey
from fastapi_permission_management.dependencies import _session_placeholder, require_permission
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


def api_keys_router(*, store: ApiKeySource = None) -> APIRouter:
    """``POST/GET /api-keys`` and ``DELETE /api-keys/{id}`` (include with a prefix).

    Guarded by ``PermissionManagement.ApiKeys``, ``.Create`` and ``.Revoke``. Keys belong to
    the calling principal's tenant; other tenants' keys do not exist here. Whoever may create
    keys may pick any ``client_id`` and ``roles``, so treat that permission as privileged.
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
        key, full_key = await create_api_key(
            resolve_store(store, session),
            name=body.name,
            client_id=body.client_id,
            roles=body.roles,
            tenant_id=principal.tenant_id,
            owner_user_id=principal.user_id,
            expires_at=expires_at,
        )
        await module.backend.commit(session)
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
        key = await resolve_store(store, session).revoke(
            key_id, principal.tenant_id, datetime.now(timezone.utc)
        )
        if key is None:  # unknown id, or another tenant's key
            raise HTTPException(status.HTTP_404_NOT_FOUND, "API key not found.")
        await module.backend.commit(session)
        if module.cache is not None:
            await module.cache.invalidate(CLIENT_PROVIDER, key.client_id, key.tenant_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router
