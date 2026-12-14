"""Mode A: plug an application's existing API key check into the permission system."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection
from typing import Any, TypeVar

from fastapi import Depends

from fastapi_permission_management.manager import PermissionManager
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.value_providers import CLIENT_PROVIDER

KeyT = TypeVar("KeyT")


def api_key_principal_from(
    dependency: Callable[..., Any],
    *,
    client_id: Callable[[Any], str | None],
    tenant_id: Callable[[Any], str | None] | None = None,
    roles: Callable[[Any], Collection[str]] | None = None,
) -> Callable[..., Awaitable[CurrentPrincipal | None]]:
    """Turn the app's own API key dependency into a client principal dependency.

    ``dependency`` is the existing key check, unchanged (keep its ``Security(...)`` so the
    scheme stays in OpenAPI). It returns the app's own key/client object, or ``None`` for
    anonymous (the package then answers 401). Exceptions it raises, such as its own 401 or
    403, pass through untouched. Nothing is stored by the package.

    - ``client_id(key)``: the stable id grants are stored under (provider ``C``). A falsy
      result is treated as anonymous.
    - ``tenant_id(key)``: optional tenant of the key (default: the host).
    - ``roles(key)``: optional role names, e.g. mapped from the key's existing scopes. They
      take effect with ``role_source="principal"`` or ``"both"``.
    """

    async def principal(key: Any = Depends(dependency)) -> CurrentPrincipal | None:
        if key is None:
            return None
        cid = client_id(key)
        if not cid:
            return None
        return CurrentPrincipal(
            client_id=str(cid),
            tenant_id=tenant_id(key) if tenant_id is not None else None,
            roles=tuple(roles(key)) if roles is not None else (),
        )

    return principal


async def grant_client_permissions(
    manager: PermissionManager,
    client_id: str,
    permissions: Collection[str],
    *,
    tenant_id: str | None = None,
) -> None:
    """Seed grants for one client (provider ``C``), e.g. to import existing key permissions.

    Idempotent. Unknown names raise ``PermissionNotDefinedError``. Commit the backend
    afterwards (``await module.backend.commit(session)``).
    """
    for name in permissions:
        await manager.grant(name, CLIENT_PROVIDER, client_id, tenant_id)
