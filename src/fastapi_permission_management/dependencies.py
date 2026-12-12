"""FastAPI dependencies that protect endpoints."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import Depends, HTTPException, Request, status

from fastapi_permission_management.checker import PermissionChecker
from fastapi_permission_management.principal import CurrentPrincipal

#: Attribute set on dependency callables so the startup scan can find the permissions.
PERMISSION_NAMES_ATTR = "__permission_names__"


async def _principal_placeholder() -> CurrentPrincipal | None:
    raise RuntimeError("setup_permissions() has not been called on this app.")


async def _session_placeholder() -> Any:
    raise RuntimeError("setup_permissions() has not been called on this app.")


async def get_permission_checker(
    request: Request, session: Any = Depends(_session_placeholder)
) -> PermissionChecker:
    """Dependency returning a checker bound to this request's database session."""
    module = getattr(request.app.state, "permissions", None)
    if module is None:
        raise RuntimeError("setup_permissions() has not been called on this app.")
    checker: PermissionChecker = module.create_checker(session)
    return checker


def _is_authenticated(principal: CurrentPrincipal | None) -> bool:
    return principal is not None and (
        principal.user_id is not None or principal.client_id is not None
    )


def require_permission(
    *names: str, require_all: bool = True
) -> Callable[..., Awaitable[CurrentPrincipal]]:
    """Dependency: 401 without an authenticated principal, 403 if the check fails.

    With ``require_all=False`` one granted permission is enough. Returns the principal.
    """
    if not names:
        raise ValueError("require_permission() needs at least one permission name.")

    async def dependency(
        principal: CurrentPrincipal | None = Depends(_principal_placeholder),
        checker: PermissionChecker = Depends(get_permission_checker),
    ) -> CurrentPrincipal:
        if principal is None or not _is_authenticated(principal):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated.")
        results = await checker.is_granted_many(principal, names)
        combine = all if require_all else any
        if not combine(results.values()):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission denied.")
        return principal

    setattr(dependency, PERMISSION_NAMES_ATTR, tuple(names))
    return dependency


def require_any_permission(*names: str) -> Callable[..., Awaitable[CurrentPrincipal]]:
    """Like :func:`require_permission` with ``require_all=False``."""
    return require_permission(*names, require_all=False)
