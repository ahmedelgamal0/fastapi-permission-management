"""Exceptions raised by the permission system."""

from __future__ import annotations


class PermissionManagementError(Exception):
    """Base class for all errors raised by this package."""


class PermissionNotDefinedError(PermissionManagementError):
    """A permission name was used that no definition provider defined."""

    def __init__(self, name: str) -> None:
        super().__init__(f"Permission {name!r} is not defined.")
        self.name = name


class PermissionSideMismatchError(PermissionManagementError):
    """A permission was granted in a tenant context its multi-tenancy side does not allow."""

    def __init__(self, name: str, tenant_id: str | None) -> None:
        context = "the host" if tenant_id is None else f"tenant {tenant_id!r}"
        super().__init__(f"Permission {name!r} cannot be granted in {context}.")
        self.name = name
        self.tenant_id = tenant_id


class DuplicatePermissionError(PermissionManagementError):
    """The same permission (or group) name was defined more than once."""

    def __init__(self, name: str, kind: str = "Permission") -> None:
        super().__init__(f"{kind} {name!r} is defined more than once.")
        self.name = name


class RoutePermissionError(PermissionManagementError):
    """Routes reference permissions that are not defined (raised by the startup scan)."""

    def __init__(self, problems: list[tuple[str, str]]) -> None:
        """``problems`` is a list of ``(route description, undefined permission name)``."""
        lines = [f"  - {route} requires undefined permission {name!r}" for route, name in problems]
        super().__init__("Routes reference undefined permissions:\n" + "\n".join(lines))
        self.problems = problems
