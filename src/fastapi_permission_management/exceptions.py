"""Exceptions raised by the permission system."""

from __future__ import annotations


class PermissionManagementError(Exception):
    """Base class for all errors raised by this package."""


class PermissionNotDefinedError(PermissionManagementError):
    """A permission name was used that no definition provider defined."""

    def __init__(self, name: str) -> None:
        super().__init__(f"Permission {name!r} is not defined.")
        self.name = name


class DuplicatePermissionError(PermissionManagementError):
    """The same permission (or group) name was defined more than once."""

    def __init__(self, name: str, kind: str = "Permission") -> None:
        super().__init__(f"{kind} {name!r} is defined more than once.")
        self.name = name
