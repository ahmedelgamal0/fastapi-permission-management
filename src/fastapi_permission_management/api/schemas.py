"""DTOs of the management API, shaped like ABP's ``GetPermissionListResultDto``."""

from __future__ import annotations

from pydantic import BaseModel, Field


class GrantedProviderDto(BaseModel):
    provider_name: str
    provider_key: str


class PermissionGrantInfoDto(BaseModel):
    name: str
    display_name: str | None = None
    parent_name: str | None = None
    is_granted: bool
    allowed_providers: list[str] = Field(default_factory=list)
    granted_providers: list[GrantedProviderDto] = Field(default_factory=list)


class PermissionGroupDto(BaseModel):
    name: str
    display_name: str | None = None
    permissions: list[PermissionGrantInfoDto] = Field(default_factory=list)


class PermissionListResultDto(BaseModel):
    provider_name: str
    provider_key: str
    groups: list[PermissionGroupDto] = Field(default_factory=list)


class GrantedPermissionsDto(BaseModel):
    granted: list[str] = Field(default_factory=list)


class PermissionUpdateDto(BaseModel):
    name: str
    is_granted: bool


class RoleDto(BaseModel):
    id: str
    name: str
    is_static: bool
    is_default: bool
    is_public: bool


class RoleCreateDto(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    is_default: bool = False
    is_public: bool = False


class RoleUpdateDto(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    is_default: bool = False
    is_public: bool = False


class UserRolesDto(BaseModel):
    roles: list[str] = Field(default_factory=list)
