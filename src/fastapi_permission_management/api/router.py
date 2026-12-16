"""The management router: permission grants, roles and user roles.

Everything is scoped to the calling principal's tenant (``None`` is the host).
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from fastapi_permission_management.api.permissions import PermissionManagementPermissionNames
from fastapi_permission_management.api.schemas import (
    GrantedPermissionsDto,
    GrantedProviderDto,
    PermissionGrantInfoDto,
    PermissionGroupDto,
    PermissionListResultDto,
    PermissionUpdateDto,
    RoleCreateDto,
    RoleDto,
    RoleUpdateDto,
    UserRolesDto,
)
from fastapi_permission_management.checker import _side_matches
from fastapi_permission_management.dependencies import (
    _is_authenticated,
    _principal_placeholder,
    _session_placeholder,
    require_permission,
)
from fastapi_permission_management.events import (
    EventBuffer,
    RoleCreated,
    RoleDeleted,
    RoleUpdated,
    UserRolesChanged,
)
from fastapi_permission_management.exceptions import (
    PermissionNotDefinedError,
    PermissionSideMismatchError,
)
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.stores.base import Role
from fastapi_permission_management.value_providers import ROLE_PROVIDER, RoleSource

if TYPE_CHECKING:
    from fastapi_permission_management.setup import PermissionsModule

_N = PermissionManagementPermissionNames
_REQUIRE_GRANTS = Depends(require_permission(_N.GRANTS))
_REQUIRE_ROLES = Depends(require_permission(_N.ROLES))
_REQUIRE_ROLES_CREATE = Depends(require_permission(_N.ROLES_CREATE))
_REQUIRE_ROLES_UPDATE = Depends(require_permission(_N.ROLES_UPDATE))
_REQUIRE_ROLES_DELETE = Depends(require_permission(_N.ROLES_DELETE))
_NO_STORE = {"Cache-Control": "private, no-store"}


def _module(request: Request) -> PermissionsModule:
    module: PermissionsModule | None = getattr(request.app.state, "permissions", None)
    if module is None:
        raise RuntimeError("setup_permissions() has not been called on this app.")
    return module


def _role_dto(role: Role) -> RoleDto:
    return RoleDto(
        id=role.id,
        name=role.name,
        is_static=role.is_static,
        is_default=role.is_default,
        is_public=role.is_public,
    )


async def _commit(
    session: Any,
    module: PermissionsModule,
    keys: set[tuple[str, str]],
    tenant_id: str | None,
    events: EventBuffer | None = None,
) -> None:
    """Commit, then invalidate again so a read between write and commit cannot stick.

    The recorded events are delivered last, only once the commit succeeded.
    """
    await module.backend.commit(session)
    if module.cache is not None:
        for provider_name, provider_key in keys:
            await module.cache.invalidate(provider_name, provider_key, tenant_id)
    if events is not None:
        await events.flush()


async def _rollback(
    session: Any,
    module: PermissionsModule,
    keys: set[tuple[str, str]],
    tenant_id: str | None,
) -> None:
    """Roll back and drop any cache entries filled from the uncommitted state."""
    await module.backend.rollback(session)
    if module.cache is not None:
        for provider_name, provider_key in keys:
            await module.cache.invalidate(provider_name, provider_key, tenant_id)


async def _get_tenant_role(
    session: Any, module: PermissionsModule, role_id: str, tenant_id: str | None
) -> Role:
    role = await module.create_role_store(session).get(role_id)
    if role is None or role.tenant_id != tenant_id:  # other tenants' roles do not exist here
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Role not found.")
    return role


def get_permissions_router(role_source: RoleSource = "principal") -> APIRouter:
    """Build the management router; include it with ``app.include_router``.

    ``/users/{user_id}/roles`` is only registered when ``role_source`` includes the store.
    ``PermissionsModule.router`` passes the module's own role source.
    """
    router = APIRouter()
    perm_tag: list[str | Enum] = ["Permissions"]
    role_tag: list[str | Enum] = ["Roles"]
    user_tag: list[str | Enum] = ["User roles"]

    @router.get("/permissions", response_model=PermissionListResultDto, tags=perm_tag)
    async def get_permissions(
        request: Request,
        provider_name: str = Query(min_length=1),
        provider_key: str = Query(min_length=1),
        principal: CurrentPrincipal = _REQUIRE_GRANTS,
        session: Any = Depends(_session_placeholder),
    ) -> PermissionListResultDto:
        module = _module(request)
        allowed = [p.name for p in module.create_providers(session)]
        if provider_name not in allowed:
            raise HTTPException(422, f"Unknown provider '{provider_name}'. Allowed: {allowed}.")
        tenant_id = principal.tenant_id
        infos = {
            i.name: i
            for i in await module.create_manager(session).get_all(
                provider_name, provider_key, tenant_id
            )
        }
        groups: list[PermissionGroupDto] = []
        for group in module.definitions.get_groups():
            dto = PermissionGroupDto(name=group.name, display_name=group.display_name)
            stack = list(reversed(group.permissions))
            while stack:  # depth first: parents before their children
                d = stack.pop()
                if not d.is_enabled or not _side_matches(d, tenant_id):
                    continue  # skip the whole subtree: children are not grantable under it
                stack.extend(reversed(d.children))
                info = infos[d.name]
                dto.permissions.append(
                    PermissionGrantInfoDto(
                        name=info.name,
                        display_name=info.display_name,
                        parent_name=info.parent_name,
                        is_granted=info.is_granted,
                        allowed_providers=allowed,
                        granted_providers=[
                            GrantedProviderDto(
                                provider_name=p.provider_name, provider_key=p.provider_key
                            )
                            for p in info.granted_providers
                        ],
                    )
                )
            groups.append(dto)
        return PermissionListResultDto(
            provider_name=provider_name, provider_key=provider_key, groups=groups
        )

    @router.get(
        "/permissions/me",
        response_model=GrantedPermissionsDto | dict[str, bool],
        tags=perm_tag,
    )
    async def get_my_permissions(
        request: Request,
        response: Response,
        names: list[str] | None = Query(default=None),  # noqa: B008
        principal: CurrentPrincipal | None = Depends(_principal_placeholder),
        session: Any = Depends(_session_placeholder),
    ) -> GrantedPermissionsDto | dict[str, bool]:
        """The calling principal's granted permissions; needs only authentication."""
        if principal is None or not _is_authenticated(principal):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, "Not authenticated.", headers=_NO_STORE
            )
        response.headers.update(_NO_STORE)
        module = _module(request)
        checker = module.create_checker(session)
        if names is None:
            return GrantedPermissionsDto(granted=sorted(await checker.get_granted_names(principal)))
        try:
            return await checker.is_granted_many(principal, names)
        except PermissionNotDefinedError as exc:
            raise HTTPException(422, str(exc), headers=_NO_STORE) from exc

    @router.put("/permissions", status_code=status.HTTP_204_NO_CONTENT, tags=perm_tag)
    async def update_permissions(
        request: Request,
        updates: list[PermissionUpdateDto],
        provider_name: str = Query(min_length=1),
        provider_key: str = Query(min_length=1),
        principal: CurrentPrincipal = _REQUIRE_GRANTS,
        session: Any = Depends(_session_placeholder),
    ) -> Response:
        module = _module(request)
        events = module.events.buffer(principal)
        manager = module.create_manager(session, events=events)
        allowed = [p.name for p in module.create_providers(session)]
        if provider_name not in allowed:
            raise HTTPException(422, f"Unknown provider '{provider_name}'. Allowed: {allowed}.")
        try:
            # Validate everything first so a bad entry never leaves a partial write behind.
            for u in updates:
                definition = module.definitions.get(u.name)
                if u.is_granted and not _side_matches(definition, principal.tenant_id):
                    raise PermissionSideMismatchError(u.name, principal.tenant_id)
            for u in updates:
                await manager.set(
                    u.name, provider_name, provider_key, u.is_granted, principal.tenant_id
                )
        except (PermissionNotDefinedError, PermissionSideMismatchError) as exc:
            await module.backend.rollback(session)  # all or nothing
            if module.cache is not None:
                await module.cache.invalidate(provider_name, provider_key, principal.tenant_id)
            raise HTTPException(422, str(exc)) from exc
        await _commit(session, module, {(provider_name, provider_key)}, principal.tenant_id, events)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.get("/roles", response_model=list[RoleDto], tags=role_tag)
    async def list_roles(
        request: Request,
        principal: CurrentPrincipal = _REQUIRE_ROLES,
        session: Any = Depends(_session_placeholder),
    ) -> list[RoleDto]:
        roles = await _module(request).create_role_store(session).list(principal.tenant_id)
        return [_role_dto(r) for r in roles]

    @router.post(
        "/roles", response_model=RoleDto, status_code=status.HTTP_201_CREATED, tags=role_tag
    )
    async def create_role(
        request: Request,
        body: RoleCreateDto,
        principal: CurrentPrincipal = _REQUIRE_ROLES_CREATE,
        session: Any = Depends(_session_placeholder),
    ) -> RoleDto:
        module = _module(request)
        store = module.create_role_store(session)
        role = Role(
            name=body.name,
            tenant_id=principal.tenant_id,
            is_default=body.is_default,
            is_public=body.is_public,
        )
        try:
            created = await store.add(role)
        except ValueError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        events = module.events.buffer(principal)
        events.record(
            RoleCreated,
            tenant_id=principal.tenant_id,
            role_id=created.id,
            name=created.name,
            is_default=created.is_default,
            is_public=created.is_public,
        )
        await _commit(session, module, set(), principal.tenant_id, events)
        return _role_dto(created)

    @router.put("/roles/{role_id}", response_model=RoleDto, tags=role_tag)
    async def update_role(
        request: Request,
        role_id: str,
        body: RoleUpdateDto,
        principal: CurrentPrincipal = _REQUIRE_ROLES_UPDATE,
        session: Any = Depends(_session_placeholder),
    ) -> RoleDto:
        module = _module(request)
        tenant_id = principal.tenant_id
        role = await _get_tenant_role(session, module, role_id, tenant_id)
        old_name, old_default, old_public = role.name, role.is_default, role.is_public
        events = module.events.buffer(principal)
        if role.is_static and body.name != old_name:
            raise HTTPException(status.HTTP_409_CONFLICT, "Static roles cannot be renamed.")
        role.name, role.is_default, role.is_public = body.name, body.is_default, body.is_public
        keys: set[tuple[str, str]] = set()
        role_store = module.create_role_store(session)
        try:
            if body.name != old_name:
                clash = await role_store.get_by_name(body.name, tenant_id)
                if clash is not None and clash.id != role.id:
                    raise HTTPException(
                        status.HTTP_409_CONFLICT, f"Role {body.name!r} already exists."
                    )
                # Grants and assignments are keyed by name: move both first and rename the role
                # last. Without transactions a failure midway can leave grants and members under
                # the new name while only the old role exists. That grants nothing (the role
                # provider ignores store-assigned names without a role) and re-running the
                # rename repairs it.
                keys = {(ROLE_PROVIDER, old_name), (ROLE_PROVIDER, body.name)}
                manager = module.create_manager(session, events=events)
                for info in await manager.get_all(ROLE_PROVIDER, old_name, tenant_id):
                    if info.is_granted:  # revoke before grant: a failure loses access, never adds
                        await manager.revoke(info.name, ROLE_PROVIDER, old_name, tenant_id)
                        await manager.grant(info.name, ROLE_PROVIDER, body.name, tenant_id)
                await module.create_user_role_store(session).rename_role(
                    old_name, body.name, tenant_id
                )
            try:
                updated = await role_store.update(role)
            except ValueError as exc:
                raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        except BaseException:
            await _rollback(session, module, keys, tenant_id)  # no half-moved state
            raise
        if (updated.name, updated.is_default, updated.is_public) != (
            old_name,
            old_default,
            old_public,
        ):
            # First in the buffer (it is empty before the move), ahead of the moved grants'
            # events, so a rename is audited as the role.
            events.record_at(
                0,
                RoleUpdated,
                tenant_id=tenant_id,
                role_id=updated.id,
                old_name=old_name,
                new_name=updated.name,
                old_is_default=old_default,
                new_is_default=updated.is_default,
                old_is_public=old_public,
                new_is_public=updated.is_public,
            )
        await _commit(session, module, keys, tenant_id, events)
        return _role_dto(updated)

    @router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT, tags=role_tag)
    async def delete_role(
        request: Request,
        role_id: str,
        principal: CurrentPrincipal = _REQUIRE_ROLES_DELETE,
        session: Any = Depends(_session_placeholder),
    ) -> Response:
        module = _module(request)
        tenant_id = principal.tenant_id
        role = await _get_tenant_role(session, module, role_id, tenant_id)
        if role.is_static:
            raise HTTPException(status.HTTP_409_CONFLICT, "Static roles cannot be deleted.")
        keys = {(ROLE_PROVIDER, role.name)}
        events = module.events.buffer(principal)
        try:
            # Grants and members go first, the role last: on a backend without transactions a
            # failure midway then cannot leave users pointing at a deleted role. Dropping them
            # also means a role later created with the same name starts empty.
            manager = module.create_manager(session, events=events)
            for info in await manager.get_all(ROLE_PROVIDER, role.name, tenant_id):
                if info.is_granted:
                    await manager.revoke(info.name, ROLE_PROVIDER, role.name, tenant_id)
            await module.create_user_role_store(session).remove_role_from_all_users(
                role.name, tenant_id
            )
            if await module.create_role_store(session).delete(role.id):
                events.record(RoleDeleted, tenant_id=tenant_id, role_id=role.id, name=role.name)
        except BaseException:
            await _rollback(session, module, keys, tenant_id)
            raise
        await _commit(session, module, keys, tenant_id, events)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    if role_source in ("store", "both"):

        @router.get("/users/{user_id}/roles", response_model=UserRolesDto, tags=user_tag)
        async def get_user_roles(
            request: Request,
            user_id: str,
            principal: CurrentPrincipal = _REQUIRE_ROLES,
            session: Any = Depends(_session_placeholder),
        ) -> UserRolesDto:
            store = _module(request).create_user_role_store(session)
            return UserRolesDto(roles=await store.get_roles(user_id, principal.tenant_id))

        @router.put("/users/{user_id}/roles", response_model=UserRolesDto, tags=user_tag)
        async def set_user_roles(
            request: Request,
            user_id: str,
            body: UserRolesDto,
            principal: CurrentPrincipal = _REQUIRE_ROLES_UPDATE,
            session: Any = Depends(_session_placeholder),
        ) -> UserRolesDto:
            module = _module(request)
            roles = await module.create_role_store(session).list(principal.tenant_id)
            unknown = sorted(set(body.roles) - {r.name for r in roles})
            if unknown:
                raise HTTPException(422, f"Unknown roles: {', '.join(unknown)}.")
            store = module.create_user_role_store(session)
            before = await store.get_roles(user_id, principal.tenant_id)
            await store.set_roles(user_id, principal.tenant_id, body.roles)
            after = set(body.roles)
            added = tuple(sorted(after - set(before)))
            removed = tuple(sorted(set(before) - after))
            events = module.events.buffer(principal)
            if added or removed:
                events.record(
                    UserRolesChanged,
                    tenant_id=principal.tenant_id,
                    user_id=user_id,
                    added=added,
                    removed=removed,
                )
            await _commit(session, module, set(), principal.tenant_id, events)
            return UserRolesDto(roles=await store.get_roles(user_id, principal.tenant_id))

    return router
