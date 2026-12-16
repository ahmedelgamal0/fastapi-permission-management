# Coming from ABP

| ABP | This package |
|---|---|
| `PermissionDefinitionProvider` | `PermissionDefinitionProvider` subclass with `define(ctx)` |
| `PermissionGroupDefinition` / `PermissionDefinition` (children, `MultiTenancySides`, `IsEnabled`) | `PermissionGroup` / `PermissionDefinition` with `add_child()`, `multi_tenancy_side`, `is_enabled` |
| `IPermissionDefinitionManager` | `PermissionDefinitionManager` |
| `PermissionGrant` (Name, ProviderName, ProviderKey, TenantId) | `PermissionGrant` / `perm_grants` table |
| `Role`/`User`/`ClientPermissionValueProvider` | Same-named value providers in a chain |
| `IPermissionChecker.IsGrantedAsync` | `PermissionChecker.is_granted()` / `is_granted_many()` |
| `[Authorize("X")]` | `Depends(require_permission("X"))` / `@permission_required("X")` |
| `IPermissionManager` | `PermissionManager` (`get_all`, `set`, `grant`, `revoke`) |
| `IdentityRole` (IsStatic, IsDefault, IsPublic) | `Role` / `perm_roles` with `is_static`, `is_default`, `is_public` |
| `ICurrentUser` / `ICurrentTenant` | `CurrentPrincipal`, returned by your own dependency |
| Permission cache | `InMemoryPermissionCache`, `RedisPermissionCache` |
| `PermissionManagementAppService` | The router from `perms.router` |
| Data seed contributor | `PermissionDataSeeder` |

For the full design and where this package intentionally differs, read the
[architecture document](ARCHITECTURE.md).
