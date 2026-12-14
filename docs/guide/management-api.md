# Management API

`include_router(perms.router, prefix=...)` adds (each endpoint is protected by the built-in `PermissionManagement.*` permissions):

| Endpoint | Needs | |
|---|---|---|
| `GET /permissions?provider_name=R&provider_key=admin` | `PermissionManagement.Grants` | Permission tree with `is_granted` and `granted_providers`; 422 for an unknown provider |
| `PUT /permissions?provider_name=R&provider_key=admin` | `PermissionManagement.Grants` | Body `[{name, is_granted}]`, all or nothing |
| `GET /roles`, `POST /roles`, `PUT /roles/{id}`, `DELETE /roles/{id}` | `PermissionManagement.Roles[.Create/.Update/.Delete]` | Static roles cannot be renamed or deleted |
| `GET /users/{id}/roles`, `PUT /users/{id}/roles` | `Roles` / `Roles.Update` | Only when `role_source` is `"store"` or `"both"` |

Provider names are `U` (user), `R` (role) and `C` (client). The permission tree hides disabled and side-mismatched permissions together with their children. The management API only sees the calling principal's tenant.

> **Security:** `PUT /users/{id}/roles` only needs `PermissionManagement.Roles.Update`. Anyone holding it can assign any role, including `admin`, to anyone, themselves included. This matches ABP. Grant it only to admins.
