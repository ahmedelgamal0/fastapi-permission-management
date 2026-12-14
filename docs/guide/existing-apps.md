# Existing apps

Keep your own auth and database session. Adapt your user to a `CurrentPrincipal` and hand over both dependencies:

```python
async def current_principal(user=Depends(get_current_user)) -> CurrentPrincipal:
    return CurrentPrincipal(user_id=str(user.id), roles=user.role_names, tenant_id=user.tenant_id)


perms = setup_permissions(
    app,
    providers=[BookStorePermissions()],
    principal_dependency=current_principal,
    session_dependency=get_db,
)
```

## `role_source`

`role_source` chooses where roles come from:

- `"principal"` (default): the principal's `roles`, for example a JWT claim.
- `"store"`: the package's `perm_user_roles` table.
- `"both"`: the union of the two.

See [`examples/03_existing_app_jwt.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/03_existing_app_jwt.py). Using fastapi-users? See [fastapi-users](fastapi-users.md).
