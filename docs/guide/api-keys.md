# API keys

Give scripts, integrations and other services permissions. Both modes below produce a
**client principal** (`CurrentPrincipal(client_id=..., tenant_id=...)`) that the existing client
provider (`C`) checks. Grants are made the same way in both:

```http
PUT /permissions?provider_name=C&provider_key=<client_id>
```

so an app can switch modes, or run both during a migration, without touching its grants.

## Which mode do I need?

| Your situation | Mode | New tables | You write |
|---|---|---|---|
| The app already authenticates API keys (own table, own check) | **A: bring your own** | none | an adapter call (`api_key_principal_from`) |
| The app has no API keys yet | **B: built-in** | `perm_api_keys` | nothing: use `builtin_api_key_principal` and `api_keys_router` |
| Users (JWT, session, fastapi-users) and keys on the same routes | either, plus `first_principal` | as above | one line |

Out of scope: rate limiting, and user-delegated keys (a key acting as a user with a subset of
their permissions); both can be follow-ups.

## Mode A: bring your own API keys

Keep your key check and storage unchanged and adapt its result:

```python
from fastapi_permission_management import first_principal, setup_permissions
from fastapi_permission_management.api_keys import api_key_principal_from


# your existing dependency: returns your own key object, or None
async def verify_api_key(
    x_api_key: str | None = Security(APIKeyHeader(name="X-API-Key", auto_error=False)),
):
    return await my_keys.lookup(x_api_key)


principal = api_key_principal_from(
    verify_api_key,
    client_id=lambda key: key.client_name,  # required: the stable id grants are stored under
    tenant_id=lambda key: key.tenant_id,  # optional
    roles=lambda key: key.scopes,  # optional: map existing scopes or roles
)
setup_permissions(app, ..., principal_dependency=first_principal(user_principal, principal))
```

- `None` from your dependency means anonymous: the package answers **401**. An exception your
  dependency raises (its own 401 or 403) passes through unchanged.
- Nothing is stored by the package, so no migration and no `perm_api_keys` table.
- Use a **stable** `client_id`; grants follow it. Renaming it orphans the grants.

### Migrating existing scopes

- **As roles (recommended).** Return the key's scopes from `roles=`, set `role_source` to
  `"principal"` or `"both"`, and grant each role once (`provider_name=R`). Every key with the
  `integration` scope then gets what `integration` has.
- **As grants, once.** Import each key's permissions with the seeding helper, then commit:

```python
from fastapi_permission_management.api_keys import grant_client_permissions

await grant_client_permissions(perms.create_manager(session), "billing-bot", ["Reports.View"])
await session.commit()
```

See [`examples/13_existing_api_keys.py`](../../examples/13_existing_api_keys.py).

## Mode B: built-in API keys

```python
from fastapi_permission_management.api_keys import api_keys_router, builtin_api_key_principal
from fastapi_permission_management.api_keys.sqlalchemy import create_api_keys_table

setup_permissions(
    app, ..., principal_dependency=first_principal(user_principal, builtin_api_key_principal())
)
app.include_router(api_keys_router(), prefix="/api/permission-management")
await create_api_keys_table(engine)  # or merge_api_keys_metadata(Base.metadata) for Alembic
```

- **Format.** `fpm_<prefix>_<secret>`. The 8-character prefix is public and indexed for lookup;
  the secret is `secrets.token_urlsafe(32)`. Only the **SHA-256 hash** of the secret is stored
  (it is high-entropy, so a slow hash adds nothing) and it is compared with
  `hmac.compare_digest`. The full key is returned **once**, when it is created.
- **Table `perm_api_keys`:** `id`, `prefix` (unique), `hash`, `name`, `client_id`, `tenant_id`,
  `roles`, `owner_user_id` (informational), `created_at`, `expires_at`, `revoked_at`,
  `last_used_at` (written at most once a minute). It has its own `MetaData`, so it only exists
  if you create it.
- **Reading the key.** `builtin_api_key_principal(header="X-API-Key")`, or
  `builtin_api_key_principal(scheme="Bearer")` for `Authorization: Bearer fpm_...`. A missing,
  malformed, unknown, wrong-secret, expired or revoked key all give `None`, hence the **same
  401 response**. A valid key without a grant gets 403.
- **Storage.** Keys go through the `ApiKeyStore` protocol. `InMemoryApiKeyStore` and the
  SQLAlchemy store ship; pass `store=` (a store or a factory `ctx -> store`) to the principal and
  the router to use another one. Unlike grants, the key store is not part of `StorageBackend`
  yet, so the Beanie, Tortoise and Piccolo backends need their own `ApiKeyStore`.

### Management endpoints

`api_keys_router()` is tenant-scoped: a caller only ever sees and revokes keys of their own
tenant (another tenant's key id is a 404).

| Endpoint | Permission | |
|---|---|---|
| `POST /api-keys` `{name, client_id?, roles?, expires_at?}` | `PermissionManagement.ApiKeys.Create` | returns the full `key` once |
| `GET /api-keys` | `PermissionManagement.ApiKeys` | lists keys without secrets or hashes |
| `DELETE /api-keys/{id}` | `PermissionManagement.ApiKeys.Revoke` | revokes now and invalidates the client's cache |

`client_id` defaults to `apikey-<prefix>` (grants per key). Give several keys the same
`client_id` to share grants. Whoever may **create** keys can choose any `client_id` and `roles`,
so treat `ApiKeys.Create` as a privileged permission.

See [`examples/14_api_keys.py`](../../examples/14_api_keys.py): create, grant, call, revoke.

## Roles for clients

A key's principal may carry `roles` (for example `["integration"]`): from `roles=` in mode A, or
from the key's `roles` in mode B. They work with `role_source="principal"` and `"both"`; with
`"store"` they are ignored. Grant the role once and give many keys that role instead of granting
each key.

## Users and keys on the same app: `first_principal`

```python
principal_dependency = first_principal(user_principal, api_key_principal)
```

returns the first non-`None` principal, so the same route accepts a user **or** a key. Every
dependency keeps its OpenAPI security scheme; each route lists them as alternatives. FastAPI
resolves all dependencies on each request, so each one must return `None` when its credential is
absent (`auto_error=False`) rather than raising, or the later ones are never tried.

## Operations

- **Rotation.** Create the new key, switch the caller over, then revoke the old one.
- **Never log keys.** Not the header, not the response of `POST /api-keys`. Log the prefix.
- **Keys are bearer secrets.** Anyone holding one can use it: serve the API over HTTPS only.
- Revoking and expiry take effect on the next request, even with the cache enabled: the key is
  looked up on every request and only the grants are cached.
