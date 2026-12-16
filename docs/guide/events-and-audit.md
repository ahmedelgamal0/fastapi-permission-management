# Events and audit log

Every change made through the package emits a typed event **after it has committed**: grants, roles, user roles and API keys. Use them to write an audit trail, call a webhook, or refresh another system. The core has no extra dependency; an optional adapter feeds [auditlog-fastapi](https://pypi.org/project/auditlog-fastapi/).

## The events

All events are frozen dataclasses with the common fields `tenant_id` (`None` is the host), `actor` (the `CurrentPrincipal` that made the change, or `None` for system work such as the seeder) and `occurred_at` (UTC).

| Event | Extra fields | Emitted when |
|---|---|---|
| `PermissionGranted` / `PermissionRevoked` | `name`, `provider_name`, `provider_key` | a grant row was really added or removed |
| `RoleCreated` | `role_id`, `name`, `is_static`, `is_default`, `is_public` | a role was created (also by the seeder) |
| `RoleUpdated` | `role_id`, `old_name`/`new_name`, `old_is_default`/`new_is_default`, `old_is_public`/`new_is_public` | name or flags changed |
| `RoleDeleted` | `role_id`, `name` | a role was deleted |
| `UserRolesChanged` | `user_id`, `added`, `removed` | a user's stored roles changed |
| `ApiKeyCreated` | `key_id`, `prefix`, `client_id`, `name` | a built-in API key was created |
| `ApiKeyRevoked` | `key_id`, `prefix`, `client_id` | an active key was revoked |

API key events never contain the secret or its hash, only the id and the public prefix.

**Do not double count role changes.** Renaming a role emits `RoleUpdated` **and**, for each grant moved to the new name, a `PermissionRevoked` (old name) plus a `PermissionGranted` (new name). Deleting a role emits `RoleDeleted` and a `PermissionRevoked` per grant of the role. `RoleDeleted` also implies that every user holding the role lost it: no `UserRolesChanged` is emitted per affected user, so treat `RoleDeleted` as "all members lost this role". Count the role events for role changes and the permission events only for changes to what is granted. The fastapi-users mixin emits `UserRolesChanged` when it assigns default roles and `UserRolesChanged` plus `PermissionRevoked` when a deleted user's assignments and direct grants are cleaned up.

## Writing a handler

A handler is `async def handler(event) -> None`; a plain function works too. Register handlers in `setup_permissions`:

```python
import logging

from fastapi_permission_management import PermissionEvent, PermissionGranted, setup_permissions

log = logging.getLogger("audit")


async def to_log_and_webhook(event: PermissionEvent) -> None:
    log.info("permission event %s", event.to_dict())  # JSON-friendly; the actor is reduced to ids
    if isinstance(event, PermissionGranted):
        await http.post(WEBHOOK_URL, json=event.to_dict())


perms = setup_permissions(app, ..., event_handlers=[to_log_and_webhook])
```

More handlers can be added later with `perms.events.add_handler(handler)`.

### Delivery guarantees

- **Only after a successful commit.** Each request collects its events and delivers them after `backend.commit()`. On a rollback, a `403`, a `422`, a `409` or any other error nothing is emitted. A request that changes nothing (granting something already granted, revoking something not granted, a role update without changes, revoking an already revoked key) emits nothing.
- **`added`/`removed` of `UserRolesChanged` from `PUT /users/{id}/roles` is computed from a read followed by a write, without a lock.** Two concurrent updates of the same user can report overlapping `added`/`removed` lists; the stored roles are always those of the last write.
- **A failing handler never breaks the request.** The exception is logged (logger `fastapi_permission_management.events`) and swallowed: the response and the stored data stay as they are, and the next handler still runs.
- **Delivery is at most once.** The change is committed first, then the handlers run. If a handler fails, or the process dies in between, the event is not retried. If you need guaranteed delivery, write to an outbox table in the same transaction yourself instead of relying on events.
- Handlers run inside the request, so keep them quick (or hand the work to a background task).

### Using the manager or seeder yourself

`PermissionManager` and `PermissionDataSeeder` emit only when you give them an event buffer, because only you know when your unit of work commits:

```python
async with sessions() as session:
    events = perms.events.buffer(actor=principal)  # actor may be None
    await perms.create_manager(session, events=events).grant("Reports.View", "R", "editor")
    await perms.create_seeder(session, events=events).seed()
    await session.commit()
    await events.flush()  # after the commit; skip it (or call events.discard()) on rollback
```

**The seeder's buffer is never flushed for you.** Always `await events.flush()` after the commit that follows `seed()`, as above; the events of a buffer that is never flushed are silently dropped.

## auditlog-fastapi

`pip install "fastapi-permission-management[auditlog-fastapi]"` (auditlog-fastapi itself needs Python 3.11+). The core never imports it; `fastapi_permission_management.contrib.auditlog_fastapi` raises an `ImportError` naming the extra if it is missing.

`auditlog_event_handler()` returns a handler that enriches **the current request's** audit entry, the one `AuditMiddleware` is building:

| Event | `action` | resource |
|---|---|---|
| `PermissionGranted` / `PermissionRevoked` | `permission.granted` / `permission.revoked` | `permission`, the name |
| `RoleCreated` / `RoleUpdated` / `RoleDeleted` | `role.created` / `role.updated` / `role.deleted` | `role`, the role id |
| `UserRolesChanged` | `user_roles.changed` | `user`, the user id |
| `ApiKeyCreated` / `ApiKeyRevoked` | `api_key.created` / `api_key.revoked` | `api_key`, the key id |

**Note:** the adapter writes a **list** under `extra["permission_events"]` (one entry per change), not the single `permission_event` dict of the original #56 spec.

**Nothing is lost when a request emits several events.** Every event is appended, in order, to `extra["permission_events"]` (a list of `event.to_dict()`); the adapter keeps the request's list in its own context variable, tied to the flush that delivers the events, so concurrent and sequential requests never mix or carry events over. A role rename records `RoleUpdated` first, so it is audited as `role`/`<id>`. An entry has one action and one resource, so:

- `action`: if all events of the request have the same type, that type's action (a `PUT /permissions` with N names gives `permission.granted` and N items in the list); a mix gives `permission.changed`.
- resource: the first event's; the list holds the rest.

So `GET /audit-logs?action=permission.granted` finds requests that only granted, and `?action=permission.changed` finds mixed ones such as a role rename. Outside a request (the seeder at startup) there is no entry and the handler does nothing.

```python
from auditlog_fastapi import (
    AuditConfig,
    AuditMiddleware,
    add_audit_log_routes,
    create_audit_lifespan,
)

from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler

audit_lifespan = create_audit_lifespan(
    AuditConfig(orm="sqlalchemy", dsn="sqlite+aiosqlite:///audit.db")
)

app = FastAPI(lifespan=...)  # run audit_lifespan(app) inside your lifespan
app.add_middleware(AuditMiddleware)
perms = setup_permissions(app, ..., event_handlers=[auditlog_event_handler()])
add_audit_log_routes(app)  # GET /audit-logs?action=permission.granted
```

See [`examples/15_audit_log.py`](https://github.com/ahmedelgamal0/fastapi-permission-management/blob/main/examples/15_audit_log.py): grant a permission through the API, then `GET /audit-logs?action=permission.granted` shows the entry.
