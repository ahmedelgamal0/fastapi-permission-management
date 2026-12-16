# Seeding

`PermissionDataSeeder` creates the static roles (`admin` by default) and grants admin every permission whose multi-tenancy side matches the seeded context. It is idempotent: a second run changes nothing, so call it on every startup or after adding permissions.

**It only flushes; the caller must commit after `seed()`.** Without the commit the seed is rolled back when the session closes.

```python
async with sessions() as session:
    result = await perms.create_seeder(session, static_roles=["auditor"]).seed()  # host
    await perms.create_seeder(session).seed(tenant_id="acme")  # one tenant
    await session.commit()
```

To emit events (`RoleCreated` / `PermissionGranted`), pass a buffer and **flush it after the commit**. The package never flushes it for you, and an unflushed buffer emits nothing:

```python
events = perms.events.buffer(actor=None)
await perms.create_seeder(session, events=events).seed()
await session.commit()
await events.flush()  # after the commit
```

See [Events and audit log](events-and-audit.md).

Without a `PermissionsModule` build it directly: `PermissionDataSeeder(definitions, role_store, grant_store, cache)`.

Seed each tenant with `seed(tenant_id=...)` (see [Multi-tenancy](multi-tenancy.md)). The seeder invalidates the cache for you.
