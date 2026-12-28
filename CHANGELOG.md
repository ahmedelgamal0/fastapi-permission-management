# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The releases below are backfilled from the GitHub releases; entries before 1.0.0 are grouped by the release they shipped in.

## [Unreleased]

Nothing yet.

## [1.0.0] - 2026-12-16

The first stable release: the public API is now covered by semantic versioning.

### Changed (breaking)

- SQLAlchemy is no longer a core dependency. A plain `pip install fastapi-permission-management` installs the core only; the SQL backend needs the extra: `pip install "fastapi-permission-management[sqlalchemy]"`. Using `SqlAlchemyBackend` without it raises `ImportError`, while `import fastapi_permission_management` never fails. Users of the InMemory, Beanie, Tortoise and Piccolo backends change nothing.
- `contrib.fastapi_users` no longer imports SQLAlchemy when it is imported; its default backend is created when first used.

### Fixed

- Lazily loaded names such as `SqlAlchemyBackend` now show up in `dir(fastapi_permission_management)`.

### Docs

- Event caveats documented: role deletion, flushing the seeder's buffered events, concurrent `set_user_roles` calls, and the `permission_events` list.

## [0.4.0] - 2026-12-16

### Added

- `GET /permissions/me`: the current user's (or API key's) granted permissions in one call, with `?names=` for specific checks. The same logic is available as `PermissionChecker.get_granted_names`.
- Permission events for grants, roles, user roles and API keys, delivered only after commit, with handlers passed as `setup_permissions(..., event_handlers=[...])`.
- `auditlog-fastapi` integration (`pip install "fastapi-permission-management[auditlog-fastapi]"`, Python 3.11+): every permission change in a request is recorded in its audit entry.
- Documentation site: https://ahmedelgamal0.github.io/fastapi-permission-management/

### Changed (breaking, custom API key stores only)

- A custom `ApiKeyStore` now needs a `get(key_id, tenant_id)` method, and `revoke(...)` returns `bool` (True only if an active key was revoked) instead of `ApiKey | None`. The built-in SQLAlchemy and in-memory stores are already updated.

## [0.3.2] - 2026-12-15

### Fixed

- API key follow-ups from the #46 review.

### Tests

- Tortoise private-API guard, and duplicate role update in PostgreSQL transactions.

### CI

- Fixed a PostgreSQL readiness race in the shared `start-postgres` action.

## [0.3.1] - 2026-12-15

### Security

- With `role_source="store"` or `"both"`, a role rename or delete that failed partway **without a transaction** (most visibly on MongoDB without a replica set) could leave users holding a role name that no longer existed. They kept that role's permissions, but the access did not show in the management API and could not be revoked there. Role names assigned in the store now grant permissions only if a role with that name exists in the principal's tenant, so any half-finished rename or delete fails closed on every backend, and re-running the rename repairs it. Roles from the principal (for example JWT claims) are unaffected. Upgrade from 0.3.0.

### Changed (breaking, custom setups only)

- Code that constructs `RolePermissionValueProvider` by hand with `role_source="store"` or `"both"` must now also pass a `role_store`; otherwise it raises `ValueError`. Apps using `setup_permissions(...)` need no changes.

### Added

- MongoDB (Beanie): tests for a failed rename and concurrent grants, plus docs for standalone (non-replica-set) servers.
- All SQL backends are tested on PostgreSQL, and Tortoise and Piccolo use savepoints so duplicate inserts do not abort transactions.

## [0.3.0] - 2026-12-15

### Added

- Pluggable storage backends behind the store protocols.
- MongoDB backend with Beanie (optional `[beanie]` extra).
- Tortoise ORM backend (optional `[tortoise]` extra).
- Piccolo ORM backend (optional `[piccolo]` extra).
- API keys: an adapter for keys you already have, plus built-in keys (create, grant, use, revoke).
- SQLModel support: example, guide and conformance tests.
- SQLAlchemy became an optional extra (phase 1 of the 1.0 plan).

### CI

- MongoDB replica set for the backend tests, and a shared `start-mongodb` action for CI and the agents.

## [0.2.0] - 2026-12-14

### Added

- Examples gallery: seven runnable examples, tested in CI.
- Optional `fastapi-users` integration: principal adapter, default roles on register, cleanup on delete.

### Changed

- Rewritten README and `docs/guide` reference pages.

### CI

- Agents are kept off fork pull requests.

## [0.1.0] - 2026-12-12

### Added

- First release: permission definitions and the definition manager, store protocols with in-memory stores, SQLAlchemy async stores and models, value providers, the permission checker and cache, `PermissionManager` with grant, revoke, set and cache invalidation, the FastAPI integration (`setup_permissions`, `require_permission`, `permission_required`), the management API router, the data seeder, examples and the README.

### CI

- Publish to PyPI only, on version tags.

[Unreleased]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.4.0...v1.0.0
[0.4.0]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ahmedelgamal0/fastapi-permission-management/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ahmedelgamal0/fastapi-permission-management/releases/tag/v0.1.0
