# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |
| < 1.0 | no |

Security fixes land on the latest 1.x release. 1.0.0 is the first release covered by semantic versioning.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private advisory flow: [Report a vulnerability](https://github.com/ahmedelgamal0/fastapi-permission-management/security/advisories/new). It keeps the report between you and the maintainer and gives us a place to prepare a fix, and a CVE if one is needed.

A useful report has:

- the version (or commit) you tested;
- the backend and cache in use (SQLAlchemy, Beanie, Tortoise, Piccolo or in-memory; in-memory or Redis cache);
- a minimal reproduction, ideally a runnable script against a throwaway database;
- what an attacker gains: which principal, which permission, which tenant.

## What to expect

- A first response within 7 days. If the report is valid, a fix and a release as soon as it is ready, with credit in the release notes unless you ask otherwise.
- We coordinate a disclosure date with you and tell you before anything is published.

## In scope

- Authorization bypass: a principal getting a permission it was not granted, through the checker, a value provider, `require_permission` or the decorators.
- A prohibition not winning over a grant, or the parent-permission rule being bypassable.
- Tenant isolation: reaching another tenant's grants, roles or API keys, or host rows leaking into a tenant context.
- Cache behaviour that leaves a revoked grant in force, including across processes.
- API keys: hashing, prefix collisions, revocation not taking effect, a key still usable after `revoked_at`.
- Privilege escalation through the management API, including the documented `Roles.Update` path.

## Out of scope

- The demo authentication in `examples/`: `X-Roles` and similar headers exist to keep the examples short and are not a supported auth scheme.
- Vulnerabilities in FastAPI, SQLAlchemy, Redis, the ORMs or other dependencies. Report those upstream; tell us if a fix is needed here.
- Anything that needs an already-compromised admin principal, unless it grants more than that principal already had.

## Hardening checklist

- Protect the management API router; never expose it unauthenticated.
- Use `RedisPermissionCache` when running more than one worker (see the caching guide).
- Keep `PermissionManagement.Roles.Update` for admins only.
