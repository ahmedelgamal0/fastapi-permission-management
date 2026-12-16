"""Permission events: emitted once per real change, only after the commit, never the secret."""

from __future__ import annotations

import logging
import subprocess
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Header

from fastapi_permission_management import (
    ApiKeyCreated,
    ApiKeyRevoked,
    CurrentPrincipal,
    InMemoryBackend,
    PermissionDefinitionContext,
    PermissionDefinitionProvider,
    PermissionEvent,
    PermissionGranted,
    PermissionManager,
    PermissionRevoked,
    PermissionsModule,
    RoleCreated,
    RoleDeleted,
    RoleUpdated,
    UserRolesChanged,
    setup_permissions,
)
from fastapi_permission_management.api_keys import InMemoryApiKeyStore, api_keys_router
from fastapi_permission_management.stores.base import Role

API = "/api"
ADMIN = {"x-user": "alice", "x-roles": "admin"}


class Defs(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group("Reports").add_permission("Reports.View")


async def principal(
    x_user: str | None = Header(default=None),
    x_roles: str | None = Header(default=None),
    x_tenant: str | None = Header(default=None),
) -> CurrentPrincipal | None:
    if x_user is None:
        return None
    roles = [r for r in (x_roles or "").split(",") if r]
    return CurrentPrincipal(user_id=x_user, roles=roles, tenant_id=x_tenant)


@dataclass
class Env:
    app: FastAPI
    perms: PermissionsModule
    backend: InMemoryBackend
    client: httpx.AsyncClient
    events: list[PermissionEvent]
    log: list[str]  # "commit" and "event:<type>" in the order they happened

    def types(self) -> list[str]:
        return [e.event_type for e in self.events]


async def make_env(*handlers: Any, seed: bool = True) -> Env:
    events: list[PermissionEvent] = []
    log: list[str] = []

    async def collect(event: PermissionEvent) -> None:
        events.append(event)
        log.append(f"event:{event.event_type}")

    backend = InMemoryBackend()
    original_commit = backend.commit

    async def commit(ctx: Any = None) -> None:
        log.append("commit")
        await original_commit(ctx)

    backend.commit = commit  # type: ignore[method-assign]
    app = FastAPI()
    perms = setup_permissions(
        app,
        providers=[Defs()],
        principal_dependency=principal,
        backend=backend,
        role_source="both",
        event_handlers=[collect, *handlers],
    )
    app.include_router(perms.router, prefix=API)
    app.include_router(api_keys_router(store=InMemoryApiKeyStore()), prefix=API)
    if seed:
        await perms.create_seeder().seed()
        await backend.commit()
        events.clear()
        log.clear()
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    return Env(app, perms, backend, client, events, log)


@pytest.fixture
async def env() -> AsyncIterator[Env]:
    e = await make_env()
    yield e
    await e.client.aclose()


def grant_body(name: str, granted: bool = True) -> list[dict[str, Any]]:
    return [{"name": name, "is_granted": granted}]


async def put_grant(
    env: Env, name: str, granted: bool = True, *, headers: dict[str, str] | None = None
) -> httpx.Response:
    return await env.client.put(
        f"{API}/permissions",
        params={"provider_name": "R", "provider_key": "editor"},
        json=grant_body(name, granted),
        headers=ADMIN if headers is None else headers,
    )


async def test_grant_and_revoke_emit_once_after_commit_with_actor_and_tenant(env: Env) -> None:
    assert (await put_grant(env, "Reports.View")).status_code == 204
    [granted] = env.events
    assert isinstance(granted, PermissionGranted)
    assert (granted.name, granted.provider_name, granted.provider_key) == (
        "Reports.View",
        "R",
        "editor",
    )
    assert granted.tenant_id is None
    assert granted.actor is not None and granted.actor.user_id == "alice"
    assert granted.occurred_at.tzinfo is not None
    assert env.log == ["commit", "event:PermissionGranted"]  # after the commit, not before

    env.events.clear()
    assert (await put_grant(env, "Reports.View", False)).status_code == 204
    [revoked] = env.events
    assert isinstance(revoked, PermissionRevoked) and revoked.name == "Reports.View"


async def test_event_carries_the_tenant_of_the_actor() -> None:
    env = await make_env(seed=False)
    await env.perms.create_seeder().seed("t1")
    await env.backend.commit()
    env.events.clear()
    headers = {**ADMIN, "x-tenant": "t1"}
    assert (await put_grant(env, "Reports.View", headers=headers)).status_code == 204
    assert [e.tenant_id for e in env.events] == ["t1"]
    await env.client.aclose()


async def test_no_op_grant_and_no_op_revoke_emit_nothing(env: Env) -> None:
    await put_grant(env, "Reports.View")
    env.events.clear()
    assert (await put_grant(env, "Reports.View")).status_code == 204  # already granted
    assert (await put_grant(env, "Reports.View", False)).status_code == 204
    env.events.clear()
    assert (await put_grant(env, "Reports.View", False)).status_code == 204  # nothing to revoke
    assert env.events == []


async def test_manager_set_emits_only_real_changes() -> None:
    backend = InMemoryBackend()
    app = FastAPI()
    module = setup_permissions(
        app, providers=[Defs()], principal_dependency=principal, backend=backend
    )
    seen: list[PermissionEvent] = []
    module.events.add_handler(seen.append)  # a sync handler works too
    buffer = module.events.buffer(CurrentPrincipal(user_id="bot"))
    manager: PermissionManager = module.create_manager(events=buffer)
    await manager.grant("Reports.View", "U", "bob")
    await manager.grant("Reports.View", "U", "bob")  # no change
    await manager.revoke("Reports.View", "U", "carol")  # no change
    assert seen == []  # nothing is delivered before the caller flushes
    await buffer.flush()
    assert [e.event_type for e in seen] == ["PermissionGranted"]
    assert seen[0].actor == CurrentPrincipal(user_id="bot")

    buffer = module.events.buffer()
    await module.create_manager(events=buffer).grant("Reports.View", "U", "dave")
    buffer.discard()  # rolled back: nothing is delivered
    await buffer.flush()
    assert len(seen) == 1


async def test_nothing_emitted_on_403_422_and_unauthenticated(env: Env) -> None:
    viewer = {"x-user": "bob", "x-roles": "viewer"}
    assert (await put_grant(env, "Reports.View", headers=viewer)).status_code == 403
    assert (await put_grant(env, "No.Such.Perm")).status_code == 422
    assert (await put_grant(env, "Reports.View", headers={})).status_code == 401
    unknown = await env.client.put(
        f"{API}/permissions",
        params={"provider_name": "X", "provider_key": "k"},
        json=grant_body("Reports.View"),
        headers=ADMIN,
    )
    assert unknown.status_code == 422
    forbidden = await env.client.post(f"{API}/roles", json={"name": "x"}, headers=viewer)
    assert forbidden.status_code == 403
    assert env.events == []


async def test_partial_put_that_rolls_back_emits_nothing(env: Env) -> None:
    body = [*grant_body("Reports.View"), *grant_body("No.Such.Perm")]
    res = await env.client.put(
        f"{API}/permissions",
        params={"provider_name": "R", "provider_key": "editor"},
        json=body,
        headers=ADMIN,
    )
    assert res.status_code == 422
    assert env.events == []
    assert "event:PermissionGranted" not in env.log


async def test_failed_commit_emits_nothing(env: Env) -> None:
    async def boom(ctx: Any = None) -> None:
        raise RuntimeError("db down")

    env.backend.commit = boom  # type: ignore[method-assign]
    transport = httpx.ASGITransport(app=env.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        res = await client.put(
            f"{API}/permissions",
            params={"provider_name": "R", "provider_key": "editor"},
            json=grant_body("Reports.View"),
            headers=ADMIN,
        )
    assert res.status_code == 500
    assert env.events == []


async def test_failed_commit_emits_no_api_key_event(env: Env) -> None:
    async def boom(ctx: Any = None) -> None:
        raise RuntimeError("db down")

    env.backend.commit = boom  # type: ignore[method-assign]
    transport = httpx.ASGITransport(app=env.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        res = await client.post(
            f"{API}/api-keys", json={"name": "script", "client_id": "script"}, headers=ADMIN
        )
    assert res.status_code == 500
    assert env.events == []


async def test_revoking_twice_emits_one_event(env: Env) -> None:
    created = await env.client.post(
        f"{API}/api-keys", json={"name": "script", "client_id": "script"}, headers=ADMIN
    )
    url = f"{API}/api-keys/{created.json()['id']}"
    for _ in range(2):
        assert (await env.client.delete(url, headers=ADMIN)).status_code == 204
    assert env.types() == ["ApiKeyCreated", "ApiKeyRevoked"]


async def test_role_lifecycle_events(env: Env) -> None:
    created = await env.client.post(
        f"{API}/roles", json={"name": "editor", "is_default": True}, headers=ADMIN
    )
    role_id = created.json()["id"]
    [event] = env.events
    assert isinstance(event, RoleCreated)
    assert (event.role_id, event.name, event.is_default, event.is_public) == (
        role_id,
        "editor",
        True,
        False,
    )
    assert event.actor is not None and event.actor.user_id == "alice"

    # a duplicate (409) is no change
    env.events.clear()
    dup = await env.client.post(f"{API}/roles", json={"name": "editor"}, headers=ADMIN)
    assert dup.status_code == 409
    assert env.events == []

    # an update that changes nothing emits nothing
    same = {"name": "editor", "is_default": True, "is_public": False}
    assert (await env.client.put(f"{API}/roles/{role_id}", json=same, headers=ADMIN)).is_success
    assert env.events == []

    await put_grant(env, "Reports.View")
    env.events.clear()
    env.log.clear()
    update = {"name": "writer", "is_default": False, "is_public": True}
    res = await env.client.put(f"{API}/roles/{role_id}", json=update, headers=ADMIN)
    assert res.status_code == 200
    updated = [e for e in env.events if isinstance(e, RoleUpdated)]
    assert len(updated) == 1
    u = updated[0]
    assert (u.old_name, u.new_name) == ("editor", "writer")
    assert (u.old_is_default, u.new_is_default) == (True, False)
    assert (u.old_is_public, u.new_is_public) == (False, True)
    # RoleUpdated comes first, ahead of the moved grants' events (audited as the role)
    assert isinstance(env.events[0], RoleUpdated)
    assert [e.event_type for e in env.events[1:]] == ["PermissionRevoked", "PermissionGranted"]
    assert env.log.count("commit") == 1  # one unit of work: the events follow the commit
    assert env.log.index("commit") < min(
        i for i, entry in enumerate(env.log) if entry.startswith("event:")
    )

    env.events.clear()
    assert (await env.client.delete(f"{API}/roles/{role_id}", headers=ADMIN)).status_code == 204
    assert [e.event_type for e in env.events][-1] == "RoleDeleted"
    deleted = env.events[-1]
    assert isinstance(deleted, RoleDeleted) and deleted.name == "writer"


async def test_static_role_rename_conflict_emits_nothing(env: Env) -> None:
    roles = (await env.client.get(f"{API}/roles", headers=ADMIN)).json()
    admin_id = next(r["id"] for r in roles if r["name"] == "admin")
    res = await env.client.put(
        f"{API}/roles/{admin_id}",
        json={"name": "root", "is_default": False, "is_public": False},
        headers=ADMIN,
    )
    assert res.status_code == 409
    assert env.events == []


async def test_user_roles_changed_has_added_and_removed(env: Env) -> None:
    for name in ("a", "b", "c"):
        await env.client.post(f"{API}/roles", json={"name": name}, headers=ADMIN)
    env.events.clear()
    url = f"{API}/users/u1/roles"
    assert (await env.client.put(url, json={"roles": ["a", "b"]}, headers=ADMIN)).is_success
    assert (await env.client.put(url, json={"roles": ["b", "c"]}, headers=ADMIN)).is_success
    assert (await env.client.put(url, json={"roles": ["b", "c"]}, headers=ADMIN)).is_success
    bad = await env.client.put(url, json={"roles": ["nope"]}, headers=ADMIN)
    assert bad.status_code == 422
    first, second = env.events
    assert isinstance(first, UserRolesChanged) and isinstance(second, UserRolesChanged)
    assert (first.user_id, first.added, first.removed) == ("u1", ("a", "b"), ())
    assert (second.added, second.removed) == (("c",), ("a",))


async def test_api_key_events_never_contain_the_secret(env: Env) -> None:
    created = await env.client.post(
        f"{API}/api-keys", json={"name": "script", "client_id": "script"}, headers=ADMIN
    )
    assert created.status_code == 201, created.text
    secret, key_id = created.json()["key"], created.json()["id"]
    [event] = env.events
    assert isinstance(event, ApiKeyCreated)
    assert (event.key_id, event.client_id, event.prefix) == (
        key_id,
        "script",
        created.json()["prefix"],
    )
    assert event.actor is not None and event.actor.user_id == "alice"

    revoke = f"{API}/api-keys/{key_id}"
    assert (await env.client.delete(revoke, headers=ADMIN)).status_code == 204
    assert (await env.client.delete(revoke, headers=ADMIN)).status_code == 204  # idempotent
    assert (await env.client.delete(f"{API}/api-keys/unknown", headers=ADMIN)).status_code == 404
    assert env.types() == ["ApiKeyCreated", "ApiKeyRevoked"]  # the repeat is not a change
    assert isinstance(env.events[1], ApiKeyRevoked)
    assert env.log == ["commit", "event:ApiKeyCreated", "commit", "event:ApiKeyRevoked", "commit"]

    secret_part = secret.rsplit("_", 1)[-1]
    for e in env.events:
        dumped = repr(e) + repr(e.to_dict())
        assert secret not in dumped and secret_part not in dumped
        assert "key_hash" not in dumped and "secret" not in dumped


async def test_raising_handler_changes_neither_response_nor_data(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(event: PermissionEvent) -> None:
        raise RuntimeError("webhook down")

    def broken_sync(event: PermissionEvent) -> None:
        raise ValueError("also down")

    env = await make_env(broken, broken_sync)
    with caplog.at_level(logging.ERROR, logger="fastapi_permission_management.events"):
        res = await put_grant(env, "Reports.View")
    assert res.status_code == 204
    assert len(caplog.records) == 2  # both failures are logged, not raised
    assert "webhook down" in caplog.text
    assert [e.event_type for e in env.events] == ["PermissionGranted"]  # later handlers still run
    granted = await env.backend.grant_store().get_grants("R", "editor", None)
    assert [g.name for g in granted] == ["Reports.View"]

    created = await env.client.post(f"{API}/roles", json={"name": "ops"}, headers=ADMIN)
    assert created.status_code == 201
    assert await env.backend.role_store().get_by_name("ops", None) is not None
    await env.client.aclose()


async def test_seeder_events_flush_after_the_caller_commits() -> None:
    env = await make_env(seed=False)
    buffer = env.perms.events.buffer()
    await env.perms.create_seeder(events=buffer).seed()
    assert env.events == []  # still pending
    await env.backend.commit()
    await buffer.flush()
    types = env.types()
    assert types.count("RoleCreated") == 1 and "PermissionGranted" in types
    assert all(e.actor is None for e in env.events)
    await env.client.aclose()


def test_to_dict_is_json_safe_and_leaves_out_claims() -> None:
    event = UserRolesChanged(
        tenant_id="t",
        user_id="u",
        added=("a",),
        actor=CurrentPrincipal(user_id="alice", claims={"token": "secret-claim"}),
    )
    data = event.to_dict()
    assert data["type"] == "UserRolesChanged"
    assert data["added"] == ["a"] and data["actor"] == {"user_id": "alice", "client_id": None}
    assert "secret-claim" not in repr(data)
    import json

    json.dumps(data)


async def test_events_are_frozen() -> None:
    event = RoleCreated(tenant_id=None, role_id="1", name="x")
    with pytest.raises(AttributeError):
        event.name = "y"  # type: ignore[misc]
    assert Role(name="x").name == "x"


def test_core_imports_without_auditlog_fastapi() -> None:
    code = (
        "import sys; sys.modules['auditlog_fastapi'] = None; "
        "import fastapi_permission_management as f; f.setup_permissions; "
        "import fastapi_permission_management.contrib.auditlog_fastapi as c; "
        "\ntry:\n    c.auditlog_event_handler()\nexcept ImportError as e:\n"
        "    assert 'auditlog-fastapi' in str(e)\nelse:\n    raise SystemExit('no error')"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
