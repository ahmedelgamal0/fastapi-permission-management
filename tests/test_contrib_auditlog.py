"""The auditlog-fastapi adapter: one action per event type, a no-op outside a request."""

from __future__ import annotations

import sys

import pytest

from fastapi_permission_management import (
    ApiKeyCreated,
    ApiKeyRevoked,
    PermissionEvent,
    PermissionGranted,
    PermissionRevoked,
    RoleCreated,
    RoleDeleted,
    RoleUpdated,
    UserRolesChanged,
)

pytestmark = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="auditlog-fastapi requires Python 3.11+"
)


def _cases() -> list[tuple[PermissionEvent, str, str]]:
    updated = RoleUpdated(
        tenant_id=None,
        role_id="r1",
        old_name="a",
        new_name="b",
        old_is_default=False,
        new_is_default=False,
        old_is_public=False,
        new_is_public=False,
    )
    granted = PermissionGranted(tenant_id="t", name="X.Y", provider_name="R", provider_key="k")
    revoked = PermissionRevoked(tenant_id=None, name="X.Y", provider_name="U", provider_key="k")
    return [
        (granted, "permission", "X.Y"),
        (revoked, "permission", "X.Y"),
        (RoleCreated(tenant_id=None, role_id="r1", name="a"), "role", "r1"),
        (updated, "role", "r1"),
        (RoleDeleted(tenant_id=None, role_id="r1", name="a"), "role", "r1"),
        (UserRolesChanged(tenant_id=None, user_id="u1", added=("a",)), "user", "u1"),
        (ApiKeyCreated(tenant_id=None, key_id="k1", prefix="p", client_id="c"), "api_key", "k1"),
        (ApiKeyRevoked(tenant_id=None, key_id="k1", prefix="p", client_id="c"), "api_key", "k1"),
    ]


def test_one_action_and_resource_per_event_type() -> None:
    from auditlog_fastapi.context import _current_entry
    from auditlog_fastapi.models import AuditEntry

    from fastapi_permission_management.contrib.auditlog_fastapi import (
        AUDIT_ACTIONS,
        auditlog_event_handler,
    )

    handler = auditlog_event_handler()
    cases = _cases()
    assert len({AUDIT_ACTIONS[type(e)] for e, _, _ in cases}) == len(cases)
    assert AUDIT_ACTIONS[PermissionGranted] == "permission.granted"
    for event, resource_type, resource_id in cases:
        entry = AuditEntry(method="PUT", path="/x")
        token = _current_entry.set(entry)
        try:
            handler(event)
        finally:
            _current_entry.reset(token)
        assert entry.action == AUDIT_ACTIONS[type(event)]
        assert (entry.resource_type, entry.resource_id) == (resource_type, resource_id)
        assert entry.extra["permission_events"] == [event.to_dict()]


async def test_several_events_are_all_kept_in_order() -> None:
    from auditlog_fastapi.context import _current_entry
    from auditlog_fastapi.models import AuditEntry

    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler
    from fastapi_permission_management.events import EventDispatcher

    buffer = EventDispatcher([auditlog_event_handler()]).buffer(None)
    for i in range(3):
        buffer.record(
            PermissionGranted, tenant_id=None, name=f"X.P{i}", provider_name="R", provider_key="k"
        )
    entry = AuditEntry(method="PUT", path="/x")
    token = _current_entry.set(entry)
    try:
        await buffer.flush()
        assert entry.action == "permission.granted"  # all one type
        assert [e["name"] for e in entry.extra["permission_events"]] == ["X.P0", "X.P1", "X.P2"]
        assert (entry.resource_type, entry.resource_id) == ("permission", "X.P0")  # the first
    finally:
        _current_entry.reset(token)


async def test_mixed_events_use_the_changed_action_and_the_first_resource() -> None:
    from auditlog_fastapi.context import _current_entry
    from auditlog_fastapi.models import AuditEntry

    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler
    from fastapi_permission_management.events import EventDispatcher

    buffer = EventDispatcher([auditlog_event_handler()]).buffer(None)
    buffer.record(RoleDeleted, tenant_id=None, role_id="r1", name="a")
    buffer.record(
        PermissionRevoked, tenant_id=None, name="X.Y", provider_name="R", provider_key="a"
    )
    entry = AuditEntry(method="DELETE", path="/x")
    token = _current_entry.set(entry)
    try:
        await buffer.flush()
        assert entry.action == "permission.changed"
        assert [e["type"] for e in entry.extra["permission_events"]] == [
            "RoleDeleted",
            "PermissionRevoked",
        ]
        assert (entry.resource_type, entry.resource_id) == ("role", "r1")
    finally:
        _current_entry.reset(token)


async def test_concurrent_requests_do_not_mix_their_lists() -> None:
    import asyncio

    from auditlog_fastapi.context import _current_entry
    from auditlog_fastapi.models import AuditEntry

    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler
    from fastapi_permission_management.events import EventDispatcher

    async def yield_control(event: object) -> None:
        await asyncio.sleep(0)  # let the other request's task run between events

    dispatcher = EventDispatcher([auditlog_event_handler(), yield_control])

    async def request(tag: str) -> AuditEntry:
        entry = AuditEntry(method="PUT", path="/x")
        _current_entry.set(entry)  # each task has its own context, like a request
        buffer = dispatcher.buffer(None)
        for i in range(3):
            buffer.record(
                PermissionGranted,
                tenant_id=None,
                name=f"{tag}.{i}",
                provider_name="R",
                provider_key="k",
            )
        await buffer.flush()
        return entry

    a, b = await asyncio.gather(request("A"), request("B"))
    assert [e["name"] for e in a.extra["permission_events"]] == ["A.0", "A.1", "A.2"]
    assert [e["name"] for e in b.extra["permission_events"]] == ["B.0", "B.1", "B.2"]


async def test_sequential_requests_do_not_carry_events_over() -> None:
    from auditlog_fastapi.context import _current_entry
    from auditlog_fastapi.models import AuditEntry

    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler
    from fastapi_permission_management.events import EventDispatcher

    dispatcher = EventDispatcher([auditlog_event_handler()])
    entries = []
    for tag in ("A", "B"):  # same task, one request after the other
        entry = AuditEntry(method="PUT", path="/x")
        token = _current_entry.set(entry)
        try:
            buffer = dispatcher.buffer(None)
            buffer.record(
                PermissionGranted, tenant_id=None, name=tag, provider_name="R", provider_key="k"
            )
            await buffer.flush()
        finally:
            _current_entry.reset(token)
        entries.append(entry)
    assert [e["name"] for e in entries[0].extra["permission_events"]] == ["A"]
    assert [e["name"] for e in entries[1].extra["permission_events"]] == ["B"]


def test_no_request_context_is_a_no_op() -> None:
    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler

    handler = auditlog_event_handler()
    for event, _, _ in _cases():
        handler(event)  # no audit entry: the helpers do nothing and nothing raises
