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
        assert entry.extra["permission_event"] == event.to_dict()


def test_no_request_context_is_a_no_op() -> None:
    from fastapi_permission_management.contrib.auditlog_fastapi import auditlog_event_handler

    handler = auditlog_event_handler()
    for event, _, _ in _cases():
        handler(event)  # no audit entry: the helpers do nothing and nothing raises
