"""Optional `auditlog-fastapi <https://pypi.org/project/auditlog-fastapi/>`_ integration.

``pip install "fastapi-permission-management[auditlog-fastapi]"`` (Python 3.11+, which is what
auditlog-fastapi requires).

:func:`auditlog_event_handler` returns a permission event handler that enriches the **current
request's** audit entry (the one ``AuditMiddleware`` is building) with the action, the resource
and the event fields::

    setup_permissions(app, ..., event_handlers=[auditlog_event_handler()])

Events are delivered inside the request, right after the change committed, so the entry is the
request that made the change. Outside a request (the seeder at startup) there is no entry and
the handler does nothing. If one request emits several events, all of them are kept in order in
``extra["permission_events"]``; the action is the events' shared one, or ``permission.changed``
for a mix, and the resource is the first event's.

Nothing in the core package imports this module or auditlog-fastapi.
"""

from __future__ import annotations

from typing import Any

from fastapi_permission_management.events import (
    ApiKeyCreated,
    ApiKeyRevoked,
    EventHandler,
    PermissionEvent,
    PermissionGranted,
    PermissionRevoked,
    RoleCreated,
    RoleDeleted,
    RoleUpdated,
    UserRolesChanged,
)

__all__ = ["AUDIT_ACTIONS", "EXTRA_KEY", "MIXED_ACTION", "auditlog_event_handler"]

#: ``extra`` key holding the ordered list of every event dict of the request.
EXTRA_KEY = "permission_events"
#: The audit ``action`` when one request emitted events of different types.
MIXED_ACTION = "permission.changed"

#: The audit ``action`` written for each event type.
AUDIT_ACTIONS: dict[type[PermissionEvent], str] = {
    PermissionGranted: "permission.granted",
    PermissionRevoked: "permission.revoked",
    RoleCreated: "role.created",
    RoleUpdated: "role.updated",
    RoleDeleted: "role.deleted",
    UserRolesChanged: "user_roles.changed",
    ApiKeyCreated: "api_key.created",
    ApiKeyRevoked: "api_key.revoked",
}


def _resource(event: PermissionEvent) -> tuple[str, str] | None:
    if isinstance(event, (PermissionGranted, PermissionRevoked)):
        return "permission", event.name
    if isinstance(event, (RoleCreated, RoleUpdated, RoleDeleted)):
        return "role", event.role_id
    if isinstance(event, UserRolesChanged):
        return "user", event.user_id
    if isinstance(event, (ApiKeyCreated, ApiKeyRevoked)):
        return "api_key", event.key_id
    return None


def auditlog_event_handler() -> EventHandler:
    """A handler writing permission events into the current request's audit entry.

    Raises ``ImportError`` naming the extra if auditlog-fastapi is not installed.
    """
    try:
        from auditlog_fastapi import set_audit_action, set_audit_extra, set_audit_resource
        from auditlog_fastapi.context import get_current_audit_entry
    except ImportError as exc:
        raise ImportError(
            "fastapi_permission_management.contrib.auditlog_fastapi requires the "
            "'auditlog-fastapi' extra (Python 3.11+): "
            'pip install "fastapi-permission-management[auditlog-fastapi]"'
        ) from exc

    def handler(event: Any) -> None:
        action = AUDIT_ACTIONS.get(type(event))
        if action is None:
            return
        # No current audit entry means no request context (e.g. the seeder): do nothing.
        # The entry belongs to one request, so the list kept in its extra is never shared.
        entry = get_current_audit_entry()
        if entry is None:
            return
        previous: list[dict[str, Any]] = entry.extra.get(EXTRA_KEY) or []
        events = [*previous, event.to_dict()]
        set_audit_extra(EXTRA_KEY, events)
        # One event type: its action. A mix (a role rename also moves grants): permission.changed.
        same = len({e["type"] for e in events}) == 1
        set_audit_action(action if same else MIXED_ACTION)
        if not previous:  # the resource stays the first event's
            resource = _resource(event)
            if resource is not None:
                set_audit_resource(*resource)

    return handler
