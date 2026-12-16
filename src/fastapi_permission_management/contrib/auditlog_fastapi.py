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

from contextvars import ContextVar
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
    current_flush,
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
    except ImportError as exc:
        raise ImportError(
            "fastapi_permission_management.contrib.auditlog_fastapi requires the "
            "'auditlog-fastapi' extra (Python 3.11+): "
            'pip install "fastapi-permission-management[auditlog-fastapi]"'
        ) from exc

    # Per request task, kept in this package's own ContextVar (only auditlog-fastapi's public
    # setters are used). The state is tied to the flush that delivers the events, so a new
    # request's first event starts a fresh list even when requests share a task or worker.
    state: ContextVar[tuple[object, list[dict[str, Any]]] | None] = ContextVar(
        "permission_audit_events", default=None
    )

    def handler(event: Any) -> None:
        action = AUDIT_ACTIONS.get(type(event))
        if action is None:
            return
        marker = current_flush() or event  # a lone dispatch is its own unit
        current = state.get()
        previous = current[1] if current is not None and current[0] is marker else []
        # The setters do nothing without a current audit entry (no request, e.g. the seeder).
        events = [*previous, event.to_dict()]
        state.set((marker, events))
        set_audit_extra(EXTRA_KEY, events)
        # One event type: its action. A mix (a role rename also moves grants): permission.changed.
        same = len({e["type"] for e in events}) == 1
        set_audit_action(action if same else MIXED_ACTION)
        if not previous:  # the resource stays the first event's
            resource = _resource(event)
            if resource is not None:
                set_audit_resource(*resource)

    return handler
