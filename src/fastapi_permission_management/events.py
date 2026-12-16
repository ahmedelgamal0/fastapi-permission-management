"""Permission events: typed notifications emitted **after** a change has been committed.

Writers (the management router, the API key endpoints, ``PermissionManager``, the seeder and
the fastapi-users mixin) record events into an :class:`EventBuffer` while a unit of work runs.
The unit of work flushes the buffer only after ``backend.commit()`` succeeded; on a rollback the
buffer is simply dropped, so nothing is emitted for changes that never happened.

Handlers are ``async def handler(event) -> None`` (sync callables work too). A handler that
raises is logged and never breaks the request or undoes the change. Delivery is therefore **at
most once**: the change is committed, then a handler may fail (or the process may die) and the
event is not retried.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from typing import Any, TypeVar

from fastapi_permission_management.principal import CurrentPrincipal

logger = logging.getLogger("fastapi_permission_management.events")


_current_flush: ContextVar[EventBuffer | None] = ContextVar("permission_event_flush", default=None)


def current_flush() -> EventBuffer | None:
    """The buffer being flushed in this context, or None.

    Handlers can use it to tell units of work apart: every event of one flush sees the same
    object.
    """
    return _current_flush.get()


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, kw_only=True)
class PermissionEvent:
    """Base of every event. ``tenant_id=None`` is the host; ``actor`` is None for system work."""

    tenant_id: str | None
    actor: CurrentPrincipal | None = None
    occurred_at: datetime = field(default_factory=_now)

    @property
    def event_type(self) -> str:
        return type(self).__name__

    def to_dict(self) -> dict[str, Any]:
        """A JSON-friendly view (the actor is reduced to ids; its claims are left out)."""
        data: dict[str, Any] = {"type": self.event_type}
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name == "actor":
                value = (
                    None
                    if value is None
                    else {"user_id": value.user_id, "client_id": value.client_id}
                )
            elif isinstance(value, datetime):
                value = value.isoformat()
            elif isinstance(value, tuple):
                value = list(value)
            data[f.name] = value
        return data


@dataclass(frozen=True, kw_only=True)
class PermissionGranted(PermissionEvent):
    name: str
    provider_name: str
    provider_key: str


@dataclass(frozen=True, kw_only=True)
class PermissionRevoked(PermissionEvent):
    name: str
    provider_name: str
    provider_key: str


@dataclass(frozen=True, kw_only=True)
class RoleCreated(PermissionEvent):
    role_id: str
    name: str
    is_static: bool = False
    is_default: bool = False
    is_public: bool = False


@dataclass(frozen=True, kw_only=True)
class RoleUpdated(PermissionEvent):
    role_id: str
    old_name: str
    new_name: str
    old_is_default: bool
    new_is_default: bool
    old_is_public: bool
    new_is_public: bool


@dataclass(frozen=True, kw_only=True)
class RoleDeleted(PermissionEvent):
    role_id: str
    name: str


@dataclass(frozen=True, kw_only=True)
class UserRolesChanged(PermissionEvent):
    user_id: str
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()


@dataclass(frozen=True, kw_only=True)
class ApiKeyCreated(PermissionEvent):
    """Never carries the key secret, only its id and public prefix."""

    key_id: str
    prefix: str
    client_id: str
    name: str = ""


@dataclass(frozen=True, kw_only=True)
class ApiKeyRevoked(PermissionEvent):
    key_id: str
    prefix: str
    client_id: str


EventT = TypeVar("EventT", bound=PermissionEvent)

#: ``async def handler(event) -> None``; a plain function is accepted as well.
EventHandler = Callable[[Any], Awaitable[None] | None]


class EventDispatcher:
    """Calls the registered handlers; a failing handler is logged, never raised."""

    def __init__(self, handlers: Iterable[EventHandler] = ()) -> None:
        self.handlers: list[EventHandler] = list(handlers)

    def add_handler(self, handler: EventHandler) -> None:
        self.handlers.append(handler)

    def buffer(self, actor: CurrentPrincipal | None = None) -> EventBuffer:
        """A new per-unit-of-work buffer whose events are attributed to ``actor``."""
        return EventBuffer(self, actor)

    async def dispatch(self, event: PermissionEvent) -> None:
        for handler in list(self.handlers):
            try:
                result = handler(event)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception(
                    "Permission event handler %r failed for %s", handler, event.event_type
                )


class EventBuffer:
    """Events of one unit of work: :meth:`flush` after the commit, :meth:`discard` on rollback.

    A buffer that is never flushed emits nothing, so an exception between recording and the
    commit needs no cleanup.
    """

    def __init__(self, dispatcher: EventDispatcher, actor: CurrentPrincipal | None = None) -> None:
        self._dispatcher = dispatcher
        self.actor = actor
        self._events: list[PermissionEvent] = []

    @property
    def pending(self) -> list[PermissionEvent]:
        return list(self._events)

    def record(self, event_cls: type[EventT], *, tenant_id: str | None, **data: Any) -> EventT:
        event = event_cls(tenant_id=tenant_id, actor=self.actor, **data)
        self._events.append(event)
        return event

    def record_at(
        self, index: int, event_cls: type[EventT], *, tenant_id: str | None, **data: Any
    ) -> EventT:
        """Like :meth:`record` but inserts at ``index`` (see :attr:`pending`) to fix the order."""
        event = event_cls(tenant_id=tenant_id, actor=self.actor, **data)
        self._events.insert(index, event)
        return event

    def discard(self) -> None:
        self._events.clear()

    async def flush(self) -> None:
        """Deliver the recorded events in order. Call only after the commit succeeded."""
        events, self._events = self._events, []
        token = _current_flush.set(self)
        try:
            for event in events:
                await self._dispatcher.dispatch(event)
        finally:
            _current_flush.reset(token)


__all__ = [
    "ApiKeyCreated",
    "ApiKeyRevoked",
    "EventBuffer",
    "EventDispatcher",
    "EventHandler",
    "PermissionEvent",
    "PermissionGranted",
    "PermissionRevoked",
    "RoleCreated",
    "RoleDeleted",
    "RoleUpdated",
    "UserRolesChanged",
    "current_flush",
]
