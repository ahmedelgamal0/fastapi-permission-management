"""The authenticated caller, supplied by the application's own dependency."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class CurrentPrincipal:
    """Who is calling. ``tenant_id=None`` means the host."""

    user_id: str | None = None
    roles: Sequence[str] = ()
    tenant_id: str | None = None
    client_id: str | None = None
    claims: Mapping[str, Any] = field(default_factory=dict)
