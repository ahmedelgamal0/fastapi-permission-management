"""The API key store protocol and an in-memory implementation.

``tenant_id=None`` is the host. Stores only write (flush); the caller commits.
"""

from __future__ import annotations

import copy
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable


@dataclass
class ApiKey:
    """A stored key. ``key_hash`` is the SHA-256 of the secret; the secret is never kept."""

    prefix: str
    key_hash: str
    name: str
    client_id: str
    created_at: datetime
    tenant_id: str | None = None
    roles: list[str] = field(default_factory=list)
    owner_user_id: str | None = None
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))


@runtime_checkable
class ApiKeyStore(Protocol):
    async def add(self, key: ApiKey) -> ApiKey:
        """Store a key. Raises ``ValueError`` if the prefix is taken."""
        ...

    async def get_by_prefix(self, prefix: str) -> ApiKey | None:
        """Look a key up by its public prefix (any tenant: the key itself names its tenant)."""
        ...

    async def list(self, tenant_id: str | None) -> list[ApiKey]:
        """Every key of one tenant, oldest first."""
        ...

    async def get(self, key_id: str, tenant_id: str | None) -> ApiKey | None:
        """One key of this tenant by id; ``None`` if it does not exist in this tenant."""
        ...

    async def revoke(self, key_id: str, tenant_id: str | None, at: datetime) -> bool:
        """Mark a key of this tenant revoked. ``True`` only if this call revoked an active key.

        ``False`` for an unknown key, another tenant's key, or one that was already revoked
        (idempotent: it keeps its original ``revoked_at``).
        """
        ...

    async def touch(self, key_id: str, at: datetime) -> None:
        """Set ``last_used_at``."""
        ...


class InMemoryApiKeyStore:
    """Process-local store for tests and prototypes."""

    def __init__(self) -> None:
        self._keys: dict[str, ApiKey] = {}

    async def add(self, key: ApiKey) -> ApiKey:
        if any(k.prefix == key.prefix for k in self._keys.values()):
            raise ValueError(f"API key prefix {key.prefix!r} already exists.")
        self._keys[key.id] = copy.deepcopy(key)
        return key

    async def get_by_prefix(self, prefix: str) -> ApiKey | None:
        for key in self._keys.values():
            if key.prefix == prefix:
                return copy.deepcopy(key)
        return None

    async def list(self, tenant_id: str | None) -> list[ApiKey]:
        found = [k for k in self._keys.values() if k.tenant_id == tenant_id]
        return [copy.deepcopy(k) for k in sorted(found, key=lambda k: k.created_at)]

    async def get(self, key_id: str, tenant_id: str | None) -> ApiKey | None:
        key = self._keys.get(key_id)
        if key is None or key.tenant_id != tenant_id:
            return None
        return copy.deepcopy(key)

    async def revoke(self, key_id: str, tenant_id: str | None, at: datetime) -> bool:
        key = self._keys.get(key_id)
        if key is None or key.tenant_id != tenant_id or key.revoked_at is not None:
            return False
        key.revoked_at = at
        return True

    async def touch(self, key_id: str, at: datetime) -> None:
        if key_id in self._keys:
            self._keys[key_id].last_used_at = at
