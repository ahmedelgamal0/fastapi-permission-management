"""Mode B: built-in API keys. Create, authenticate and revoke keys stored by the package."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import Depends, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from fastapi_permission_management.api_keys.keys import (
    generate_key,
    parse_key,
    verify_secret,
)
from fastapi_permission_management.api_keys.store import ApiKey, ApiKeyStore
from fastapi_permission_management.dependencies import _session_placeholder
from fastapi_permission_management.principal import CurrentPrincipal

#: A store, or a factory ``ctx -> store`` (``ctx`` is what the session dependency yields).
#: ``None`` means the SQLAlchemy store on the app's ``AsyncSession``.
ApiKeySource = ApiKeyStore | Callable[[Any], ApiKeyStore] | None

#: ``last_used_at`` is written at most this often per key.
LAST_USED_THROTTLE = timedelta(minutes=1)


def resolve_store(source: ApiKeySource, ctx: Any) -> ApiKeyStore:
    if source is None:
        try:
            from sqlalchemy.ext.asyncio import AsyncSession
        except ImportError as exc:
            raise ImportError(
                "The default API key store needs SQLAlchemy: "
                'pip install "fastapi-permission-management[sqlalchemy]"'
            ) from exc

        from fastapi_permission_management.api_keys.sqlalchemy import SqlAlchemyApiKeyStore

        if not isinstance(ctx, AsyncSession):
            raise TypeError(
                "The default API key store needs an AsyncSession from session_dependency; for "
                "other setups pass store=InMemoryApiKeyStore() or a factory ctx -> ApiKeyStore."
            )
        return SqlAlchemyApiKeyStore(ctx)
    if isinstance(source, ApiKeyStore):
        return source
    return source(ctx)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _usable(key: ApiKey, now: datetime) -> bool:
    return key.revoked_at is None and (key.expires_at is None or key.expires_at > now)


async def create_api_key(
    store: ApiKeyStore,
    *,
    name: str,
    client_id: str | None = None,
    roles: Sequence[str] = (),
    tenant_id: str | None = None,
    owner_user_id: str | None = None,
    expires_at: datetime | None = None,
) -> tuple[ApiKey, str]:
    """Create and store a key; returns ``(stored key, full key)``.

    The full key (``fpm_<prefix>_<secret>``) is only available here: store the hash, show
    the key once. ``client_id`` defaults to ``apikey-<prefix>`` (grants per key); pass the
    same ``client_id`` to several keys to share grants. Does not commit.
    """
    for _ in range(5):  # a prefix collision is astronomically unlikely, but cheap to retry
        generated = generate_key()
        key = ApiKey(
            prefix=generated.prefix,
            key_hash=generated.key_hash,
            name=name,
            client_id=client_id or f"apikey-{generated.prefix}",
            tenant_id=tenant_id,
            roles=list(roles),
            owner_user_id=owner_user_id,
            created_at=_now(),
            expires_at=expires_at,
        )
        try:
            return await store.add(key), generated.full_key
        except ValueError:
            continue
    raise RuntimeError("Could not generate a unique API key prefix.")  # pragma: no cover


async def authenticate_api_key(store: ApiKeyStore, value: str | None) -> ApiKey | None:
    """The key behind ``value``, or ``None`` if it is missing, malformed, unknown, wrong,
    expired or revoked (the caller cannot tell which)."""
    parsed = parse_key(value) if value else None
    if parsed is None:
        return None
    prefix, secret = parsed
    key = await store.get_by_prefix(prefix)
    if not verify_secret(secret, key.key_hash if key is not None else None):
        return None
    if key is None or not _usable(key, _now()):
        return None
    return key


def builtin_api_key_principal(
    header: str = "X-API-Key",
    scheme: Literal["Bearer"] | None = None,
    *,
    store: ApiKeySource = None,
) -> Callable[..., Awaitable[CurrentPrincipal | None]]:
    """Principal dependency for built-in keys: a client principal, or ``None``.

    ``None`` (so 401 from ``require_permission``) for a missing, malformed, unknown,
    wrong-secret, expired or revoked key, always the same response. With ``scheme="Bearer"``
    the key is read from ``Authorization: Bearer fpm_...`` instead of ``header``.
    Combine with user auth through :func:`~fastapi_permission_management.first_principal`.
    """
    if scheme not in (None, "Bearer"):
        raise ValueError("scheme must be None (use the header) or 'Bearer'.")

    async def resolve(request: Request, session: Any, value: str | None) -> CurrentPrincipal | None:
        key_store = resolve_store(store, session)
        key = await authenticate_api_key(key_store, value)
        if key is None:
            return None
        now = _now()
        if key.last_used_at is None or now - key.last_used_at >= LAST_USED_THROTTLE:
            await key_store.touch(key.id, now)
            module = getattr(request.app.state, "permissions", None)
            if module is not None:
                await module.backend.commit(session)
        return CurrentPrincipal(
            client_id=key.client_id,
            tenant_id=key.tenant_id,
            roles=tuple(key.roles),
            claims={"api_key_id": key.id, "api_key_prefix": key.prefix},
        )

    if scheme == "Bearer":
        bearer = HTTPBearer(auto_error=False, scheme_name="ApiKeyBearer")

        async def bearer_dependency(
            request: Request,
            credentials: HTTPAuthorizationCredentials | None = Security(bearer),
            session: Any = Depends(_session_placeholder),
        ) -> CurrentPrincipal | None:
            return await resolve(request, session, credentials.credentials if credentials else None)

        return bearer_dependency

    header_scheme = APIKeyHeader(name=header, auto_error=False, scheme_name="ApiKeyHeader")

    async def header_dependency(
        request: Request,
        value: str | None = Security(header_scheme),
        session: Any = Depends(_session_placeholder),
    ) -> CurrentPrincipal | None:
        return await resolve(request, session, value)

    return header_dependency
