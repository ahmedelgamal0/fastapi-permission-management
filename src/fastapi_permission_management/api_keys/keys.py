"""API key format: ``fpm_<prefix>_<secret>``; only a SHA-256 hash of the secret is stored."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import string
from dataclasses import dataclass

KEY_MARKER = "fpm"
PREFIX_LENGTH = 8
_ALPHABET = string.ascii_letters + string.digits


@dataclass(frozen=True)
class GeneratedKey:
    """A fresh key. ``full_key`` is shown to the caller once and never stored."""

    prefix: str
    key_hash: str
    full_key: str


def hash_secret(secret: str) -> str:
    """SHA-256 hex digest. The secret has 256 bits of entropy, so a slow hash adds nothing."""
    return hashlib.sha256(secret.encode()).hexdigest()


def generate_key() -> GeneratedKey:
    prefix = "".join(secrets.choice(_ALPHABET) for _ in range(PREFIX_LENGTH))
    secret = secrets.token_urlsafe(32)
    return GeneratedKey(prefix, hash_secret(secret), f"{KEY_MARKER}_{prefix}_{secret}")


def parse_key(value: str) -> tuple[str, str] | None:
    """Split ``fpm_<prefix>_<secret>`` into ``(prefix, secret)``; ``None`` if malformed."""
    parts = value.split("_", 2)
    if len(parts) != 3 or parts[0] != KEY_MARKER or not parts[1] or not parts[2]:
        return None
    return parts[1], parts[2]


_DUMMY_HASH = hash_secret("not-a-real-key")


def verify_secret(secret: str, key_hash: str | None) -> bool:
    """Constant-time check; with ``key_hash=None`` it still compares, then returns False."""
    expected = key_hash if key_hash is not None else _DUMMY_HASH
    ok = hmac.compare_digest(hash_secret(secret), expected)
    return ok and key_hash is not None
