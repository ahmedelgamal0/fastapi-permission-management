"""Guard for the private Tortoise API the store's SAVEPOINT support relies on."""

from __future__ import annotations

import pytest

pytest.importorskip("tortoise")


def test_connection_clients_still_expose_in_transaction() -> None:
    # TortoiseStore._savepoint calls ``connection._in_transaction()``. If a Tortoise upgrade
    # removes or renames it, fail here (and loudly) rather than only on PostgreSQL.
    from tortoise.backends.base.client import BaseDBAsyncClient

    assert callable(getattr(BaseDBAsyncClient, "_in_transaction", None)), (
        "tortoise-orm no longer provides BaseDBAsyncClient._in_transaction; "
        "update TortoiseStore._savepoint and the tortoise-orm version range in pyproject.toml"
    )
