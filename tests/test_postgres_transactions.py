"""PostgreSQL-only behaviour: a failed statement aborts the whole open transaction.

SQLite lets a transaction carry on after a unique violation; PostgreSQL answers every later
statement with ``current transaction is aborted``. The stores' idempotent writes must therefore
run in a SAVEPOINT. These tests need ``POSTGRES_URL`` and skip without it.
"""

from __future__ import annotations

import pytest
from backend_conformance import BACKENDS

from fastapi_permission_management.stores import PermissionGrant, Role
from fastapi_permission_management.stores.piccolo.stores import PiccoloPermissionGrantStore
from fastapi_permission_management.stores.sqlalchemy.stores import SqlAlchemyPermissionGrantStore
from fastapi_permission_management.stores.tortoise.stores import TortoisePermissionGrantStore

# backend name -> (grant store class, the pre-check ``add`` makes before inserting)
BACKEND_PRECHECKS: dict[str, tuple[type, str]] = {
    "sqlalchemy-postgres": (SqlAlchemyPermissionGrantStore, "is_granted"),
    "sqlmodel-postgres": (SqlAlchemyPermissionGrantStore, "is_granted"),
    "tortoise-postgres-transactions": (TortoisePermissionGrantStore, "_exists"),
    "piccolo-postgres-transactions": (PiccoloPermissionGrantStore, "_exists"),
}


@pytest.mark.parametrize("name", list(BACKEND_PRECHECKS))
async def test_duplicate_add_inside_a_transaction_keeps_it_usable(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_class, precheck = BACKEND_PRECHECKS[name]
    grant = PermissionGrant("Book.Books", "R", "editor", None)
    other = PermissionGrant("Book.Other", "R", "editor", None)

    async def _free(*_: object, **__: object) -> bool:
        return False

    async with BACKENDS[name]() as handle:
        async with handle.open_ctx() as ctx:
            store = handle.backend.grant_store(ctx)
            assert await store.add(grant) is True

            # Simulate losing a race: the existence pre-check says "free", so the INSERT really
            # runs and violates the unique constraint (which aborts a PostgreSQL transaction).
            with monkeypatch.context() as patch:
                patch.setattr(store_class, precheck, _free)
                assert await store.add(grant) is False

            # The transaction still works and keeps what it wrote before the violation.
            assert await store.add(other) is True
            await handle.backend.role_store(ctx).add(Role(name="after-violation"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            stored = await handle.backend.grant_store(ctx).get_grants("R", "editor", None)
            assert sorted(g.name for g in stored) == ["Book.Books", "Book.Other"]
            roles = await handle.backend.role_store(ctx).list(None)
            assert [r.name for r in roles] == ["after-violation"]


@pytest.mark.parametrize("name", list(BACKEND_PRECHECKS))
async def test_duplicate_role_update_inside_a_transaction_keeps_it_usable(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _free(*_: object, **__: object) -> bool:
        return False

    async with BACKENDS[name]() as handle:
        async with handle.open_ctx() as ctx:
            roles = handle.backend.role_store(ctx)
            await roles.add(Role(name="alpha"))
            beta = await roles.add(Role(name="beta"))

            # Simulate losing a race: the name pre-check says "free", so the UPDATE really runs
            # and violates the unique constraint (which aborts a PostgreSQL transaction).
            with monkeypatch.context() as patch:
                patch.setattr(type(roles), "_name_taken", _free)
                with pytest.raises(ValueError, match="already exists"):
                    await roles.update(Role(name="alpha", id=beta.id))

            # The transaction still works and keeps what it wrote before the violation.
            await roles.add(Role(name="gamma"))
            await handle.backend.commit(ctx)
        async with handle.open_ctx() as ctx:
            stored = await handle.backend.role_store(ctx).list(None)
            assert [r.name for r in stored] == ["alpha", "beta", "gamma"]
