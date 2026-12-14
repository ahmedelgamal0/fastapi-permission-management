"""Runs the backend contract against every backend registered in ``backend_conformance``."""

from __future__ import annotations

from typing import Any

import pytest
from backend_conformance import BackendContract
from fastapi import FastAPI

from fastapi_permission_management import InMemoryBackend, setup_permissions
from fastapi_permission_management.stores.sqlalchemy import SqlAlchemyBackend


class TestBackendContract(BackendContract):
    """Inherits one test per contract case, parametrized over ``BACKENDS``."""


async def _principal() -> None:
    return None


def test_default_backend_requires_a_session_dependency() -> None:
    with pytest.raises(ValueError, match="session_dependency"):
        setup_permissions(FastAPI(), [], principal_dependency=_principal)


def test_session_dependency_is_optional_for_other_backends() -> None:
    module = setup_permissions(
        FastAPI(), [], principal_dependency=_principal, backend=InMemoryBackend()
    )
    assert isinstance(module.backend, InMemoryBackend)


def test_default_backend_is_sqlalchemy() -> None:
    async def get_db() -> Any:
        yield None

    module = setup_permissions(
        FastAPI(), [], principal_dependency=_principal, session_dependency=get_db
    )
    assert isinstance(module.backend, SqlAlchemyBackend)


def test_sqlalchemy_backend_rejects_a_missing_session() -> None:
    with pytest.raises(TypeError, match="AsyncSession"):
        SqlAlchemyBackend().grant_store(None)  # type: ignore[arg-type]
