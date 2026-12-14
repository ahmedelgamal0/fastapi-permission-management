"""API keys as client principals: adapt your own keys (mode A) or use built-in ones (mode B).

The SQLAlchemy store lives in ``fastapi_permission_management.api_keys.sqlalchemy`` so that
importing this package never imports SQLAlchemy.
"""

from fastapi_permission_management.api_keys.adapter import (
    api_key_principal_from,
    grant_client_permissions,
)
from fastapi_permission_management.api_keys.builtin import (
    ApiKeySource,
    authenticate_api_key,
    builtin_api_key_principal,
    create_api_key,
)
from fastapi_permission_management.api_keys.router import (
    ApiKeyCreatedDto,
    ApiKeyCreateDto,
    ApiKeyDto,
    api_keys_router,
)
from fastapi_permission_management.api_keys.store import ApiKey, ApiKeyStore, InMemoryApiKeyStore
from fastapi_permission_management.principals import first_principal

__all__ = [
    "ApiKey",
    "ApiKeyCreateDto",
    "ApiKeyCreatedDto",
    "ApiKeyDto",
    "ApiKeySource",
    "ApiKeyStore",
    "InMemoryApiKeyStore",
    "api_key_principal_from",
    "api_keys_router",
    "authenticate_api_key",
    "builtin_api_key_principal",
    "create_api_key",
    "first_principal",
    "grant_client_permissions",
]
