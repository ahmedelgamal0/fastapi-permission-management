"""``@permission_required`` for route functions."""

from __future__ import annotations

import functools
import inspect
import typing
from collections.abc import Callable
from typing import Any, TypeVar

from fastapi import Depends

from fastapi_permission_management.dependencies import require_permission

F = TypeVar("F", bound=Callable[..., Any])

_PARAM = "_permission_check"


def permission_required(*names: str, require_all: bool = True) -> Callable[[F], F]:
    """Protect a route function; equivalent to ``Depends(require_permission(...))``.

    Apply it *below* the route decorator::

        @app.post("/books")
        @permission_required("Book.Create")
        async def create_book(): ...
    """
    requirement = require_permission(*names, require_all=require_all)

    def decorate(func: F) -> F:
        try:
            hints = typing.get_type_hints(func, include_extras=True)
        except Exception:  # unresolved forward references: keep the raw annotations
            hints = {}
        sig = inspect.signature(func)
        params = [
            p.replace(annotation=hints[p.name]) if p.name in hints else p
            for p in sig.parameters.values()
        ]
        check = inspect.Parameter(
            _PARAM, inspect.Parameter.KEYWORD_ONLY, default=Depends(requirement), annotation=Any
        )
        # Keyword-only params must come before **kwargs.
        if params and params[-1].kind is inspect.Parameter.VAR_KEYWORD:
            params.insert(len(params) - 1, check)
        else:
            params.append(check)

        wrapper: Callable[..., Any]
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                kwargs.pop(_PARAM, None)
                return await func(*args, **kwargs)

            wrapper = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                kwargs.pop(_PARAM, None)
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        new_sig = sig.replace(
            parameters=params, return_annotation=hints.get("return", sig.return_annotation)
        )
        setattr(wrapper, "__signature__", new_sig)  # noqa: B010
        wrapper.__annotations__ = {**hints, _PARAM: Any}
        return typing.cast(F, wrapper)

    return decorate
