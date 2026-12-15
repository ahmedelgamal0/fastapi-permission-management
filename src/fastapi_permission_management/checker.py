"""The permission checker (ABP evaluation rules)."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from fastapi_permission_management.cache import PermissionCache
from fastapi_permission_management.definition_manager import PermissionDefinitionManager
from fastapi_permission_management.definitions import MultiTenancySide, PermissionDefinition
from fastapi_permission_management.principal import CurrentPrincipal
from fastapi_permission_management.value_providers import (
    PermissionGrantResult,
    PermissionValueProvider,
)


def _side_matches(definition: PermissionDefinition, tenant_id: str | None) -> bool:
    side = definition.multi_tenancy_side
    if side is MultiTenancySide.HOST:
        return tenant_id is None
    if side is MultiTenancySide.TENANT:
        return tenant_id is not None
    return True


class PermissionChecker:
    """Evaluates permissions through an ordered chain of value providers.

    Rules: the permission must be defined (else ``PermissionNotDefinedError``),
    enabled and match the tenancy side; its parent must be granted too; any
    ``PROHIBITED`` result denies, otherwise any ``GRANTED`` grants.
    """

    def __init__(
        self,
        definitions: PermissionDefinitionManager,
        providers: Sequence[PermissionValueProvider],
        cache: PermissionCache | None = None,
    ) -> None:
        self._definitions = definitions
        self._providers = list(providers)
        self._cache = cache

    async def is_granted(self, principal: CurrentPrincipal, name: str) -> bool:
        return (await self.is_granted_many(principal, [name]))[name]

    async def is_granted_many(
        self, principal: CurrentPrincipal, names: Collection[str]
    ) -> dict[str, bool]:
        """Check many permissions with one batched store query per provider key."""
        requested = list(dict.fromkeys(names))
        # Resolve every name first so an undefined one raises before any I/O.
        chains = {n: self._chain(self._definitions.get(n)) for n in requested}

        # A name is eligible only if it and every ancestor is enabled and side-matching.
        eligible = {
            n: all(d.is_enabled and _side_matches(d, principal.tenant_id) for d in chain)
            for n, chain in chains.items()
        }
        to_query = {d.name for n, chain in chains.items() if eligible[n] for d in chain}

        decided = await self._evaluate(principal, to_query)
        return {
            n: eligible[n] and all(decided.get(d.name, False) for d in chains[n]) for n in requested
        }

    async def get_granted_names(self, principal: CurrentPrincipal) -> set[str]:
        """Every defined permission that is granted to ``principal``.

        Built on :meth:`is_granted_many` over all definitions, so the cache is used and
        every rule (enabled, tenancy side, parent, prohibition, orphaned roles) applies.
        """
        names = [d.name for d in self._definitions.get_all()]
        results = await self.is_granted_many(principal, names)
        return {n for n, granted in results.items() if granted}

    @staticmethod
    def _chain(definition: PermissionDefinition) -> list[PermissionDefinition]:
        chain: list[PermissionDefinition] = []
        current: PermissionDefinition | None = definition
        while current is not None:
            chain.append(current)
            current = current.parent
        return chain

    async def _evaluate(self, principal: CurrentPrincipal, names: set[str]) -> dict[str, bool]:
        if not names:
            return {}
        granted: set[str] = set()
        prohibited: set[str] = set()
        for provider in self._providers:
            results = await provider.check_many(principal, names, self._cache)
            for name, result in results.items():
                if result is PermissionGrantResult.GRANTED:
                    granted.add(name)
                elif result is PermissionGrantResult.PROHIBITED:
                    prohibited.add(name)
        return {n: n in granted and n not in prohibited for n in names}
