import pytest

from fastapi_permission_management import (
    DuplicatePermissionError,
    MultiTenancySide,
    PermissionDefinitionContext,
    PermissionDefinitionManager,
    PermissionDefinitionProvider,
    PermissionNotDefinedError,
)


class BookStore(PermissionDefinitionProvider):
    def define(self, ctx: PermissionDefinitionContext) -> None:
        g = ctx.add_group("BookStore", display_name="Book Store")
        books = g.add_permission("BookStore.Books", display_name="Books")
        books.add_child("BookStore.Books.Create")
        delete = books.add_child("BookStore.Books.Delete", multi_tenancy_side=MultiTenancySide.HOST)
        delete.add_child("BookStore.Books.Delete.Hard", is_enabled=False)


class Other(PermissionDefinitionProvider):
    def __init__(self, name: str, group: str = "Other") -> None:
        self.name = name
        self.group = group

    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.add_group(self.group).add_permission(self.name)


class Extender(PermissionDefinitionProvider):
    def __init__(self, name: str) -> None:
        self.name = name

    def define(self, ctx: PermissionDefinitionContext) -> None:
        ctx.get_group("Shared").add_permission(self.name)


def test_nested_children_resolve_parent() -> None:
    mgr = PermissionDefinitionManager([BookStore()])
    books = mgr.get("BookStore.Books")
    create = mgr.get("BookStore.Books.Create")
    hard = mgr.get("BookStore.Books.Delete.Hard")
    assert books.parent is None
    assert create.parent is books
    assert hard.parent is mgr.get("BookStore.Books.Delete")
    assert books.children == [create, mgr.get("BookStore.Books.Delete")]


def test_get_all_is_flattened_and_groups_listed() -> None:
    mgr = PermissionDefinitionManager([BookStore()])
    assert [p.name for p in mgr.get_all()] == [
        "BookStore.Books",
        "BookStore.Books.Create",
        "BookStore.Books.Delete",
        "BookStore.Books.Delete.Hard",
    ]
    assert [g.name for g in mgr.get_groups()] == ["BookStore"]
    assert mgr.get_groups()[0].display_name == "Book Store"


def test_unknown_name() -> None:
    mgr = PermissionDefinitionManager([BookStore()])
    with pytest.raises(PermissionNotDefinedError) as exc:
        mgr.get("Nope")
    assert exc.value.name == "Nope"
    assert mgr.get_or_none("Nope") is None
    assert mgr.get_or_none("BookStore.Books") is not None


def test_duplicate_across_providers() -> None:
    with pytest.raises(DuplicatePermissionError):
        PermissionDefinitionManager([Other("X.Y", "G1"), Other("X.Y", "G2")])


def test_duplicate_via_shared_group() -> None:
    with pytest.raises(DuplicatePermissionError):
        PermissionDefinitionManager([Other("A", "Shared"), Extender("A")])


def test_providers_extend_same_group_via_get_group() -> None:
    mgr = PermissionDefinitionManager([Other("Shared.A", "Shared"), Extender("Shared.B")])
    assert [g.name for g in mgr.get_groups()] == ["Shared"]
    assert [p.name for p in mgr.get_all()] == ["Shared.A", "Shared.B"]


def test_permission_name_may_equal_group_name() -> None:
    mgr = PermissionDefinitionManager([Other("Same", "Same")])
    assert [g.name for g in mgr.get_groups()] == ["Same"]
    assert mgr.get("Same").name == "Same"


def test_duplicate_across_groups() -> None:
    class Dup(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            ctx.add_group("A").add_permission("P")
            ctx.add_group("B").add_permission("P")

    with pytest.raises(DuplicatePermissionError):
        PermissionDefinitionManager([Dup()])


def test_duplicate_child_name_within_tree() -> None:
    class Dup(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            p = ctx.add_group("A").add_permission("P")
            p.add_child("P.C")
            p.add_child("P.C")

    with pytest.raises(DuplicatePermissionError):
        PermissionDefinitionManager([Dup()])


def test_duplicate_group_name_and_get_group() -> None:
    ctx = PermissionDefinitionContext()
    group = ctx.add_group("A")
    assert ctx.get_group("A") is group
    with pytest.raises(DuplicatePermissionError):
        ctx.add_group("A")
    with pytest.raises(KeyError):
        ctx.get_group("missing")


def test_children_inherit_nothing() -> None:
    class P(PermissionDefinitionProvider):
        def define(self, ctx: PermissionDefinitionContext) -> None:
            parent = ctx.add_group("G").add_permission(
                "G.P", multi_tenancy_side=MultiTenancySide.HOST, is_enabled=False
            )
            parent.add_child("G.P.C")

    mgr = PermissionDefinitionManager([P()])
    parent, child = mgr.get("G.P"), mgr.get("G.P.C")
    assert parent.multi_tenancy_side is MultiTenancySide.HOST
    assert not parent.is_enabled
    assert child.multi_tenancy_side is MultiTenancySide.BOTH
    assert child.is_enabled


def test_defaults() -> None:
    mgr = PermissionDefinitionManager([Other("X")])
    perm = mgr.get("X")
    assert perm.multi_tenancy_side is MultiTenancySide.BOTH
    assert perm.is_enabled
    assert perm.display_name is None
