# Defining permissions

Subclass `PermissionDefinitionProvider`, as ABP's `PermissionDefinitionProvider`. Names are dotted strings (`Group.Entity.Action`); an undefined name raises `PermissionNotDefinedError`.

```python
from fastapi_permission_management import MultiTenancySide, PermissionDefinitionProvider


class Perms:  # constants avoid typos
    BOOKS = "BookStore.Books"
    BOOKS_CREATE = "BookStore.Books.Create"
    BOOKS_DELETE = "BookStore.Books.Delete"


class BookStorePermissions(PermissionDefinitionProvider):
    def define(self, ctx):
        group = ctx.add_group("BookStore", display_name="Book Store")
        books = group.add_permission(Perms.BOOKS)
        books.add_child(Perms.BOOKS_CREATE)
        books.add_child(Perms.BOOKS_DELETE, multi_tenancy_side=MultiTenancySide.HOST)
```

## Evaluation rules

As in ABP:

- A permission must be defined and enabled (`is_enabled`).
- Its multi-tenancy side must match the context (see [Multi-tenancy](multi-tenancy.md)).
- Its parent must also be granted.
- Any prohibition denies, otherwise any grant allows. The chain order is User, Role, Client.
