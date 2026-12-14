# Protecting routes

```python
@app.post("/books", dependencies=[Depends(require_permission(Perms.BOOKS_CREATE))])
async def create_book(): ...


@app.get("/books/export")  # decorator form, placed below the route decorator
@permission_required(Perms.BOOKS, Perms.BOOKS_CREATE, require_all=False)
async def export(): ...
```

`require_permission` returns the principal, so it can also be used as a parameter dependency. It answers 401 without an authenticated principal and 403 when the check fails.

## Service checks

In service code use the checker:

```python
async def view(principal=Depends(current_principal), checker=Depends(get_permission_checker)):
    can_create = await checker.is_granted(principal, Perms.BOOKS_CREATE)
```

## Startup scan

Routes are scanned for undefined permission names in the app lifespan. If you run with `lifespan="off"`, or use a `TestClient` without a `with` block (no lifespan runs), call it yourself:

```python
perms.validate_routes(app)  # raises RoutePermissionError naming every bad route
```

## Mounted sub-apps

A sub-app mounted with `app.mount(...)` does not inherit `dependency_overrides` or `app.state`. Call `setup_permissions` on the sub-app too (with its own or the same providers).
