# fastapi-permission-management

Roles and permissions for FastAPI in the style of the ABP Framework. Permissions are defined in code as groups and trees, and grants are stored per role, user or client, with optional multi-tenancy. Endpoints are protected with a dependency, and an optional router provides the management API. Plug in your existing auth through a single dependency.

> Status: early development. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

```python
@app.post("/books", dependencies=[Depends(require_permission("BookStore.Books.Create"))])
async def create_book(...): ...
```

## Development
```bash
uv sync --all-extras
uv run ruff check . && uv run mypy && uv run pytest
```

## How this repo is built
Work flows through an agent pipeline on GitHub Actions; see [docs/PIPELINE.md](docs/PIPELINE.md).
