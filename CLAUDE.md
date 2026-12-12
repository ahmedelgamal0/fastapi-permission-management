# fastapi-permission-management

ABP-Framework-style roles and permissions for FastAPI: permissions defined in code, grants stored per provider (role / user / client), a chain of value providers, declarative endpoint protection and an optional management API.

**The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Read it before changing code, and follow it. If an issue conflicts with it, say so in the PR instead of silently diverging.**

## Commands
```bash
uv sync --all-extras          # install (dev group included by default)
uv run ruff check . && uv run ruff format --check .
uv run mypy                   # strict, src/ only
uv run pytest                 # with coverage
```
All four must pass before you push. CI runs the same commands on Python 3.10–3.13.

## Code rules
- Python 3.10+, full type hints, `mypy --strict` clean. Public API is re-exported from `fastapi_permission_management/__init__.py`.
- Async everywhere I/O happens (stores, cache, checker). No sync DB calls.
- Store access goes through the protocols in `stores/base.py`; the checker and manager never import SQLAlchemy directly.
- Tenancy: `tenant_id: str | None` everywhere; `None` means host.
- Permission names are dotted strings (`Group.Entity.Action`). Unknown names raise `PermissionNotDefinedError`.
- Every behaviour change ships with tests. Use the in-memory stores for logic tests and SQLite (aiosqlite) for SQLAlchemy store tests.
- Keep dependencies minimal. Adding a runtime dependency needs a justification in the PR body.

## Agent workflow (GitHub Actions pipeline)
1. **Implementer** (an issue labeled `agent:implement`, or `@claude` in a comment): work on a `claude/` branch, implement only what the issue asks, and run all four checks. Then open a PR with `gh pr create` whose body contains `Closes #<issue>`, a summary, and how it was tested.
2. **CI** runs lint, types and tests. If it fails on a `claude/` branch, the **CI fixer** agent pushes a fix, at most 3 attempts. After that a human takes over.
3. **Reviewer** comments on every PR: correctness against ARCHITECTURE.md, missing tests, security (authorization bypasses, tenant leaks) and API ergonomics.
4. Address review comments when asked with `@claude` on the PR.
5. **Only humans merge PRs and push release tags.** Agents must never merge, push to `main`, create tags, or edit `.github/workflows/`.
6. A merge to `main` publishes a dev build to TestPyPI. A `vX.Y.Z` tag publishes to PyPI and creates a GitHub Release.

Commit messages: imperative mood, with a conventional prefix (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). Do not add AI attribution trailers.
