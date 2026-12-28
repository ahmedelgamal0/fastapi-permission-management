# Contributing

Thanks for taking a look. The rules are short and CI enforces most of them.

## Set up

Python 3.10 or newer, and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/ahmedelgamal0/fastapi-permission-management
cd fastapi-permission-management
uv sync --all-extras
```

`--all-extras` installs every backend and integration, which is what CI tests against. If you only care about one backend, a plain `uv sync` plus that extra is enough to run its tests.

## Run the checks

CI runs exactly these, and nothing merges without them:

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

- `uv run ruff format .` (no `--check`) rewrites files.
- `uv run mypy` is `strict` over `src` only; tests are not type-checked.
- `pytest` reports coverage and enforces a floor set by `--cov-fail-under` in `pyproject.toml`. The floor is a point below what CI reaches today, so a small change does not trip it. Because the floor lives in `addopts`, a run over a subset of the suite will fail it; use `uv run pytest tests/test_checker.py --cov-fail-under=0` when you only want one file.

## Run against the real backends

Most of the suite uses SQLite and the in-memory store. The PostgreSQL and MongoDB suites skip unless their URL is set, so CI starts both servers before `pytest`. To do the same locally with Docker:

```bash
# PostgreSQL 16: the SQL backends' conformance tests also run here
docker run -d --name fpm-postgres -p 5432:5432 \
  -e POSTGRES_USER=fpm -e POSTGRES_PASSWORD=fpm -e POSTGRES_DB=fpm postgres:16
export POSTGRES_URL="postgresql+asyncpg://fpm:fpm@localhost:5432/fpm"

# MongoDB 7 as a single-node replica set, so multi-document transactions work
docker run -d --name fpm-mongo -p 27017:27017 mongo:7 --replSet rs0 --bind_ip_all
docker exec fpm-mongo mongosh --quiet --eval "rs.initiate({_id: 'rs0', members: [{_id: 0, host: 'localhost:27017'}]})"
export MONGODB_URL="mongodb://localhost:27017/?replicaSet=rs0&directConnection=true"

uv run pytest
```

Tests that need a server skip when the variable is missing, so a plain `uv run pytest` is still a valid run. Tear the containers down with `docker rm -f fpm-postgres fpm-mongo`.

## Branches and pull requests

- Branch from `main`, one topic per branch, and keep the pull request to one reviewable change.
- Titles follow the history: `feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`, with `!` for a breaking change (`feat!:`).
- Fill in the pull request template: `Closes #N`, a summary, and how you tested it. Reference the issue you are closing in the body so it closes on merge.
- Every PR runs lint, `mypy`, the test matrix (3.10 to 3.14) against SQLite, PostgreSQL and MongoDB, a strict `mkdocs build`, and a package build with `twine check`. All of them must be green.
- Keep `CHANGELOG.md` current: add your change under `[Unreleased]` in the right section (Added, Changed, Fixed, Security). It moves to a version heading at release time.
- Only a human merges, and nothing is published until a version tag is pushed. Please do not bump the version in a pull request.

## This repo runs an agent pipeline

Work here flows through AI agents on GitHub Actions, with a human merge at the end:

| Stage | Workflow | Trigger |
| --- | --- | --- |
| Implement | `claude.yml` | the `agent:implement` label on an issue, or `@claude` in a comment |
| Test | `ci.yml` | every pull request and every push to `main` |
| Fix CI | `claude-ci-fix.yml` | CI failed on a `claude/*` branch (at most 3 attempts) |
| Review | `claude-review.yml` | a pull request is opened or updated |
| Merge | you | - |
| Publish | `publish.yml` | a `v*.*.*` tag: PyPI and a GitHub Release |

The full description, including the one-time setup (Claude GitHub App, PyPI trusted publisher, the `pypi` environment), is in [`docs/PIPELINE.md`](docs/PIPELINE.md). Contributions written by a person are welcome on the same terms: open an issue or a pull request, and the same CI and review apply.

## Reporting a security problem

Do not open a public issue. See [`SECURITY.md`](SECURITY.md).
