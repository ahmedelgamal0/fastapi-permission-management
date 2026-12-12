# Agent pipeline

```
 Issue ──label agent:implement──▶ Implementer agent ──▶ PR (claude/… branch, "Closes #N")
                                                         │
                     ┌───────────────────────────────────┼─────────────────────────┐
                     ▼                                   ▼                         ▼
                 CI (lint, mypy,                  Reviewer agent            You: "@claude …"
                 pytest 3.10–3.13, build)         (inline + verdict)        on the PR → implementer
                     │ fails on claude/*                                    revises the branch
                     ▼
                 CI fixer agent (≤3 attempts, then label needs-human)
                                                         │
                                        You review & merge ▼
                         main ──▶ Publish: tests → build → TestPyPI dev build
                         tag vX.Y.Z ──▶ Publish: PyPI + GitHub Release
```

| Stage | Workflow | Trigger | Can push code? |
|---|---|---|---|
| Implement | `claude.yml` | label `agent:implement` on an issue, or `@claude` in a comment | yes, to `claude/*` branches |
| Test | `ci.yml` | every PR and every push to main | no |
| Fix CI | `claude-ci-fix.yml` | CI failed on a `claude/*` PR | yes, to that branch, max 3 times |
| Review | `claude-review.yml` | PR opened or updated (not drafts) | no, comments only |
| Merge | **you** | — | — |
| Deploy | `publish.yml` | push to main → TestPyPI; tag `v*.*.*` → PyPI and a Release | — |

## Day-to-day
1. Open an issue with the **Feature / task** template and give it clear acceptance criteria.
2. Add the `agent:implement` label. A progress comment appears on the issue, then a PR.
3. Wait for CI and the reviewer's verdict. To ask for changes, comment `@claude please …` on the PR.
4. Merge when you're happy. A dev build goes to TestPyPI automatically.
5. To release: `git tag v0.1.0 && git push origin v0.1.0`.

## One-time setup
1. **Claude GitHub App and token:** in Claude Code, inside this repo, run `/install-github-app`. It installs the app and stores `CLAUDE_CODE_OAUTH_TOKEN`, or `ANTHROPIC_API_KEY` if you choose API billing, as a repo secret. The workflows accept either one.
2. **Trusted publishers:** add a *pending publisher* on https://test.pypi.org/manage/account/publishing/ and on https://pypi.org/manage/account/publishing/ with:
   - project `fastapi-permission-management`, owner `ahmedelgamal0`, repo `fastapi-permission-management`
   - workflow `publish.yml`, environment `testpypi` (TestPyPI) or `pypi` (PyPI)
3. **Environments:** the repo's Settings → Environments has `testpypi` and `pypi`. Add yourself as a required reviewer on `pypi` for a final approval step before each release. Note that environment protection rules need GitHub Pro/Team on private repos.
4. **Branch protection** on `main` (require PRs and passing CI) needs GitHub Pro/Team for private repos. Without it, the "only humans merge" rule is enforced by the agents' tool permissions and CLAUDE.md, not by GitHub.
