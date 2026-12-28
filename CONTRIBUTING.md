# Contributing

Thanks for considering a contribution. This is an alpha project; reproducible
bug reports, focused fixes, documentation corrections and tests are welcome.

## Development setup

Requires Python 3.10–3.13.

```bash
python -m venv .gwenv
# Windows: .gwenv\Scripts\activate
# macOS/Linux: source .gwenv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
```

You do **not** need a real model API key to run the test suite or the smoke
check. Tests use temporary SQLite and local mock upstreams. For manual UI testing,
use a temporary database outside the project or accept that a local
`gateway.db`/`admin_key.txt` will be created; both are ignored by Git.

## Checks before opening a PR

```bash
python -m pytest -q --cov=gateway --cov-report=term-missing
python -m ruff check gateway tests scripts
python -m bandit -c pyproject.toml -q -r gateway -ll
python -m pip_audit -r requirements.txt --progress-spinner off
python scripts/smoke_check.py
python scripts/check_release.py
```

`check_release.py` requires a Git checkout (it inspects the index and current
branch history). It deliberately fails if local keys, databases, logs, private
license tooling or thesis/template files are tracked.

## Pull request guidelines

- Keep changes focused and explain the problem, behavior and trade-offs.
- Add or update tests for behavior changes, especially security, auth, MCP
  policy, streaming accounting and multi-tenant boundaries.
- Update `README.md`, `docs/` and `CHANGELOG.md` when user-visible behavior,
  configuration, dependencies or the public API changes.
- Do not commit generated databases, logs, caches, local environment files,
  exported reports, real credentials or personal documents.
- Do not weaken security defaults or disable tests/scanners without explaining
  the reason in the PR.
- Never paste real secrets, tokens or customer data in Issues/PRs. See
  [`SECURITY.md`](SECURITY.md) for private reporting.

## Coding style

- Python 3.10+ compatible syntax; the project is pinned to an audited set of
  dependencies in `requirements.txt`.
- Ruff config lives in `pyproject.toml`; the baseline enables `E4/E7/E9/F/B`
  (bug-prone rules) with `B008` ignored for FastAPI dependency defaults. Keep
  `ruff check gateway tests scripts` green.
- Prefer small, explicit functions and tests that use real local components
  (temp DB, local mock HTTP/provider) rather than oversized mocks. Verify data
  leaves are backed by real fields; do not fabricate UI status.
- Keep documentation truthful: clearly distinguish tested/mock behavior from
  real-provider or production validation.

## Commit and license

By contributing, you agree that your contribution is licensed under the
project's [MIT License](LICENSE). No separate CLA or DCO is required at this
stage. Be respectful and constructive in reviews and issue discussions.
