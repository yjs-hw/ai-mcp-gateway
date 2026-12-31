# AI MCP Gateway 0.3.1-alpha — Release Notes

Release date: 2026-12-31
Code commit: `77b505e` · Tag: `v0.3.1-alpha`

This patch release follows up the 0.3.0-alpha hardening release with real
PostgreSQL upgrade verification, a PostgreSQL schema-width fix, and new CI jobs
that run official Redis 7, PostgreSQL 16 and a real Docker image build. It does
not contain API keys, credentials, databases or private license material.

## Highlights

- **PostgreSQL upgrade and read/write verified**: an isolated PostgreSQL 16.16
  instance was initialized with the 0.2.0-alpha schema and seed data, then
  started with 0.3.1-alpha. Existing rows were preserved, new columns were
  added, migrations re-ran idempotently, and authenticated admin/tenant HTTP
  requests worked against the upgraded database.
- **Real bug found and fixed**: `tool_registry.name` had already been widened to
  128 characters for external MCP tools, but `approval_tickets.tool_name` and
  `audit_logs.tool_name` were still `varchar(64)`. PostgreSQL rejected 65–128
  character tool names with `StringDataRightTruncation` during approval-ticket
  and audit writes (SQLite did not expose this because it does not enforce
  `varchar` lengths). Both columns and the PostgreSQL migration now widen to
  `varchar(128)`, with regression tests and live PG writes for 91–94-character
  names.
- **Official Redis 7 + PostgreSQL 16 CI integration**: a new `infra` job uses
  `postgres:16` and `redis:7` service containers and runs
  `scripts/verify_infra.py`. It verifies PostgreSQL startup, admin/tenant API
  flows, long-name writes in five tables, Redis 7 `SET NX`, atomic Lua `GET+DEL`,
  fixed-window `INCR` TTL, `INCRBYFLOAT`, and configured `KVStore` selection.
- **Real Docker build verified in CI**: a new `docker` job builds the image from
  `python:3.12-slim`, runs a container with generated keys and persistent data
  directory, waits for `/health`, and asserts the 0.3.1-alpha version.
- **Helm chart lint/template verified locally**: Helm 3.21.3 `lint` passed and
  default plus `values-portable.yaml` rendered successfully.

## Security / hygiene

- `.dockerignore` and `.gitignore` now also exclude `admin_auditor_key.txt`,
  `model_key*.txt`, `github_token*.txt`, `github_deploy_key*` and
  `github_known_hosts*`; the release-hygiene test asserts the container-context
  exclusions.
- L1 was re-run on commit `77b505e`: **43 pass / 0 fail / 2 blocked / 45 total**.
  Scenarios 1 (real DeepSeek model), 2 (official MCP + model-initiated tool) and
  4 (key rotation + shared Memurai instances) pass. Scenario 3 remains `partial`:
  `httpbin.org` and `httpbingo.org` both return HTTP 403 for redirect-to-loopback
  requests (their own anti-SSRF policy), and no local Ollama model was available.
  The gateway's redirect-target rejection is independently exercised by the
  local 302 fault-injection check (S3-06).

## Verification summary

- L0 offline regression: **740 passed**; coverage total **78.20%**, security
  **87.08%**, mcp **80.83%** — all thresholds pass. Ruff, Bandit (medium/high 0),
  `pip-audit` and offline smoke passed locally.
- GitHub Actions CI run
  [#6](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/52952950987):
  **success**, all **7 jobs** passed — Python 3.10–3.13 tests, quality gates,
  PostgreSQL 16 + official Redis 7 integration, and Docker build + container
  smoke.
- L1 report: generated at `2026-12-31T11:07:49+00:00` from commit `77b505e`;
  detailed evidence is in `docs/live_verify_report.md` / `.json` and
  `docs/quality_baseline.md` section 9 (Chinese detailed records; this release
  note and README summarize in English).

## Upgrading

- Existing PostgreSQL deployments receive the `approval_tickets.tool_name` and
  `audit_logs.tool_name` widening automatically on startup; restart once after
  deploying 0.3.1-alpha.
- The version is now `0.3.1-alpha` in MCP client/server info and release checks.

## Not verified / known limitations

- Local Ollama allowlist (`S3-08`) and public `httpbin.org` 302 (`S3-05`) remain
  blocked for the reasons above; neither is represented as a pass.
- Helm **cluster install** was not run (only Helm 3.21.3 lint/template). Docker
  **Compose full-stack** deployment was not run; CI verifies the image build,
  single-container health, and separate PostgreSQL/Redis service integration.
- Official Redis 7 was exercised by the CI integration script and service
  container; the L1 multi-process scenario 4 still used Memurai 4.1.2 (Redis
  7.2.5 API compatible), not an official Redis server.
- Full L1 was not run against PostgreSQL; PostgreSQL was verified by the upgrade
  run and the CI integration script.
- Provider invoice amounts are not read automatically; L1 checks gateway
  bookkeeping against provider usage × configured test price.
- Production traffic, independent security audit, full multi-instance state
  migration, A2A/task suspension, concurrent/tool-level idempotency, complete
  Streamable HTTP MCP sessions/SSE, stdio pooling, external MCP write diff
  preview and complete tenant-admin read scoping remain open. See
  `docs/quality_baseline.md` section 9 and section 2 of
  `docs/security_hardening_round3.md`.
