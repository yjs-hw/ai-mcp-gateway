# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/) for public releases; the first public
preview is an alpha and may change behavior between alpha releases.

## [0.3.3-alpha] - 2027-01-01

Tenant-admin read isolation and Streamable HTTP MCP sessions/SSE.

### Security

- `tenant_admin` read scope is now enforced end to end:
  global configuration/operations read endpoints (`/admin/channels`,
  `/admin/tools`, `/admin/mcp_servers`, `/admin/users`, `/admin/dashboard`,
  `/admin/overview`, `/admin/classified`, `/admin/policy/export`,
  `/admin/audit/verify`, `/admin/selfcheck`, `/admin/security/encryption`,
  `/admin/profiles`, `/admin/profile`, `/admin/copilot/history`,
  `/admin/policy/impact`, `/admin/mode`, `/admin/otel/spans`,
  `/admin/compat`, `/admin/onboarding/scenarios`, ops readiness/privacy/
  isolation/profile views, and read-like policy/copilot/preview POSTs) now
  require owner/admin/auditor and return `403 rbac_forbidden` for
  `tenant_admin`.
- Tenant-scoped reads now filter by the authenticated tenant and reject a
  `tenant_admin` with no tenant binding instead of returning all rows:
  tenants, apps, logs, cost stats, billing, audit/billing CSV exports,
  approvals, agents, feedback summary, AI-value report and tasks
  (list + detail; cross-tenant task detail returns 404).
- Added `tests/test_tenant_admin_read_scope.py` (3 tests) covering forbidden
  global reads, allowed scoped reads, CSV isolation, task isolation, owner
  visibility and missing-tenant denial.

### Added

- Streamable HTTP MCP client sessions in `gateway/mcp/client.py`:
  `initialize` → `notifications/initialized` → `tools/list` / `tools/call`,
  `Mcp-Session-Id` propagation, JSON or `text/event-stream` response parsing
  (notifications/progress events skipped until the matching JSON-RPC id),
  protocol-version validation and SSRF-blocked error mapping. Legacy
  JSON-only servers that do not implement `initialize` fall back to the
  previous direct-call behavior.
- `tests/test_mcp_http_session.py` (11 tests) with a real local HTTP server:
  session headers, client version, JSON/SSE tools list and calls, legacy
  empty-result and method-error fallback, unsupported protocol version,
  HTTP error, malformed SSE, SSE error redaction and notification errors.
- MCP client `clientInfo.version` now derives from `gateway.__version__`.

### Changed

- Removed the obsolete direct `_rpc` helper after all HTTP MCP traffic moved
  to the session-aware path.
- `tenant_admin` remains read-only for writes; clients calling global admin
  views with that role must now use the tenant-scoped endpoints under
  `/admin/tenants`, `/admin/apps`, `/admin/logs`, `/admin/billing`,
  `/admin/approvals`, `/admin/agents`, `/admin/feedback/summary`,
  `/admin/ai-value`, `/admin/stats/cost` and `/admin/tasks`.

### Verification

- L0: **769 passed**; coverage total **79.35%** (9178/11567), security
  **88.97%** (1557/1750), mcp **82.12%** (1557/1896); all thresholds PASS.
- L1 results for this release are recorded in `docs/live_verify_report.*`
  and `docs/quality_baseline.md` section 11.

### Still open

- CLI/stdio MCP connection pooling and external-MCP write diff preview
  (Issue #11; HTTP sessions/SSE are now implemented).
- A2A long chains/task suspension wiring (Issue #10), public controllable
  302 endpoint for S3-05 (Issue #12), and external production/audit/billing
  verification.

## [0.3.2-alpha] - 2026-12-31

Real-channel onboarding, concurrency-safe idempotency, MIT cleanup and S5
real-model live verification.

### Added

- Real-channel onboarding: `POST /admin/onboarding/generate` now creates a
  **disabled** real `ModelChannel` from the submitted provider/model/api_key,
  binds the Agent to real built-in tools only, and returns a snippet using the
  current host/port and a real tenant key. The demo-upstream path is rejected
  (`400 onboarding_demo_removed`). `POST /admin/onboarding/test` performs a real
  upstream call and enables the channel only on success.
- `scripts/verify_onboarding.py`: fresh-database real-key acceptance (draft
  channel disabled → real upstream test → channel enabled → returned snippet
  returns HTTP 200). Credentials come only from process environment.
- `tests/test_onboarding_real.py` (3 tests, real local HTTP upstream) and an
  updated admin-console wizard with provider/base URL/model/API-key fields.
- Concurrency-safe idempotency for non-stream chat, SSE streaming and tool
  calls: processing placeholder with `SET NX`, HTTP `409
  idempotency_in_progress` for concurrent duplicates, full SSE event replay
  for streams, tool-level idempotency keyed by tenant/app/Agent/action/body
  digest, and placeholder release on failure/cancellation.
- Pre-execution `tool_monitor` quarantine: a critical runtime-drift profile
  rejects further calls with `403 tool_quarantined` and an audit deny until
  the quarantine TTL expires (TTL probe allowed).
- Scenario 5 (S5-01…S5-04) real-model L1 checks in `scripts/live_verify.py`,
  extracted into `scripts/live_verify_s5.py`: classified non-stream/stream 403
  + low-level control; cross-tenant confirm-token rejection + real-model Agent
  dual approval writing a real file and consuming the ticket; ten concurrent
  same-key real requests with one upstream call/billing plus token quota 429;
  semantic-cache numeric-entity isolation. `--only s5` and report counts added.
- `scripts/verify_redis_replicas.py` and CI `infra` step: two real gateway
  processes share official Redis 7 (CI) / Memurai (local), six alternating
  requests pass, then both processes return real 429 and Redis `ZCARD` stays
  at 6. Local dry runs passed on PostgreSQL 16 + Memurai 7.2.5-compatible and
  on shared SQLite.
- `docs/real_data_test_plan.md`: the real-data test plan moved into the repo.
- `gateway/timeutil.py`: `utcnow()` helper returning naive UTC for the existing
  database schema.

### Changed

- Replaced deprecated `datetime.utcnow()` with `utcnow()` across gateway
  modules and tests.
- `gateway/mcp/server.py` now derives `SERVER_INFO["version"]` from
  `gateway.__version__` instead of a hard-coded string.
- `tests/test_distributed_tasks.py`, `test_tasks.py`,
  `test_security_hardening_fixes.py` and `test_security_hardening_round3.py`
  use `utcnow()`.
- L1 report isolation metadata now records
  `semantic_cache_disabled_by_default: true` and
  `semantic_cache_enabled_in: ["5 (S5-04 only)"]`; `summary` adds
  `s5_real_upstream_model_calls` and `s5_checks`.

### Removed / Security

- Removed commercial-license verification and hardware machine-ID modules
  (`gateway/security/license.py`, `machine_id.py`) and their references from
  startup, `/health`, security exports and dead call sites. The MIT edition has
  no license activation or machine binding.
- `gateway/security/integrity.py` is now a read-only startup advisory check:
  removed `scattered_check`, automatic exit/self-termination, random delays and
  automatic baseline rewriting; baseline covers 12 core files.
- `gateway/security/db_crypt.py`: removed the misleading XOR helpers and
  `build_sqlcipher_connect_args`; kept AES-GCM file sealing and added accurate
  SQLCipher driver detection plus real `PRAGMA key` /
  `sqlite+pysqlcipher://` instructions.
- Replaced the commercial-license test module with MIT-scope regression tests;
  updated integrity/db-crypt/auth tests and removed obsolete expectations.

### Verification

- L0: **755 passed**; coverage total 78.43% (8928/11384), security 88.97%
  (1557/1750), mcp 80.90% (1419/1754); Ruff, Bandit (medium/high 0),
  pip-audit, offline smoke and release gate passed.
- L1 full (`--only all`): **48 pass / 0 fail / 1 blocked / 0 not_verified /
  49 total**, S1/S2/S4/S5 pass, S3 partial (only public `httpbin.org`
  302-to-loopback provider 403 remains blocked). S5 real upstream calls: 7.
- Real onboarding acceptance (DeepSeek `deepseek-chat`): passed end to end.
- CI: GitHub Actions run [#53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314)
  passed 7/7 jobs; the `infra` job ran the new two-gateway
  `verify_redis_replicas.py` step against the official `redis:7` service
  container.

### Still open

- Public controllable 302-to-loopback endpoint for S3-05 (httpbin/httpbingo/
  httpbun all return 403 for loopback redirects).
- Helm cluster install, Docker Compose full stack, production traffic,
  independent security audit, provider invoice reconciliation.
- A2A long chains/task suspension, full multi-instance state migration,
  Streamable HTTP MCP sessions/SSE, stdio process pooling, external MCP write
  diff preview and complete tenant-admin read scoping.

## [0.3.1-alpha] - 2026-12-31

PostgreSQL compatibility fix and real infrastructure verification.

### Fixed

- PostgreSQL long tool names: `approval_tickets.tool_name` and
  `audit_logs.tool_name` were still `varchar(64)` while `tool_registry.name`
  allows 128 characters for external MCP tools. On PostgreSQL, approval-ticket
  and audit writes with 65–128 character names failed with
  `StringDataRightTruncation`; SQLite did not expose the mismatch. Both columns
  now use `varchar(128)`, existing PostgreSQL schemas are widened on startup,
  and regression tests cover the model width and migration statements.

### Added

- `scripts/verify_infra.py`: real PostgreSQL + Redis integration check
  (gateway startup, admin/tenant HTTP, long-name writes across five tables,
  Redis `SET NX`, atomic Lua `GET+DEL`, fixed-window `INCR` TTL,
  `INCRBYFLOAT`, and configured `KVStore` selection).
- CI `infra` job with `postgres:16` and official `redis:7` service containers.
- CI `docker` job that builds the image and runs a real container `/health`
  smoke check.
- `tests/test_postgres_schema_compat.py` (2 tests).
- `.dockerignore` and `.gitignore` now exclude `admin_auditor_key.txt`,
  `model_key*.txt`, `github_token*.txt`, `github_deploy_key*` and
  `github_known_hosts*`; release hygiene asserts the container exclusions.

### Changed

- Version bumped to `0.3.1-alpha` (MCP client/server info and release hygiene).
- L1 re-run on commit `77b505e`, then post-release with a real local Ollama on
  `6a9d835`: **44 pass / 0 fail / 1 blocked / 45 total**; scenarios 1/2/4 pass
  and scenario 3 is partial (7/8). Real Ollama v0.1.48 (`qwen2:0.5b`) was
  detected and called through the gateway under the SSRF allowlist (S3-08:
  HTTP 200, 12/2 tokens, audit found, 612 ms). Only public httpbin
  redirect-to-loopback remains blocked (HTTP 403 anti-SSRF policy at the
  provider).
- Full L0: **740 passed**; coverage total 78.20%, security 87.08%, mcp 80.83%.
- Verification in this round: local PostgreSQL 16.16 upgrade from a
  0.2.0-alpha schema (old rows preserved, columns and widths applied, admin API
  read/write, migration idempotent); local Helm 3.21.3 lint and template render;
  GitHub Actions CI run #6 with all 7 jobs passing (Python 3.10–3.13, quality,
  PostgreSQL 16 + official Redis 7, Docker build + container smoke).

### Remaining / not verified

- Public `httpbin.org` 302 (provider rejects loopback redirect with 403), Helm
  cluster install, Docker Compose full-stack run, production traffic,
  independent security audit and provider invoice reconciliation.
- Real Ollama was verified with v0.1.48; newer Ollama versions were not tested.
- Official Redis 7 was verified by the CI integration script/service container;
  L1 scenario 4 still used Memurai 4.1.2. Full L1 was not run on PostgreSQL.
- The previously documented multi-instance state gaps, A2A/task suspension,
  concurrent/tool-level idempotency, Streamable HTTP MCP sessions/SSE, stdio
  pooling, external MCP write diff preview and complete tenant-admin read
  scoping remain open.

## [0.3.0-alpha] - 2026-12-31

Security hardening from the 2026-12-29 defect register plus the first complete
live L1 run with a real model provider.

### Added

- Live verification now uses a real DeepSeek API key in an isolated run: scenario
  1 (13 records), scenario 2 (15), scenario 4 (9) all pass; overall is 43 pass,
  0 fail, 2 blocked of 45 (httpbin 403 and Ollama not installed).
- Real connection-time SSRF IP pinning (`gateway/security/pinned_http.py`) for
  model, embedding, HTTP MCP, RSS and admin probes; recursive JSON Schema
  parameter validation; MCP tools/list pagination and empty-list protection;
  async DB offload for MCP tool-governance hot paths; handles and
  `semantic_inject` wired into `/v1/tools/call`; profiles/routes refreshed
  across workers through shared DB versions.
- Round-3 regression suite `tests/test_security_hardening_round3.py` (16 tests)
  plus the 22 tests from the first/second hardening rounds.

### Security

- Streaming classified-mode gate and output policy (placeholder restore,
  cross-chunk masking, output injection scan) now match the non-stream path.
- Confirmation tokens bind tenant/app/agent, are atomically consumed, and
  desc-pin, parameter schema, policy, classified and agent-bound-tool checks
  are re-run before execution; approval tickets validate action/tenant and use
  atomic one-time redemption.
- Agent identity claims (`X-Agent-Id`) require a matching credential; disabled
  tenants/agents are rejected; new agents must bind an enabled tenant.
- Administrators: auditor/tenant-admin secrets are masked; tenant-admin writes
  are denied by default; heartbeat requires agent/admin auth; `/admin/config`
  requires write permission; auditor key is random, unprinted and ignored by
  git; Windows key files use ACL restriction; SSRF errors no longer echo URLs
  or IPs.
- Key rotation: `keyctl rotate` is a true dry-run without `--apply`, preflights
  all ciphertexts, aborts on undecryptable rows and rolls back failed batches;
  signature verification happens before atomic nonce reservation.
- Additional output masks (Bearer, AWS keys, api_key fields, DB URLs, PEM),
  per-tenant rate-limit buckets and trusted user identity, dual task+session
  budgets with TTL, consecutive fingerprint detection, scheduler/circuit fixes,
  semantic-cache model/entity isolation, and admin UI XSS/default-key cleanup.

### Changed

- Personal workspaces now live under `workspace/tenants/<tenant_id>/`; existing
  global workspace files are not migrated automatically.
- `tenant_admin` is effectively read-only until tenant-scoped write APIs exist;
  admin UI no longer offers demo master/auditor keys.
- L1 report regenerated at commit `b69d158`; `docs/quality_baseline.md` section
  8 records L0/L1 truth and remaining limitations.

### Remaining / not verified

- Public httpbin 302 (403 from this network), real Ollama allowlist, real
  PostgreSQL upgrade, official Redis (Memurai used), Docker/Helm, production
  traffic and independent security audit.
- Full multi-replica state migration, A2A/task suspension, tool-level and
  concurrent idempotency, full Streamable HTTP MCP sessions/SSE, stdio process
  pooling, external MCP write diff preview, and complete tenant-admin read
  scoping remain open; see `docs/security_hardening_round3.md`.
- Provider invoice amount is not read automatically; L1 checks gateway
  bookkeeping against provider usage times the configured test price.

## [0.2.0-alpha] - 2026-12-28

Real-verification overhaul: the project now separates offline regression from
live evidence, can attach official stdio MCP servers, and records blocked items
instead of claiming them as passed.

### Added

- External stdio MCP client (`uvx` / `npx`, no shell): real `initialize` →
  `notifications/initialized` → `tools/list` / `tools/call`, process-tree
  timeout cleanup, stderr draining, error redaction, encrypted `env`,
  description/schema pinning, 409 rejection on changed definitions, high-risk
  confirmation defaults, and HTTP MCP outbound SSRF checks.
- `scripts/live_verify.py` (+ `live_verify_lib.py`, tamper fixture): L1 harness
  covering real model usage/billing/cache/idempotency/quota, official
  `mcp-server-fetch` and `@modelcontextprotocol/server-filesystem`, real
  DNS/SSRF, real key rotation and two-process Redis sharing. Missing
  credentials/services are recorded as `blocked`; reports are redacted and
  include commit, timestamp, tokens, latency, amount and HTTP status.
- `scripts/check_coverage.py` and 447 offline tests for low-coverage security,
  MCP and governance modules; per-module CI thresholds total ≥75%, security ≥85%,
  mcp ≥80%.
- `tests/test_real_data_regressions.py`: regressions for the defects found
  during the live-verification work.

### Security

- SSRF now blocks all non-global addresses (including CGNAT / Alibaba Cloud
  metadata `100.100.100.200`); model adapters validate 3xx `Location` targets
  and never auto-follow them; model, embedding, RSS and MCP outbound paths all
  disable automatic redirect following. Admin self-check, agent callback and
  semantic-cache embedding requests now pass the same SSRF check.
- Prompt-injection rules now catch `忽略以上` without whitespace and stop
  misclassifying normal “请按照以下格式回复” requests; malformed hot-update
  rules no longer crash deserialization/synchronization.
- Fixed `semantic_inject` lowercase mismatch, `nan`/`inf` signature timestamp
  bypass, `mcp_bridge` hang on empty 200 responses with a request id, and
  router substring false positives (`good morning`, `capital`, `draft`).

### Changed

- Version is `0.2.0-alpha` (client/server MCP info, release hygiene test and
  docs updated).
- Coverage gate raised from total 70% to total 75% plus security 85% / mcp 80%.
- README now explains how to attach real stdio/HTTP MCP servers and how to set
  up and run the L1 harness; L0 offline tests and L1 live evidence are
  explicitly separated.
- Smoke check waits briefly for Windows log-handle release before removing the
  temporary directory.

### Verification (2026-12-28)

- L0: 700 passed; total coverage 78.64%, security 87.99%, mcp 83.31%; Ruff,
  Bandit (-ll), pip-audit, smoke and release gate passed.
- L1 (commit `a80efbe`): 26 pass / 0 fail / 19 blocked / 0 not_verified of 45
  records, overall `partial`. Official MCP, real DNS/SSRF, local 302 fault
  injection, real key rotation and two-process Redis rate limiting/quota
  enforcement passed; real model and Ollama items are blocked pending
  credentials/installation, and public httpbin returned 403 from this network.
  See `docs/live_verify_report.md` and `docs/quality_baseline.md`.

## [0.1.0-alpha] - 2026-12-28

First public preview. This release packages the internal v1.5 feature set for
open-source review. It is **not production-hardened** and has not been validated
against real model providers or real customer data in CI.

### Added

- MCP-aware AI gateway with OpenAI Chat Completions, Anthropic Messages and
  OpenAI Responses compatible endpoints, model aliases, streaming usage billing
  and protocol translation.
- MCP tool registry and governance: action/parameter/amount/rate policies,
  human confirmation tokens, classified dual control, OAuth, tool-description
  pinning, HTTP MCP and a stdio bridge.
- Agent execution loop (`/v1/agents/run`) with real model/tool steps, semantic
  tool recommendation and human-confirmation resume.
- Multi-tenant authentication, applications, agents, RBAC admin sessions,
  quotas, budgets, rate limiting, circuit breakers, retries and idempotency.
- Smart routing, cascade escalation, cost guard rails, exact and semantic
  caches with tenant/application/agent/interface/user isolation.
- Security controls: PII redaction, prompt-injection detection, secret scanning,
  SSRF protection, AES-GCM v2 token storage, master-key rotation, audit hash
  chain, OTel GenAI spans and optional TLS.
- Personal MCP Harness (`/ui/`): built-in real tools for calculator, time,
  public RSS news and a bounded local workspace; connection generator and
  real MCP handshake/connection checks.
- Interactive governance: request "what happened" cards, failure guidance,
  real write-operation diff previews, request trace API and an admin readiness
  view.
- Admin operations: five-step readiness, privacy summary + cache clearing,
  profile impact preview, profile history/rollback with audited snapshots,
  and a basic tenant-isolation report.
- Personal workspace one-click access (`POST /admin/personal/access`): creates
  or reuses a real personal tenant, stores the key encrypted, records an audit
  event, and opens the workbench from the modes page.
- Open-source project metadata: MIT license, contributor/security guides,
  changelog, CI workflow, issue/PR templates, pinned dependencies, Ruff/Bandit/
  coverage configuration, offline smoke check and release hygiene gate.

### Security

- Isolated exact and semantic cache keys by tenant, application, agent,
  interface and user hash; sensitive inputs and tool-bearing requests are not
  cached.
- Protected `/metrics`, `/metrics/prometheus`, `/docs`, `/openapi.json`,
  `/redoc` and `/v1/models` with admin or valid business credentials.
- Fixed a streaming idempotency bug where a cached response referenced an
  exception-scoped variable after it had been cleared.
- Released the request transaction before streaming so concurrent SQLite quota
  accounting cannot deadlock or fail with `database is locked`.
- Replaced dynamic `eval()` in the calculator with an AST allowlist, switched
  RSS XML parsing to `defusedxml`, marked non-security MD5 uses explicitly, and
  bound retry lambdas safely.
- Hardened `.gitignore`, `.dockerignore`, Compose and packaging exclusions;
  removed the hardcoded default admin key from Compose.
- Upgraded vulnerable `starlette`, `fastapi`, `python-multipart` and
  `python-dotenv` pins while keeping Python 3.10–3.13 compatibility.

### Changed

- Public version is `0.1.0-alpha`; the internal version history (v1.2–v1.5)
  remains documented in the project docs.
- Default bind address changed from `0.0.0.0` to `127.0.0.1`; Docker/TLS
  deployments remain explicit.
- Launchers now use `gateway.server` so TLS configuration is honored.
- Split runtime and development dependencies; pinned all versions.
- Removed unused imports/variables and fixed lint findings in core modules and
  tests; added CI quality gates and coverage baseline.
- Removed private thesis/template materials, legacy preview pages and the
  private license-signing toolkit from the public tree. Older local Git history
  remains available only outside the public branch where applicable.

### Known limitations

- Not production-ready; no real provider integration, load, penetration or
  compliance certification in this release.
- No PyPI package yet; install from source or a release archive.
- Audit log retention cleanup and automatic agent-data deletion are not
  implemented; privacy tools provide real counts/TTLs and cache clearing.
- The license-signing tooling and commercial distribution packaging are not
  part of this preview.

### Internal history before public preview

- v1.4: Personal MCP Harness, real built-in tools, stdio bridge, removal of
  demo tools from the personal surface.
- v1.3: Agent execution loop, semantic tool recommendation, feedback learning,
  target-group profiles, AI value dashboard.
- v1.2: AES-GCM v2 token encryption, key rotation, MCP OAuth, cost guard rails,
  routing explanations, health probes, TLS.
- v1.1: Anthropic Messages / OpenAI Responses compatibility, streaming billing
  and quotas, model aliases, OTel GenAI.
