# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/) for public releases; the first public
preview is an alpha and may change behavior between alpha releases.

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
