# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org/) for public releases; the first public
preview is an alpha and may change behavior between alpha releases.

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
