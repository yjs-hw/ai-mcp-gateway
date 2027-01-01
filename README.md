# AI MCP Gateway · An MCP-aware AI gateway for governed Agent tool use

> **Version 0.3.3-alpha (tenant-admin read isolation + Streamable HTTP MCP sessions/SSE)** · MIT License
>
> Builds on 0.3.2-alpha (real-channel onboarding, concurrency-safe idempotency, MIT cleanup, S5 live checks). This release completes `tenant_admin` read isolation (global views are owner/admin/auditor only; tenant reads are filtered and missing tenant binding is denied) and adds Streamable HTTP MCP client sessions with `initialize`, `Mcp-Session-Id` and JSON/`text/event-stream` response parsing, while keeping legacy JSON-only servers working. Latest full L1: **48 pass / 0 fail / 1 blocked** (public httpbin redirect-to-loopback only). **Helm cluster install, Docker Compose full stack, production traffic, independent security audit, provider invoice reconciliation and a controllable public 302 endpoint are not verified.** This is an alpha preview and is not recommended for production-sensitive workloads.

AI MCP Gateway sits between applications/agents and model providers/MCP tool servers. It governs routing, tool authorization, human confirmation, cache isolation, cost, audit and data flow as one auditable chain.

It is **not** a general-purpose Agent app and does not train models. Its focus is the control plane: multi-tenant authentication, MCP tool policies and approvals, per-request cost/cache governance, rollbackable operational configuration, audit hash chains, and a personal MCP workbench.

## Core capabilities

| Capability | Description |
|---|---|
| Unified model access | OpenAI Chat Completions, Anthropic Messages, OpenAI Responses compatible endpoints; SSE streaming usage accounting; model aliases and strict resolution |
| MCP tool governance | Gateway exposes MCP over HTTP and a stdio bridge; as a client it attaches to **external HTTP and stdio MCP servers** (official `uvx mcp-server-fetch` and `npx @modelcontextprotocol/server-filesystem` verified); registration, action/parameter/amount/rate policies, human confirmation, classified dual control, tool description/schema pinning (resync after a change is rejected with 409) |
| Agent execution loop | Model planning → governed tool execution → result feedback → final answer; returns real steps, tokens, cost and pending-approval context |
| Routing and cost | Auto/smart/lowest-cost/lowest-latency strategies; cascade escalation; per-request cost guard rails; tenant quota and session budgets; exact and semantic caches |
| Security and trust | Tenant/app/agent isolation; unified streaming/non-streaming classified control and output policy; PII redaction, rule + semantic prompt-injection detection, secret detection; SSRF protection with connection-time IP pinning; one-time confirmation tokens and approval tickets bound to tenant/app/agent; AES-GCM credential storage and master-key rotation; audit hash chain; TLS |
| Observability and operations | Admin console, live metrics/Prometheus, OTel GenAI spans, audit/billing CSV, cost attribution, feedback loop, AI value dashboard |
| Target profiles | Six presets (`solo / micro / smb / classified / platform / campus`); impact preview, real before/after snapshot history and rollback, audit |
| Personal MCP Harness | `/ui/` workbench: real built-in tools, connection generator, one-line Claude Code config, local session history, real diff for pending write operations, failure guidance and request trace |
| Readiness and self-check | Real service/admin/model/identity/real-Q&A checks; privacy summary and cache clearing; basic isolation checks; mock channels are never reported as real models |
| Live verification (L1) | `scripts/live_verify.py` executes real model/MCP/DNS-SSRF/key-rotation/Redis checks plus S5 real-model bypass regressions (classified stream/non-stream, cross-tenant confirm, Agent dual approval, concurrent idempotency/quota, semantic-cache isolation); missing prerequisites become `blocked`, never fabricated; emits JSON/Markdown reports with commit, timestamps and real values |

## Architecture

```text
 Applications / SDK / personal workbench / MCP clients
                        │
     auth · rate limit · signature · idempotency · redaction · injection detection
                        ▼
     ┌───────────────────────────────────────────────┐
     │  FastAPI gateway (gateway/)                   │
     │  ├─ adapters/       model upstream adapters   │
     │  ├─ governance/     cache, limits, circuit, cost │
     │  ├─ mcp/            registry, policy, executor │
     │  ├─ security/       crypto, redaction, SSRF, audit │
     │  ├─ scheduler/      routing, health, scheduling │
     │  ├─ protocols/      Anthropic / Responses conversion │
     │  ├─ admin/          admin API and operations  │
     │  └─ personal.py     personal workbench and request trace │
     └──────────────┬───────────────────┬────────────┘
                    │                   │
           model providers / local models    MCP tools / local workspace
```

Pure Python package plus zero-build static UIs in the same repository: `admin-web/` is the admin console and `user-web/` is the personal MCP workbench.

## Quick start

### Option 1: one-click launcher (download package, first run)

| Platform | Launcher | Diagnostics |
|---|---|---|
| Windows | `启动网关.bat` | `诊断修复.bat` |
| macOS | `启动网关.command` | `诊断修复.sh` |
| Linux | `bash 启动网关.sh` | `bash 诊断修复.sh` |

The first launch finds local Python 3.10–3.13, creates `.gwenv`, generates a random admin key in `admin_key.txt`, opens the admin console when ready. Default port is **8046**, listening on **127.0.0.1**. See [`使用说明.txt`](使用说明.txt) for Chinese end-user instructions.

### Option 2: run from source

```bash
python -m venv .gwenv
# Windows: .gwenv\Scripts\activate
# macOS/Linux: source .gwenv/bin/activate

python -m pip install -r requirements-dev.txt
cp .env.example .env

# Start the gateway (default http://127.0.0.1:8000)
python -m gateway.server
```

The admin key is generated on first start into `admin_key.txt` (or configured via `ADMIN_MASTER_KEY`); a random auditor read-only key is generated into `admin_auditor_key.txt` outside explicit dev mode. Never commit `admin_key.txt`, `admin_auditor_key.txt`, `master_key.txt`, `.env`, databases or logs.

**You can start, browse and run tests without a real model key**; without a configured real model, chat and the readiness model step truthfully report "not ready" — mock channels are never presented as real.

### First use

1. Open `http://127.0.0.1:8000/admin-ui/` (one-click package defaults to `8046`) and paste the admin key.
2. Under Model Channels, configure your real model endpoint and API key; `GET /admin/readiness` shows the five-step readiness state.
3. Open `http://127.0.0.1:8000/admin-ui/modes.html`, click **"进入我的个人工作台"**, then use `/ui/`.
4. In the workbench, chat directly or use the generated tenant/agent key with `/mcp` and `/v1/chat/completions`.

Minimal request (tenant key):

```bash
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer <TENANT_OR_AGENT_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"auto","messages":[{"role":"user","content":"hello"}]}'
```

More API and protocol details: [`docs/api_contract.md`](docs/api_contract.md), [`docs/personal_mcp_harness.md`](docs/personal_mcp_harness.md), [`docs/ai_native_v13.md`](docs/ai_native_v13.md).

### Attaching real MCP servers

There are two directions; do not mix them up:

1. **Gateway calls external MCP servers (most common)**: register a server via `POST /admin/mcp_servers`; the gateway starts a `uvx`/`npx` subprocess (stdio) or calls a remote HTTP endpoint (Streamable HTTP with `initialize`/`Mcp-Session-Id` and JSON or SSE responses; legacy JSON-only servers are supported), registers tools as `prefix + name`, and routes `/v1/tools/call`, `/mcp` and Agent loop calls through policy, audit and approvals.
2. **External MCP clients connect to this gateway**: use `http://127.0.0.1:<port>/mcp` (Streamable HTTP JSON mode, `Authorization: Bearer <tenant or agent key>`); command/stdio-only clients can use [`gateway/mcp_bridge.py`](gateway/mcp_bridge.py) as a real HTTP forwarding bridge (it needs local Python; `python` and `script` paths are provided by `/v1/workspace`).

Prerequisites: install Node.js (`npx`) and uv (`pip install uv`, provides `uvx`), or use absolute paths below. First package download needs network; default timeout is 60 seconds (`MCP_STDIO_TIMEOUT=180` to raise). Admin API requires the admin key. Example uses port 8000; replace with 8046 for the one-click package.

```bash
# 1) Official fetch (read-only, readOnlyHint=true → low risk)
curl -X POST http://127.0.0.1:8000/admin/mcp_servers \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"mcp-fetch","transport":"stdio","command":"uvx","args":["mcp-server-fetch"],"prefix":""}'

# 2) Official filesystem (write tools become high risk and require confirmation)
curl -X POST http://127.0.0.1:8000/admin/mcp_servers \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"mcp-fs","transport":"stdio","command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","C:/path/to/workspace"],"prefix":"fs_"}'
```

On Windows `npx` must resolve to `npx.cmd`; if the gateway process cannot find it, set `command` to an absolute path (e.g. `C:/Users/you/AppData/Roaming/npm/npx.cmd`, `C:/path/to/venv/Scripts/uvx.exe`). Never put real API keys in shell history; pass keys needed by an MCP server via its `env` field — it is encrypted at rest, re-encrypted on master-key rotation, and never returned by list APIs.

After registration:

- Verify: `GET /admin/mcp_servers` shows `transport`, tool count and `last_sync_at`; send `tools/list` to `/mcp` to see the prefixed external tools.
- Read-only call: `POST /v1/tools/call` with `{"tool":"fs_read_text_file","action":"query","params":{"path":"README.md"}}`.
- High-risk write: first call returns `human_confirmation_required` plus `confirm_token` and does not execute; after review, resend with `confirm_token` to `POST /v1/tools/confirm`. Official filesystem write tools have **no diff preview** (`preview_available=false`); built-in `write_text_file` provides a unified diff. Verify changes with the official read tool or external records.
- Definition change: a later `POST /admin/mcp_servers/{id}/sync` with changed description/schema returns `409 mcp_tool_def_changed`; old tools, policies and routes remain.
- HTTP MCP: `{"name":"my-http-mcp","transport":"http","url":"https://mcp.example.com/mcp","auth_token":"..."}`. The client performs the MCP initialize handshake and `notifications/initialized`, carries `Mcp-Session-Id` on subsequent requests, and accepts JSON or `text/event-stream` responses (SSE notifications/progress are skipped until the matching JSON-RPC response). Outbound SSRF checks apply; loopback/private/link-local/CGNAT targets are blocked unless listed in `SSRF_ALLOW_HOSTS=host1,host2` (hostnames only, no scheme/port).
- Security boundary: stdio MCP is equivalent to letting an administrator run commands locally; register only trusted servers and protect the admin key like shell access.

### Real-channel onboarding wizard

`POST /admin/onboarding/generate` requires a real model `api_key` (plus `provider`/`model`/optional `base_url`); the demo-upstream path is rejected with `400 onboarding_demo_removed`. It creates the Agent, policies and a **disabled** real `ModelChannel` bound to real built-in tools (`list_files`, `read_text_file`, `search_files`, `write_text_file`, `calculator`, `current_time`) and returns a `code_snippet` for the current host/port and newly created tenant key. `POST /admin/onboarding/test` makes a real upstream call; only on success is that channel enabled. A failure returns `ok:false` and leaves the channel disabled. The evidence command is `python scripts/verify_onboarding.py` (fresh DB + real DeepSeek key from process environment; never prints keys or the snippet). Contract details: [`docs/api_contract.md`](docs/api_contract.md) section 4.

## Open-source scope and real data

- The repository **does not contain** real model API keys, real user data, generated SQLite/PostgreSQL databases, logs, `admin_key.txt`, `master_key.txt`, `admin_auditor_key.txt` or private signing keys.
- The MIT edition has **no commercial licensing, machine binding, license activation or runtime self-termination (DRM)**. Commercial license verification/signing modules and hardware machine-ID collection are not part of this tree; integrity checking is limited to a one-time startup advisory warning (`gateway/security/integrity.py`) and never blocks requests or exits. Private license-signing material, if any, is not published.
- Personal thesis/templates and legacy demo pages are not published.
- Tests use temporary SQLite, local mock upstreams and fixtures. They prove engineering contracts and regression behavior, **not** real-provider compatibility or production safety.
- This alpha makes no SLA, certification or high-availability promise; perform your own security, load, compliance and backup drills before production use.

## Quality and testing

Evidence is split into two layers; see [`docs/quality_baseline.md`](docs/quality_baseline.md) (section 11 is current) for full data and [`docs/live_verify_report.md`](docs/live_verify_report.md) for item-by-item L1 records. **The detailed audit appendices and generated L1 report are currently in Chinese; this README and the release notes summarize them in English.**

### L0 offline regression (guards against regressions, not live evidence)

```bash
# Full tests + coverage (generates coverage.json for the gate script)
python -m pytest -q --cov=gateway --cov-report=term-missing --cov-report=json:coverage.json
python scripts/check_coverage.py --json coverage.json

# Offline smoke: ephemeral port + temporary DB + random admin key, no local real data
python scripts/smoke_check.py

# Static analysis, security scan, dependency audit
python -m ruff check gateway tests scripts
python -m bandit -c pyproject.toml -q -r gateway -ll
python -m pip_audit -r requirements.txt --progress-spinner off

# Release gate (needs a Git checkout; scans index and current branch history)
python scripts/check_release.py
```

Current L0 baseline (0.3.3-alpha, run locally on Windows / Python 3.13.9, 2027-01-01):

- **769 passed**. Compared with 0.3.2-alpha's 755, this release adds 3 tenant-admin read-scope tests and 11 Streamable HTTP MCP session/SSE tests, and removes the obsolete direct `_rpc` helper.
- Coverage: total **79.35%** (9178/11567), `gateway/security` **88.97%** (1557/1750), `gateway/mcp` including `mcp_bridge.py` **82.12%** (1557/1896); CI thresholds are total ≥75%, security ≥85%, mcp ≥80% (`fail_under=75` + `scripts/check_coverage.py`).
- Ruff passed; Bandit medium/high = 0; `pip-audit` found no known vulnerabilities; offline smoke passed; release gate passed.
- GitHub Actions runs Python 3.10/3.11/3.12/3.13 regression, lint/security/coverage/smoke, PostgreSQL 16 + official Redis 7 integration (including the new two-gateway cross-process rate-limit check), and Docker build + container smoke; **run [#53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314) passed 7/7 jobs** (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

These tests use temporary SQLite, local mock upstreams and fixtures unless a dedicated CI job states otherwise; they prove engineering contracts and regressions, not production safety. **Do not treat green tests as live acceptance or production security.** The 2026-12-31 hardening fixes P0/P1 findings from the review (see [`docs/security_hardening_fixes.md`](docs/security_hardening_fixes.md), [`docs/defect_register.md`](docs/defect_register.md), [`docs/security_hardening_round3.md`](docs/security_hardening_round3.md)); this release's changes are described in [`docs/RELEASE_NOTES_0.3.3-alpha.md`](docs/RELEASE_NOTES_0.3.3-alpha.md).

### L1 live verification (`scripts/live_verify.py`)

```bash
# Credentials come only from process environment variables; never commit keys or paste them into reports/issues.
# PowerShell example: $env:MODEL_API_KEY="..." ; $env:MODEL_BASE_URL="https://api.deepseek.com/v1"
$env:REDIS_URL = "redis://127.0.0.1:6379/0"            # optional: real Redis
$env:UVX_COMMAND = "C:/path/to/uvx.exe"                # optional when not on PATH
$env:NPX_COMMAND = "C:/path/to/npx.cmd"                # optional when not on PATH
python scripts/live_verify.py --only all               # --strict also exits non-zero on blocked
```

The script starts real gateway subprocesses with temporary SQLite, temporary master/admin keys and a temporary workspace; it never touches the local real database or keys. Missing `MODEL_API_KEY`/`MODEL_BASE_URL`, Redis, Ollama or public 302 prerequisites become `blocked` — **no mocks, no fabricated passes**. Reports are written to [`docs/live_verify_report.json`](docs/live_verify_report.json) / [`docs/live_verify_report.md`](docs/live_verify_report.md) (`--report-dir` overrides; URLs, IPs, paths, keys and ciphertext are redacted).

Additional infrastructure checks (CI uses disposable services):

```bash
python scripts/verify_infra.py    # DATABASE_URL=postgresql+psycopg://... and REDIS_URL=redis://...
python scripts/verify_redis_replicas.py   # two real gateway processes sharing Redis; CI uses official redis:7
python scripts/verify_onboarding.py       # fresh DB + real model key from env; real channel draft → test → snippet call
helm lint deploy/helm/ai-gateway
helm template ai-gateway deploy/helm/ai-gateway
```

`scripts/verify_infra.py` passed locally against PostgreSQL 16.16 and in CI against `postgres:16` and official `redis:7` service containers. `scripts/verify_redis_replicas.py` starts two real gateway processes against a shared database and Redis, alternates six requests (all HTTP 200), then records real HTTP 429 from both processes and checks the Redis counter. It passed locally on PostgreSQL + Memurai 7.2.5-compatible and on shared SQLite; the official `redis:7` step passed in the CI `infra` job (run #53005055314, step 7). `scripts/verify_onboarding.py` passed against the real DeepSeek API: a fresh database created a disabled real channel with real built-in tools, the real upstream test enabled it, and executing the returned snippet's URL/header/body returned HTTP 200. Helm 3.21.3 lint and default/portable template rendering passed locally.

**Full run on 2027-01-01** (version `0.3.3-alpha`, code commit `db58176`, generated `2027-01-01T04:14:16+00:00`; Windows, Python 3.13.9, Node v26.15.1, uvx 0.14.0, Memurai 4.1.2 / Redis 7.2.5 compatible; real model DeepSeek API `deepseek-chat`; real Ollama v0.1.48 with `qwen2:0.5b`; configured L1 price 0.001/0.002 per 1000 tokens; full commit and evidence in the report):

| Scenario | Result | Real evidence |
|---|---|---|
| 1 · Real model channel | **pass** (13/13) | 10 real upstream calls: 6 non-stream, 1 streaming (final usage and billing verified), exact cache first/second hit (second: 0 tokens, 0 cost, 252 ms), same Idempotency-Key replay (no new billing/upstream call), low-quota tenant second request returns **429 `quota_exceeded`**; e.g. S1-01 13/32 tokens, cost 0.000077, 1437 ms; S1-07 streaming 14/35 tokens; usage, audit tokens/cost and `X-Gateway-Cost` reconciled per request |
| 2 · Real MCP and tool governance | **pass** (15/15) | Official `uvx mcp-server-fetch` and `npx @modelcontextprotocol/server-filesystem` over real stdio; registered through admin API and visible via `/mcp tools/list`; real canary read; official `write_file` hold→confirm→real file write and official read-back (no preview/diff); built-in `write_text_file` real diff + write; 1-character description change rejected with 409; **real model autonomously called the official filesystem read tool in the Agent loop and returned the canary** (2613/140 tokens, cost 0.002893) |
| 3 · Real DNS / network SSRF | **partial** (7/8) | Real `localtest.me` and `127.0.0.1.nip.io` resolve to loopback and are blocked before connect; `169.254.169.254` and `10.0.0.1` blocked; local real 302 fault injection reaches the redirector while its loopback target is rejected by redirect-target SSRF validation (0 listener hits); `localhost` allowlist control passes; **real Ollama v0.1.48 (`qwen2:0.5b`) detected and called through the gateway under the allowlist: HTTP 200, 16/2 tokens, audit found**; public `httpbin.org`/`httpbingo.org` reject redirect-to-loopback with HTTP 403 → blocked |
| 4 · Real key rotation / multi-instance | **pass** (9/9) | Isolated real `master_key.txt` + SQLite: `keyctl rotate --apply` changes key id, appends history, decrypts old values, old tenant key still authenticates after restart; **real model calls before and after rotation succeed** (13/27 tokens, cost 0.000067; 12/20 tokens, cost 0.000052, both match usage); two real gateway processes share Memurai: 2 requests admitted across processes, then A's 3rd and B's 4th requests get real 429; **a real model call (13/16 tokens) grows shared-DB quota by 29 tokens, both replicas read the same value and replica B rejects with 429 `quota_exceeded`** |
| 5 · Real-model security regressions | **pass** (4/4) | **S5-01** classified on, real channel `max_level=public`: `X-Data-Class: secret` non-stream and `stream=true` both **403** with audit deny; low-level public control succeeds (31/25 tokens); **S5-02** tenant B using tenant A's `confirm_token` rejected `400 invalid_confirm_token`; real model via `/v1/agents/run` requests built-in `write_text_file`, two admins approve, `/v1/tools/confirm` writes the real file, ticket `used_at` consumed, replay rejected (437/89 tokens); **S5-03** 10 concurrent same-`Idempotency-Key` real requests → exactly 1 non-idempotent winner, 1 non-cache audit row, 1 non-cache billing call, 409 `idempotency_in_progress`/idempotent replays, then sequential real calls reach token quota and return **429 `quota_exceeded`**; **S5-04** semantic cache enabled: same-order paraphrase hits cache (0 tokens), different order id must miss and call upstream (24/10 tokens). 7 real upstream calls total |

Summary: **48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total, overall=partial**; scenarios 1/2/4/5 are `pass`, scenario 3 has only the public httpbin item blocked. The **strict run** (`--only all --strict`, generated `2027-01-01T04:16:39+00:00`, committed separately under [`docs/strict/`](docs/strict/live_verify_report.md)) produced the same 48/0/1 counts and **exit code 1 solely because of S3-05**; S5-02 uses built-in `write_text_file` (`is_official_mcp=false`) and S5-01 deliberately sets `CLASSIFIED_BLOCK_EXTERNAL=False` so the public low-level control can pass channel admission (the secret deny audit distinguishes “可承载密级不足” from external blocking). Key remaining blocked/unverified items:

- Public `httpbin.org` 302: `httpbin.org`, `httpbingo.org` and `httpbun.com` all returned 403 for redirect-to-loopback as anti-SSRF policy; local 302 fault injection is recorded separately. A controllable public 302 endpoint is still needed to turn S3-05 pass.
- Production user traffic, Helm cluster install, Docker Compose full-stack run, independent security audit and provider invoice reconciliation. Docker image build + single-container health and official PostgreSQL 16 / Redis 7 service integration are in CI; the new two-gateway cross-process Redis 7 step runs in the `infra` job (local dry runs used Memurai 7.2.5-compatible and shared SQLite; full L1 used SQLite).
- Real Ollama was verified with v0.1.48 (`qwen2:0.5b`); newer Ollama versions were not tested (the 0.40.26 `OllamaSetup.exe` available here unpacked ARM64 binaries and could not run on this x64 host).
- Provider invoice amount is not read automatically: L1 verifies "provider usage × configured gateway price = gateway recorded cost"; actual billing should be checked in the provider console.
- Multi-instance consistency currently covers profiles/route versions (shared DB), handles (kv_store), Redis-backed rate limiting and idempotency placeholders; semantic-cache index, tool_monitor, in-memory rate-limit buckets and circuit-breaker stats remain per process. A2A long chains/task suspension, stdio process pooling and external MCP write diff preview remain open; Streamable HTTP MCP sessions/SSE and tenant-admin read scoping are implemented in 0.3.3-alpha.
- `tenant_admin` remains read-only; its reads are now restricted to its own tenant, while global configuration/operations views return `403 rbac_forbidden`. It is not a general multi-tenant administrator account.

See [`docs/quality_baseline.md`](docs/quality_baseline.md) section 11 for reproduction commands. L1 credentials are read only from current process environment variables; do not write them to README, reports or Issues.

## Directory layout

```text
gateway/            core gateway: protocol adapters, MCP, security, governance, admin API, workbench
admin-web/          admin console static pages
user-web/           personal MCP workbench single page
tests/              pytest suite (temporary DB + local mock upstreams + fixtures)
scripts/            smoke check, release gate, coverage gate, live verification, infrastructure check
docs/               architecture, API, quality/verification records and security notes
deploy/             Helm chart and deployment assets
examples/           usage examples and mock upstream
docker-compose.yml  Dockerfile: local container deployment
```

## Deployment

### Docker Compose

```bash
docker compose up -d --build
docker compose exec gateway cat data/admin_key.txt
# Admin console: http://127.0.0.1:8000/admin-ui/
```

Compose generates the admin key and master key on first start and persists them in the `gw-data` volume; do not hardcode default keys in Compose. If exposing beyond localhost, configure TLS, reverse proxy, firewall and key management yourself.

CI builds the Docker image and runs a single-container `/health` smoke test (run [#6](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/52952950987)); the full multi-service `docker compose up` stack was not run in this round.

### Kubernetes / Helm

The chart is in [`deploy/helm/ai-gateway/`](deploy/helm/ai-gateway/). It injects/generates admin keys via Secrets and supports PostgreSQL, Redis and Ingress options; read its README before production use. Helm 3.21.3 `lint` and default/`values-portable.yaml` template rendering passed locally; a real Kubernetes install was not run.

### TLS

Set `GATEWAY_TLS=1` and `gateway.server` generates a self-signed certificate and starts HTTPS; use trusted certificates at the reverse proxy in production.

See [`.env.example`](.env.example) and [the Helm README](deploy/helm/ai-gateway/README.md) for more configuration.

## Security and known limitations

**Secure defaults**

- Listens on `127.0.0.1` by default; if changed to `0.0.0.0`, enable HTTPS and restrict access.
- Admin key is generated randomly into `admin_key.txt`; auditor read-only key into `admin_auditor_key.txt` (never printed in plaintext); `GATEWAY_DEV_BYPASS=1` is for local development only and **must not be used in production**.
- Protect `admin_key.txt`, `admin_auditor_key.txt`, `master_key.txt`, `.env`, databases, backups and exported audits; losing the master key makes encrypted credentials unrecoverable.
- New Agents must explicitly bind an enabled `tenant_id`; `tenant_admin` writes are denied by default. `tenant_admin` reads are restricted to its own tenant (tenants, apps, logs, cost, billing/audit exports, approvals, agents, feedback, AI value and tasks); global channels/tools/MCP servers/users/policy/ops views return `403 rbac_forbidden`, and a tenant_admin with no tenant binding is rejected. Stdio MCP configuration, key rotation and approval tickets are owner/admin-only. Auditor and tenant-admin tenant/app views return masked keys.
- Personal workspaces are isolated as `workspace/tenants/<tenant_id>/`; legacy global `workspace/` files are not migrated automatically — copy anything you need manually.
- Confirmation tokens and dual-control approval tickets are one-time and bound to tenant (tokens also to app/agent; tickets to action and params hash). Confirmation re-runs description pinning, parameter schema, policy, classified and agent-bound-tool checks.
- `/metrics`, `/docs`, `/openapi.json` and other exposure surfaces require admin credentials; `/health` is public.
- Report security issues privately per [`SECURITY.md`](SECURITY.md); never paste keys or exploit details in public Issues.

**Known limitations**

- 0.3.3-alpha is a preview without production load or independent security audit; real model, official MCP, real Ollama, real model S5 bypass regressions and Memurai multi-process L1 passed locally, but httpbin redirect-to-loopback (provider returns 403 for loopback targets), Helm cluster install, Docker Compose full stack, production traffic and provider invoice reconciliation remain unverified. See [`docs/quality_baseline.md`](docs/quality_baseline.md) section 11.
- The Agent loop is non-streaming with a default step limit of 4 (configurable); personal workbench session history stays in browser localStorage.
- Exact/semantic caching is on by default; see `docs/personal_mcp_harness.md` for isolation and no-cache rules; audit logs have no automatic retention cleanup yet.
- Shared multi-instance state only covers profiles/route versions (shared DB), handles (kv_store) and Redis-backed rate limiting when configured; circuit-breaker stats, tool_monitor profiles and semantic-cache index are per process. Idempotency is now concurrency-safe for chat, streaming and tool calls, HTTP MCP sessions/SSE and tenant-admin read scoping are implemented, but A2A long-chain delegation, task suspension/resume, stdio process pooling and external MCP write diff preview are not complete.
- This repository is not distributed on PyPI; install from source or package. `requirements.txt` pins audited versions; re-run CI and security checks when upgrading.
- Third-party model/MCP services, Redis, PostgreSQL and container platforms are the deployer's responsibility.

## Documentation

- [0.3.3-alpha release notes](docs/RELEASE_NOTES_0.3.3-alpha.md) · [0.3.2-alpha release notes](docs/RELEASE_NOTES_0.3.2-alpha.md) · [0.3.1-alpha release notes](docs/RELEASE_NOTES_0.3.1-alpha.md) · [0.3.0-alpha release notes](docs/RELEASE_NOTES_0.3.0-alpha.md)
- [Personal MCP Harness](docs/personal_mcp_harness.md): workbench, real tools, request trace and approval preview
- [API contract](docs/api_contract.md): endpoints, authentication, errors and protocols
- [AI-native capabilities](docs/ai_native_v13.md): Agent loop, semantic tool recommendation, profiles and feedback
- [Security upgrade notes](docs/security_upgrade.md): encryption, OAuth, TLS (v1.2)
- [Security hardening notes](docs/security_hardening_fixes.md), [defect register](docs/defect_register.md), [round-3 hardening notes](docs/security_hardening_round3.md)
- [Real-model L1 report](docs/live_verify_report.md): item-by-item values for model/MCP/SSRF/rotation/multi-instance
- [Real-data test plan](docs/real_data_test_plan.md): original L1 acceptance criteria and baseline (moved into the repo)
- [Quality baseline and release record](docs/quality_baseline.md): measured results (section 11 current), fixes and known gaps
- [GitHub Issue/PR evidence index](docs/github_issue_index.md): 0.3.2-alpha findings mapped to issues, fixing commits and real evidence
- [Helm chart](deploy/helm/ai-gateway/README.md)
- [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md)

> Note: detailed audit appendices and the script-generated L1 evidence files are currently in Chinese; English summaries are in this README, CHANGELOG and release notes.

## Contributing

Reproducible Issues and focused Pull Requests are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md) first; never include real keys, private data or full database files in Issues/PRs.

## License

[MIT License](LICENSE). Copyright (c) 2026 AI Gateway Contributors.

**Version status**: `0.3.3-alpha` builds on `0.3.2-alpha` with completed tenant-admin read isolation and Streamable HTTP MCP sessions/SSE; it remains a public preview. See the quality and limitations sections before relying on it for real deployments.
