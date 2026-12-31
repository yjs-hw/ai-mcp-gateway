# AI MCP Gateway 0.3.2-alpha — Release Notes

Release date: 2026-12-31
Code commit: see tag `v0.3.2-alpha` · Tag: `v0.3.2-alpha`

This release follows 0.3.1-alpha with a real-channel onboarding loop,
concurrency-safe idempotency (non-stream, SSE and tool calls), pre-execution
tool-monitor quarantine, clean-up of commercial licensing/self-termination code
from the MIT tree, official-Redis cross-process CI verification, and four new
real-model L1 regression scenarios (S5-01…S5-04). It contains no API keys,
credentials, databases, private license material or personal data.

## Highlights

- **Onboarding wizard now builds a real model channel**: `POST
  /admin/onboarding/generate` requires a real `api_key` and creates a
  **disabled** `ModelChannel` draft (provider/base URL/model) plus an Agent bound
  to real built-in tools. The demo-upstream path returns `400
  onboarding_demo_removed`. `POST /admin/onboarding/test` performs a real
  upstream call; only on success is that channel enabled. The returned
  `code_snippet` uses the current host/port and the new tenant key. Verified
  end to end with a fresh database and the real DeepSeek API:
  `scripts/verify_onboarding.py` → real upstream test OK, snippet tool call
  HTTP 200.
- **Concurrency-safe idempotency**: non-stream chat, SSE streaming and
  `/v1/tools/call` use a `SET NX` processing placeholder. Ten concurrent
  requests with the same `Idempotency-Key` execute upstream once; duplicates
  get `409 idempotency_in_progress` or an idempotent replay (full SSE event
  sequence for streams; tool results keyed by tenant/app/Agent/action/body
  digest). Failed or cancelled requests release the placeholder.
- **Tool-monitor quarantine is enforced before execution**: a critical runtime
  drift profile returns `403 tool_quarantined` with an audit deny until the
  quarantine TTL expires; the TTL probe allows one re-test.
- **MIT repository hygiene**: removed `gateway/security/license.py`,
  `machine_id.py` and their startup/`/health`/security-export references.
  `integrity.py` is now a read-only startup advisory check (12 core files, no
  random delays, no `os._exit`, no automatic baseline rewrite).
  `db_crypt.py` drops the misleading XOR example and documents real SQLCipher
  usage.
- **S5 real-model E2E regressions**: classified secret non-stream/stream 403
  with low-level real-model control; cross-tenant confirm-token rejection and
  real-model Agent dual approval that writes a real file and consumes the
  ticket; ten concurrent same-key real requests with one upstream call/billing
  and token quota 429; semantic-cache numeric-entity isolation. Code lives in
  `scripts/live_verify_s5.py`, wired into `scripts/live_verify.py` with
  `--only s5`.
- **Official Redis 7 cross-process check in CI**: `scripts/verify_redis_replicas.py`
  starts two real gateway processes sharing PostgreSQL and the CI `redis:7`
  service, alternates six requests (all HTTP 200), then observes real HTTP 429
  from both processes and a Redis `ZCARD` of 6. Local dry runs passed on
  PostgreSQL 16 + Memurai 7.2.5-compatible and on shared SQLite.
- **Real-data test plan in-repo**: `docs/real_data_test_plan.md` preserves the
  original acceptance criteria and baseline.
- **Deprecation cleanup**: `datetime.utcnow()` replaced by `gateway.timeutil.utcnow()`
  (naive UTC, matching existing DB columns).

## Security / hygiene

- Removed commercial-license issuance/verification and hardware machine-ID
  collection from the MIT main tree; tests now assert their absence
  (`tests/test_open_source_scope.py`).
- Integrity baseline regenerated for 12 core files; startup logs one advisory
  warning on mismatch and never blocks or exits.
- `tests/test_coverage_db_crypt.py` now covers AES-GCM sealing, driver detection
  and the SQLCipher documentation contract; commercial XOR helpers are gone.
- Real keys are read only from process environment variables and never written
  to reports, logs, README, CHANGELOG or this file. Report scans found no model
  key, bearer token or temporary run path.

## Verification

- L0 (Windows, Python 3.13.9): **755 passed**; coverage total **78.43%**
  (8928/11384), `gateway/security` **88.97%** (1557/1750), `gateway/mcp`
  including `mcp_bridge.py` **80.90%** (1419/1754); Ruff, Bandit medium/high 0,
  `pip-audit`, offline smoke and release gate passed.
- L1 full (`--only all`): **48 pass / 0 fail / 1 blocked / 0 not_verified /
  49 total**, `overall=partial`. Scenario 1 (13/13), 2 (15/15), 4 (9/9) and
  5 (4/4) pass; scenario 3 is 7/8 with only the public `httpbin.org`
  302-to-loopback item blocked (the provider returns HTTP 403 for loopback
  redirect targets; local 302 fault injection S3-06 passes).
  S5 real upstream calls: 7.
- Real onboarding acceptance (`scripts/verify_onboarding.py`, DeepSeek
  `deepseek-chat`): draft channel created disabled → real upstream test OK →
  channel enabled → snippet tool call HTTP 200. Latency 760.5 ms on the reported
  run.
- Real infrastructure: `verify_redis_replicas.py` passed locally with PostgreSQL
  16 + Memurai (Redis 7.2.5-compatible) and with shared SQLite; the official
  `redis:7` step runs in the GitHub Actions `infra` job.

## Not verified / known limitations

- Public controllable 302-to-loopback endpoint for S3-05: `httpbin.org`,
  `httpbingo.org` and `httpbun.com` all returned HTTP 403 for loopback redirect
  targets in this environment. Local S3-06 fault injection and the Ollama
  allowlist check (S3-08) pass.
- Helm cluster install (only `helm lint`/`helm template`), Docker Compose full
  stack (CI covers image build + single-container `/health`), production user
  traffic, independent security audit, provider invoice reconciliation.
- Real model `deepseek-chat` and Ollama v0.1.48 (`qwen2:0.5b`); newer Ollama
  versions were not tested.
- A2A long delegation chains/task suspension, complete multi-instance state
  migration, Streamable HTTP MCP sessions/SSE, stdio process pooling, external
  MCP write diff preview and complete tenant-admin read scoping remain open.
- Provider-side billing is not read automatically; S5-03 proves "one upstream
  execution" via gateway audit, `/admin/billing` and quota, not the provider
  invoice.

## Upgrade notes

- No database migration is required for 0.3.2-alpha beyond 0.3.1-alpha.
- Deployments that used the onboarding demo path must now submit a real model
  key; demo channels/tools are rejected by the wizard.
- If you previously relied on commercial license activation or the integrity
  self-termination behavior, note that both were intentionally removed from the
  MIT edition; the integrity baseline file now covers 12 files.
