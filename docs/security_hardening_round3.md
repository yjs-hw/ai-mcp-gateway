# 2026-12-31 Security Hardening and Real-Model Verification (0.3.0-alpha)

Baseline: `0.2.0-alpha` (`dfac167`). This release merges the 2026-12-29 hardening copy (first and second rounds), closes remaining audit findings, and completes a real-model L1 run. Code commit: `b69d158`. Earlier findings and statuses are in [`defect_register.md`](defect_register.md); first/second-round technical notes are in [`security_hardening_fixes.md`](security_hardening_fixes.md).

## 1. Fixes added or completed in this round

### 1.1 Confirmation tokens, approval tickets and agent identity

- Confirmation-token payloads bind `tenant_id + app_id + agent_id`. `/v1/tools/confirm` validates the binding read-only, re-runs desc-pin, parameter schema, `authorize` (without issuing a new token), classified `check_tool`/`check_agent`, and the current agent's `bound_tools`, then evaluates dual control against the **token's** tool/action/params, and only finally consumes the token with an atomic `GET+DEL` (Redis Lua / memory lock).
- Approval tickets now carry `tenant_id`; `assert_approved` checks tool, action, parameter hash and tenant, and uses a conditional `UPDATE ... WHERE used_at IS NULL` for atomic redemption. Reuse returns 409 `approval_consumed`.
- `classified.resolve_agent` no longer trusts a caller-supplied `X-Agent-Id` without a credential: it reuses an already-authenticated agent or requires `X-Agent-Key` whose agent id and tenant match. Missing credentials return `agent_key_required`. Chat, stream and tool paths pass the authenticated agent.
- New agents must bind an enabled tenant (first/second round); heartbeat requires the agent's `X-Agent-Key` or an admin session/key, and rejects auditors and cross-tenant tenant admins.

### 1.2 Admin permissions and key exposure

- `tenant_admin` has no tenant-scoped write APIs yet, so `require_admin_write` denies all writes by default; `/admin/config` now requires write permission.
- Tenant/app listings return masked keys to `auditor` and `tenant_admin` (full values only to owner/admin); tenant admins see only their own tenant's tenants, apps, agents and approval tickets.
- `admin_auditor_key.txt` is ignored by Git; outside dev mode a random auditor key is generated, never printed to stdout; key files use mode 0600 on POSIX and `icacls` current-user-only ACL on Windows (chmod fallback if that fails).
- `/admin/users` already masked keys; local `admin_key.txt`, `admin_auditor_key.txt`, `master_key.txt` remain untracked and ignored.

### 1.3 Outbound SSRF and key operations

- SSRF error messages no longer interpolate `{exc}` (no target URL or resolved internal IP). Model adapters, semantic cache, HTTP MCP, admin channel/agent probes and RSS fetching use clients that do not follow redirects; the pinned transport fails closed if httpcore's connection pool lacks `_network_backend` rather than silently downgrading.
- `get_adapter` moved inside the try block (corrupt channel keys no longer escape as a 500), and non-JSON 200 responses are wrapped as `AdapterError`. Full separation of upstream 4xx from channel failures remains open.
- `keyctl rotate` is a true dry-run without `--apply`: no new master key, no file writes, no DB writes. `--apply` preflights that all ciphertexts can be decrypted; corrupt rows abort rotation before touching the on-disk key. `rekey_database` rolls back the whole batch on errors (`rolled_back=true`, `applied=false`).
- Signature verification now verifies HMAC before atomically reserving the nonce with `SET NX`; unauthenticated requests cannot burn a legitimate nonce.

### 1.4 Output policy, injection and caches

- `output_policy.mask_sensitive` keeps PII/sk-/password masks and adds Bearer tokens, AWS AKIA/ASIA, api_key/secret_key fields (including space-separated form), database URLs and PEM private-key blocks with or without END.
- `declared_level` uses the admin-configured default level when given a DB session; streaming classified gate, output placeholder restoration/redaction and tail window come from the first/second-round merge.
- Semantic-cache scope includes model, system prompt, response_format and sampling parameters; candidates with different numeric entities (order/ID numbers) are skipped; hits return the parsed entry to avoid a second read racing expiry; invalid temperature no longer raises ValueError.
- Token quota uses an atomic SQL increment; budgets accumulate and check both task and session dimensions and set TTLs; interface rate-limit buckets are per tenant, user buckets use the authenticated identity (app/agent/tenant) and prune idle buckets; loop fingerprinting counts only consecutive identical calls (A→B→A resets).

### 1.5 Scheduling, tool monitoring and external MCP

- SWRR picks the maximum current weight only among current candidates and drops stale channel ids; `explain` simulates round-robin/weighted-round-robin without advancing production state.
- Circuit HALF_OPEN allows only one in-flight probe; other requests stay rejected.
- Dynamic timeout floor raised from 0.5s to 30s (real non-streaming model replies often take 10–60s).
- `tool_monitor` only treats an explicit output schema (`output_schema`) as the response-field baseline; it no longer uses the input schema as output (which wrongly quarantined built-in `read_text_file`/`write_text_file` on the second call). Critical profiles are quarantined per tenant with a 300s TTL and one recovery probe after expiry.
- HTTP and stdio MCP `tools/list` follow `nextCursor` (max 20 pages, duplicate-cursor guard). An empty tool list cannot wipe existing tools/policies (409 `mcp_empty_tool_list`). Tools gain a `remote_name` column so restart recovery handles collision-fallback names and `load_routes` cannot overwrite another server's route.
- Demo/placeholder channel seeds default to `enabled=False, is_demo=True`; startup disables any channel still using `REPLACE_WITH_REAL_KEY`; real routing excludes demo and placeholder channels; demo tools are denied unless `ALLOW_DEMO_MODE=true`.

### 1.6 Frontend, metrics and database

- Admin UI removes fixed default master/auditor keys and demo-role buttons, shows the login prompt when no key is present; `esc()` escapes single quotes; `editKey`/`delUser`/`viewAgentTools` no longer interpolate user names or JSON arrays into onclick (ids and `data-*` attributes are used instead).
- `isolation_report` treats backup/allowlist/retention as informational suggestions and no longer auto-warns on configured Redis; `healthy` only depends on real warnings. Health probes use a separate `probe_metrics` instance, and Prometheus HELP/TYPE lines are emitted once per metric.
- PostgreSQL migrations now include the columns present in SQLite (audit_logs, tool_registry, model_channels, agent_registry, admin_users and others), widen `tool_registry.name` to VARCHAR(128) and `description` to TEXT, and log migration failures.
- Version bumped to `0.3.0-alpha`.

## 2. Known gaps and unverified items

1. **Non-model L1 blocked items**: public httpbin still returns 403 from this network; Ollama is not installed/configured. Both remain `blocked` in the report; no local listener was substituted.
2. **Multi-instance consistency**: profiles and MCP route versions sync via the shared DB, handles via kv_store; semantic-cache index, tool_monitor, in-memory rate-limit buckets, circuit stats and Copilot plan cache remain per process. No claim of full Redis migration.
3. **HTTP MCP protocol**: pagination and empty-list protection were added, but full `initialize` + `Mcp-Session-Id` + SSE response parsing is not implemented; HTTP MCP remains a simplified JSON-RPC POST client.
4. **stdio connection pooling**: each tool call still cold-starts a subprocess; stateful MCP servers and concurrency caps remain future work.
5. **Idempotency and concurrency**: non-stream idempotency still has a simultaneous-miss double-charge window; streaming idempotency write-back and tool-level idempotency keys are not implemented. Atomic quota increments, token/ticket consumption were fixed.
6. **A2A and task state machine**: `governance/a2a.py`, task input-required/auth-required suspension and `reassign_stale_tasks` are still not wired into the main path.
7. **Tool executor / upstream isError accounting**: unimplemented tools may still return 200 with an allow audit row; upstream `isError` accounting is not fully closed. Demo tools are denied by default.
8. **Tenant-admin read scope**: writes are denied by default; tenants/apps/agents/tickets are filtered, but billing/audit exports and some dashboards are not fully tenant-filtered.
9. **Provider invoice amount**: L1 verifies provider usage × configured gateway price = recorded cost; it does not read DeepSeek invoices. Configured price is not an invoice reconciliation.
10. **PostgreSQL live run, Docker/Helm, independent audit, production traffic**: no local PG/Docker/cluster, still unverified.
11. **Open-source vs commercial licensing cleanup (completed after round 3)**: `license.py` (commercial key verification/issuance) and `machine_id.py` (hardware binding) were removed from the MIT tree; `integrity.py` now performs only a read-only startup advisory check (no request-path sampling, random delay or forced process exit); `db_crypt.py` no longer offers XOR file obfuscation or a misleading SQLCipher `connect_args` helper, and documents real SQLCipher (`PRAGMA key` / `sqlite+pysqlcipher`) usage while keeping AES-GCM file sealing. See `tests/test_open_source_scope.py`, `tests/test_coverage_integrity.py` and `tests/test_coverage_db_crypt.py`.
12. **Other**: tool_monitor can only monitor body size/error codes for built-ins without an explicit output schema; Linux CI covers Python 3.10–3.13 while local Windows ran 3.13; `datetime.utcnow` warnings remain.

## 3. Verification record

- L0 (Windows / Python 3.13.9): **738 passed**; total coverage **77.99%** (8916/11432), security **87.08%** (1732/1989), mcp incl. bridge **80.83%** (1417/1753), all three gates PASS; Ruff, Bandit (medium/high 0) and offline smoke passed.
- L1 (real DeepSeek `deepseek-chat` test key, isolated DB/temp keys; commit `b69d158`, 2026-12-31): **43 pass / 0 fail / 2 blocked / 0 not_verified / 45 total, overall=partial**; scenarios 1/2/4 pass; scenario 3 only httpbin 403 and Ollama missing are blocked. Ten S1 upstream calls, the model-initiated tool call (S2-13), pre/post-rotation calls (S4-02/03) and quota growth (S4R-05) record usage, latency, cost and audit.
- The real key was read from a temporary local environment variable only; it was not written to the repository, report or logs. Report leak scan found 0 URL/IP/key/ciphertext/local-path matches.
