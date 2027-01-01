# AI MCP Gateway 0.3.3-alpha — Release Notes

Release date: 2027-01-01
Code commit: see tag `v0.3.3-alpha` · Tag: `v0.3.3-alpha`

This maintenance release follows 0.3.2-alpha with two focused changes:
end-to-end read isolation for the `tenant_admin` role and Streamable HTTP MCP
client sessions/SSE support. It contains no API keys, credentials, databases or
private data.

## Highlights

- **`tenant_admin` read scope completed**: global configuration and operations
  read endpoints now require owner/admin/auditor and return
  `403 rbac_forbidden` for `tenant_admin`. Tenant-scoped read endpoints
  (tenants, apps, logs, cost stats, billing, audit/billing CSV exports,
  approvals, agents, feedback summary, AI-value and tasks) now filter by the
  authenticated tenant; a tenant_admin with no tenant binding is rejected
  instead of seeing every tenant. Cross-tenant task detail returns 404.
  Writes remain denied for tenant_admin as before.
- **Streamable HTTP MCP sessions and SSE**: the gateway now performs the MCP
  `initialize` → `notifications/initialized` handshake, forwards
  `Mcp-Session-Id` on subsequent requests, and parses both
  `application/json` and `text/event-stream` responses. SSE notification
  events are skipped until the response with the matching JSON-RPC id.
  Legacy JSON-only servers that do not implement initialize keep working via
  fallback. All outbound HTTP still uses DNS/SSRF validation and connection-
  time IP pinning.
- **MCP client version metadata** now derives from the package version.
- Removed the obsolete direct `_rpc` helper after moving all HTTP MCP traffic
  to the session-aware path.

## Verification

- L0: **769 passed**; coverage total **79.35%** (9178/11567), `gateway/security`
  **88.97%** (1557/1750), `gateway/mcp` including `mcp_bridge.py` **82.12%**
  (1557/1896); all thresholds pass.
- New regression tests: `tests/test_tenant_admin_read_scope.py` (3 tests) and
  `tests/test_mcp_http_session.py` (11 tests, real local HTTP server).
- L1: see `docs/live_verify_report.*` and `docs/quality_baseline.md` section 11
  for this release's real-model/real-MCP results.

## Not verified / known limitations

- CLI/stdio MCP connection pooling and external-MCP write diff preview remain
  open (Issue #11). HTTP MCP sessions/SSE are implemented.
- A2A long delegation chains/task suspension (Issue #10), public controllable
  302 endpoint for S3-05 (Issue #12), Helm cluster install, Docker Compose
  full stack, production traffic, independent security audit and provider
  invoice reconciliation remain unverified.
- `tenant_admin` is still read-only; it has no tenant-scoped write endpoints.
- Real model testing covered `deepseek-chat` and Ollama v0.1.48 (`qwen2:0.5b`);
  newer Ollama versions were not tested.

## Upgrade notes

- No database migration is required beyond 0.3.1-alpha.
- Integrations using a `tenant_admin` session to call global admin read
  endpoints will now receive 403; switch them to the tenant-scoped endpoints
  or use an owner/admin/auditor account.
- HTTP MCP servers that require an initialize handshake/session now work; old
  JSON-only servers continue to work without configuration changes.
