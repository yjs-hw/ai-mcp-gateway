# AI MCP Gateway 0.3.0-alpha — Release Notes

Release date: 2026-12-31
Code commit: `b69d158` (tag `v0.3.0-alpha`)

This release applies the 2026-12-29 security review and hardening rounds, closes remaining high-priority findings, and completes a real-model L1 verification run with a DeepSeek API key. No API keys, credentials, databases or private license material are included in this repository or release.

## Highlights

- **Real-model L1 verification passes**: 43 pass / 0 fail / 2 blocked of 45 records. Scenarios 1 (real model), 2 (official MCP + model-initiated tool call) and 4 (rotation + multi-instance) are `pass`; scenario 3 is `partial` only because `httpbin.org` returns HTTP 403 from this network and Ollama is not installed.
- **First complete real-model evidence**: 10 real upstream calls in scenario 1 cover non-stream, streaming, cache hit, idempotency replay and quota 429; a real model autonomously calls the official filesystem MCP tool in the Agent loop (S2-13); real model calls succeed before and after `keyctl rotate --apply`; a real model call grows shared-DB quota across two gateway processes sharing Memurai (Redis 7.2.5 compatible).
- **Security hardening**: streaming/non-streaming classified and output policy; tenant/app/agent-bound one-time confirmation tokens with pre-execution revalidation; action/tenant-bound atomically redeemed approval tickets; credential-required agent identity; admin secret masking and default read-only `tenant_admin`; SSRF errors without target leakage and connection-time IP pinning; true dry-run key rotation with preflight/rollback; signature verified before atomic nonce reservation; additional output secret masks.
- **Reliability**: MCP tools/list pagination and empty-list protection; remote tool-name recovery; per-tenant rate-limit buckets and trusted identity; dual task+session budgets with TTL; consecutive fingerprint detection; semantic-cache model/entity isolation; scheduler/circuit-breaker fixes; tool-monitor false-quarantine fix; admin UI XSS/default-key cleanup; Prometheus HELP/TYPE deduplication; PostgreSQL migration column completion.
- **L0 regression**: 738 passed; coverage total 77.99%, security 87.08%, mcp 80.83% — all thresholds (75/85/80) pass.

## Upgrading / behavior changes

- Version is `0.3.0-alpha` (MCP client/server info and release hygiene updated).
- Confirmation tokens now also bind app/agent; a token issued for one agent cannot be confirmed by another in the same tenant.
- Approval tickets require a matching tenant and action and can be redeemed once.
- New agents require an enabled `tenant_id`; existing agent-creation scripts must supply it.
- `tenant_admin` writes are denied by default until tenant-scoped write APIs exist. Auditors and tenant admins receive masked tenant/app keys.
- Personal workspaces moved to `workspace/tenants/<tenant_id>/`; legacy global `workspace/` files are not auto-migrated.
- `keyctl rotate` without `--apply` no longer changes any key file.
- Admin UI no longer offers fixed default master/auditor keys or demo role buttons.
- Demo/placeholder model channels are disabled by default; demo tools require `ALLOW_DEMO_MODE=true`.
- External MCP tools without a read-only hint are high risk and require confirmation.

## Verification / evidence

- Detailed L1 report (Chinese, generated; redacted): `docs/live_verify_report.md` and `.json`.
- Quality baseline and reproduction commands: `docs/quality_baseline.md` (section 8).
- Hardening notes: `docs/security_hardening_round3.md` (English); `docs/security_hardening_fixes.md` and `docs/defect_register.md` (Chinese detailed audit records).
- L1 was run against code commit `b69d158`; report generation time `2026-12-31T10:19:49+00:00`.

## Not verified / known limitations

- Public `httpbin.org` 302 (403 on this network) and real Ollama allowlist.
- Official Redis Server (Memurai 4.1.2 was used), real PostgreSQL upgrade/read-write, Docker image build, Helm cluster install, production traffic, independent security audit.
- Provider invoice amount is not read automatically; L1 checks gateway bookkeeping against provider usage × configured test price (0.001/0.002 per 1000 tokens), not the provider's bill.
- Full multi-instance state migration, A2A/task suspension, concurrent/tool-level idempotency, streaming idempotency write-back, complete Streamable HTTP MCP sessions/SSE, stdio process pooling, external MCP write diff preview, complete tenant-admin read scoping, and removal/splitting of licensing/integrity mechanisms remain open. See section 2 of `docs/security_hardening_round3.md`.
