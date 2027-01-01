# GitHub Issue / PR 证据索引（0.3.2-alpha）

本文件把任务书发现的问题与 GitHub Issue、修复提交、真实验收证据对应起来。
问题正文包含复现步骤与验收标准；修复随 `fff4108` 发布，L1 报告与文档在
`c9e882e` / `02c754f`，`v0.3.2-alpha` 标签指向 `02c754f`。

## 已修复并关闭的 Issue

| Issue | 模块/问题 | 修复提交 | 真实/回归证据 |
|---|---|---|---|
| [#1](https://github.com/yjs-hw/ai-mcp-gateway/issues/1) | `[security/classified]` 流式请求绕过密级准入（A1 / S5-01） | `fff4108` | L1 S5-01 真实模型 pass；[L1 报告](live_verify_report.md) |
| [#2](https://github.com/yjs-hw/ai-mcp-gateway/issues/2) | `[security/confirm]` confirm_token 跨租户冒用与审批工单可重放（A3/A4 / S5-02） | `fff4108` | L1 S5-02 真实模型 pass；[L1 报告](live_verify_report.md) |
| [#3](https://github.com/yjs-hw/ai-mcp-gateway/issues/3) | `[governance/idempotency]` 并发/流式/工具级幂等（B9 / S5-03） | `fff4108` | L1 S5-03 pass；`tests/test_idempotency_concurrency.py` 5 项 |
| [#4](https://github.com/yjs-hw/ai-mcp-gateway/issues/4) | `[governance/cache]` 语义缓存跨模型/跨订单号串答（B8 / S5-04） | `fff4108` | L1 S5-04 pass；[L1 报告](live_verify_report.md) |
| [#5](https://github.com/yjs-hw/ai-mcp-gateway/issues/5) | `[onboarding]` 接入向导演示工具/演示上游（B4） | `fff4108` | 真实 DeepSeek `scripts/verify_onboarding.py` pass；`tests/test_onboarding_real.py` |
| [#6](https://github.com/yjs-hw/ai-mcp-gateway/issues/6) | `[security/tool_monitor]` 行为漂移只告警不阻断（B6） | `fff4108` | `test_tool_monitor_quarantine_blocks_before_execution`；执行前 403 审计 |
| [#7](https://github.com/yjs-hw/ai-mcp-gateway/issues/7) | `[security/mit-scope]` 商业授权/机器码/自毁完整性与 db_crypt 示例（C5/D3） | `fff4108` | `test_open_source_scope.py`、完整性 12 文件基线；`python -m gateway.security.integrity` ok |
| [#8](https://github.com/yjs-hw/ai-mcp-gateway/issues/8) | `[infra/redis]` 官方 Redis 7 跨进程限流证据（C3 / 阶段4） | `fff4108` | GitHub Actions [run 53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314) `infra` job step 7 success（官方 `redis:7`，两真实网关进程）；本地 PG16+Memurai/共享 SQLite 干跑通过 |
| [#9](https://github.com/yjs-hw/ai-mcp-gateway/issues/9) | `[quality/l1]` S5 场景、live_verify 拆分、utcnow 清理、真数据计划入库（D4） | `fff4108` | L1 48 pass / 1 blocked；L0 755 passed；warnings 34；[真数据测试计划](real_data_test_plan.md) |

## 仍未闭环的 Issue（保持打开，均在文档中如实标注）

| Issue | 模块/问题 | 当前状态 |
|---|---|---|
| [#10](https://github.com/yjs-hw/ai-mcp-gateway/issues/10) | `[governance/a2a]` A2A 长链、任务挂起恢复与句柄未接入主链路（B5） | 按任务书第 3 批降级为实验性；未做真实端到端闭环 |
| [#11](https://github.com/yjs-hw/ai-mcp-gateway/issues/11) | `[mcp/client]` Streamable HTTP MCP 完整会话/SSE、stdio 连接池、外部写工具 diff 预览（C1/C2） | 现有 stdio/JSON MCP 已真实验收；上述增强未完成 |
| [#12](https://github.com/yjs-hw/ai-mcp-gateway/issues/12) | `[ssrf/public-302]` S3-05 公网 httpbin 302 被供应商 403（阶段4） | strict 唯一 blocked；需可控公网 302 端点 |
| [#13](https://github.com/yjs-hw/ai-mcp-gateway/issues/13) | `[admin/rbac]` tenant_admin 部分读接口未完全按租户过滤（A5 残留） | 已注明限制，未完成全量读范围审计 |

## 证据索引 Issue（由本 PR 关闭）

- [#14](https://github.com/yjs-hw/ai-mcp-gateway/issues/14)：建立 0.3.2-alpha GitHub Issue/PR 证据索引；本分支 `docs/issue-evidence-032` 的 PR 合并后关闭。

## 关键外部证据

- 代码提交：`fff4108`（Release 0.3.2-alpha）。
- L1 全量非 strict（commit `fff4108`）：48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total；[报告](live_verify_report.md)。
- L1 全量 strict：同计数，exit 1 仅因 S3-05；[strict 报告](strict/live_verify_report.md)。
- CI：[run 53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314) 与 [run 53005423487](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005423487) 均 7/7 jobs success。
- GitHub Release：[v0.3.2-alpha](https://github.com/yjs-hw/ai-mcp-gateway/releases/tag/v0.3.2-alpha)（Pre-release）。
- 质量基线：[docs/quality_baseline.md](quality_baseline.md) 第十节；发布说明：[docs/RELEASE_NOTES_0.3.2-alpha.md](RELEASE_NOTES_0.3.2-alpha.md)。

> 说明：历史修复随发布提交直接进入 `main`，Issue 中记录修复 commit 与验收证据；本 PR 用于补齐证据索引与分支/PR 流程。仍未完成的模块保留开放 Issue，不冒充已通过。

## 0.3.3-alpha 进展（commit `db58176`，待推送）

- **Issue #13（tenant_admin 读范围）**：已修复。全局配置/运维只读接口对 tenant_admin 返回 `403 rbac_forbidden`；租户数据接口强制 tenant_id 过滤，缺租户绑定直接拒绝；新增 `tests/test_tenant_admin_read_scope.py` 3 项。L0 769 passed，L1 48 pass / 1 blocked（仅 S3-05）。待推送后更新 GitHub Issue 并关闭。
- **Issue #11（MCP 客户端）**：HTTP 部分已实现——initialize 握手、`notifications/initialized`、`Mcp-Session-Id`、JSON/SSE 响应解析、协议版本校验、旧版 JSON-only fallback；新增 `tests/test_mcp_http_session.py` 11 项。stdio 长连接池与外部 MCP 写工具 diff 预览仍未实现，Issue 保持开放。
- 本轮 L1 非 strict 与 strict 均为 48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，strict exit 1 仅因 S3-05；报告见 `docs/live_verify_report.*` 与 `docs/strict/live_verify_report.*`（生成于 2027-01-01，版本 0.3.3-alpha）。
