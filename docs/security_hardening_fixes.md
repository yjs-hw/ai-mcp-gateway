# 安全加固修复说明（副本 `ai-mcp-gateway-fixed`）

- 日期：2026-12-29
- 基线：`yjs-hw/ai-mcp-gateway` main 分支 `dfac167`（0.2.0-alpha）
- 范围：在副本中直接修复 P0/P1 安全与一致性问题，原仓库未改动；仅完成 L0 离线回归，不代表 L1 真实验收。

## 已修复并带 L0 回归证据

1. **流式链路涉密与输出策略**（`gateway/pipeline.py`）
   - `handle_stream` 增加涉密门禁：密级判定、Agent clearance、按密级过滤模型通道，无可用通道返回 `403 classification_denied` 并写审计。
   - 流式输出启用占位符还原 + 敏感信息二次脱敏，64 字符尾部窗口防止 PII 跨 chunk 截断；流结束补发尾块并做输出注入扫描标记。
2. **租户隔离与 Agent 工具白名单**（`gateway/personal.py`、`gateway/main.py`、`gateway/pipeline.py`、`gateway/mcp/server.py`）
   - 个人策略查询只认本租户专属策略，再回退全局，不再取任意第一行。
   - 管理端新增规则不再改写全局策略，只维护租户专属策略并写审计。
   - Agent 的 `bound_tools` 在 MCP `tools/list` 与 `/v1/tools/call` 双重强制；越界 403 `tool_not_bound`。
   - MCP 认证接受 `X-Agent-Key` 头。
3. **确认令牌与复核工单一次性消费**（`gateway/mcp/policy.py`、`gateway/models.py`、`gateway/database.py`、`gateway/approvals.py`）
   - 确认令牌改为 `cf-` 高熵随机值并记录租户归属，跨租户不可消费。
   - `ApprovalTicket.used_at` 落地（SQLite/PostgreSQL 迁移同步），复核工单二次使用返回 `409 approval_consumed`。
4. **Agent 认证与租户归属**（`gateway/security/auth.py`、`gateway/admin/routes.py`）
   - 暂停/停用/吊销 Agent 拒绝认证；无租户或租户停用不再回退借用其他启用租户。
   - 新注册 Agent 必须显式绑定存在且启用的 `tenant_id`。
5. **默认审计员 Key 加固**（`gateway/config.py`、`gateway/security/keygen.py`、`gateway/main.py`、`gateway/auth_session.py`、`gateway/admin/routes.py`）
   - 非开发模式拒绝公开默认审计员 Key；启动时生成随机 `gw-aud-...` 并保存到 `admin_auditor_key.txt`；密钥比较统一 `hmac.compare_digest`。
6. **预算键按租户隔离**（`gateway/governance/budget.py`、`gateway/pipeline.py`）
   - 会话/任务预算键变为 `session_budget:{tenant_id}:{session_id}` / `task_budget:{tenant_id}:{task_id}`，主链路全部传入租户 id。
7. **Redis 固定窗口 TTL**（`gateway/store.py`）
   - `incr` / `incrbyfloat` 只在 key 首次创建时 `SET NX EX`，后续累加不刷新过期时间。
8. **个人工作区隔离与符号链接边界**（`gateway/mcp/executor.py`、`gateway/pipeline.py`）
   - 租户工作区隔离为 `workspace/tenants/<tenant_id>`；符号链接解析越界拒绝读取，列表跳过指向根外的链接；异常参数返回结构化错误。
9. **stdio MCP 子进程环境收窄**（`gateway/mcp/client.py`）
   - 仅继承 `PATH/HOME/临时目录` 等白名单环境变量，再合并管理员显式配置的 env，避免宿主密钥泄漏给第三方 MCP。
10. **流式幂等重放 SSE 形状**（`gateway/pipeline.py`）
    - messages/responses 幂等命中时使用协议翻译器重放完整事件流，不再只输出单个裸 `data:` 帧。
11. **PII 占位符跨消息共享计数器**（`gateway/security/policy_engine.py`、`gateway/pipeline.py`）
    - 同请求多段文本共享计数器，`{PHONE#1}`、`{PHONE#2}` 不再互相覆盖导致还原错位。
12. **隐私摘要/个人工作台涉密状态取数据库生效值**（`gateway/personal.py`、`gateway/admin/ops.py`）
    - 统一 `_classified_active(db)`，并修复其异常回退分支未导入 `settings` 的问题。
13. **MCP 2026-07-28 入口**（`gateway/mcp/server.py`）
    - 版本头白名单与 `initialize` 协商支持 `2026-07-28`；无状态上下文复用既有提取逻辑，完整多副本语义仍需 L1 验证。

## 第二轮加固（2026-12-29，L0）

1. **`validate_params` 强校验**（`gateway/mcp/registry.py`、`gateway/pipeline.py`）
   - 实现 `validation_error` 递归 JSON Schema 子集校验：类型（含类型数组、排除 bool 充当 integer/number）、required、properties、additionalProperties、items、字符串长度/正则、数值范围/独占范围、数组长度、enum/const、nullable、anyOf/oneOf/allOf/not；空/非法 schema 保持宽松，主链路返回具体参数错误。
2. **SSRF 连接期 IP 钉扎**（`gateway/security/pinned_http.py`、`ssrf.py` 等）
   - 新增 `resolve_host_allowed_ips` 与 `PinnedAsyncTransport/PinnedSyncTransport`（替换 httpcore 连接池 `_network_backend`，把已校验 IP 用于 TCP 建连，TLS SNI 仍用原域名），阻断 DNS 重绑定；模型适配器、语义缓存 embedding、HTTP MCP 客户端、RSS 抓取、管理端通道/Agent 回调探测均改用 pinned 客户端，适配器将 `SsrfBlocked` 转为 403。
3. **`semantic_inject` 主链接线**（`gateway/config.py`、`gateway/pipeline.py`）
   - 工具调用 `probe` 文本走语义分类：低置信度仅标记 `semantic_flagged`，高置信度在严格策略下返回 400 `prompt_injection_detected`；工具响应经 `scan_tool_response` 扫描并写入审计决策字段；开关 `semantic_inject_enabled` 默认开启。
4. **`handles` 主链与共享化**（`gateway/mcp/handles.py`、`gateway/pipeline.py`）
   - 新增基于 `kv_store` 的异步句柄 API（跨副本共享，TTL + 租户集合索引）；`/v1/tools/call` 校验 `Mcp-Handle-Id`/`X-Mcp-Handle-Id`/payload `handle_id`，工具返回 `taskId`、`resultType=input_required`、`inputResponses` 或 `returns_task_handle` 时创建 task/mrtr 句柄；续调用完成后标记 completed；跨租户与终结句柄拒绝，响应/审计新增句柄与语义标记字段。
5. **多副本运行时状态同步**（`gateway/profiles.py`、`gateway/main.py`、`gateway/mcp/client.py`、`gateway/mcp/executor.py`、`gateway/admin/routes.py`）
   - profiles 增加共享 DB 运行时快照与版本，中间件按 1 秒节流刷新陈旧 worker；MCP 路由表增加共享版本号，同步/回滚/删除后写入版本，executor 与 load_routes 按版本刷新。**实现介质是共享数据库（SystemSetting），不是 Redis 全量存储迁移**；句柄在配置 Redis 时通过 kv_store 跨副本。
6. **async 工具治理链路同步 DB 分流**（`gateway/db_offload.py`、`gateway/pipeline.py:handle_tool`、`gateway/mcp/policy.py`、`gateway/mcp/server.py`）
   - 主链路工具调用中的认证、工具查询、描述钉死复核、涉密判定、策略读取、审计写入、工单创建、Agent 计费落库改为 `run_db` 线程池执行；SQLite 内存单线程池自动回退当前线程保证兼容；MCP 认证与 tools/list 查询同样分流。
   - **仅覆盖工具治理热路径**，普通 chat/stream/admin 异步路由仍使用同步 Session，全项目 AsyncSession 迁移未完成。

## 仍明确未完成（不写入“已修复”）

- Redis 全量多副本状态迁移（当前用共享 DB 快照/版本同步 profiles 与路由，句柄用 kv_store，未把全部运行时状态放入 Redis）。
- async 路由同步 SQLAlchemy Session 的**全项目** AsyncSession 改造（仅 MCP 工具治理热路径完成线程池分流）；流式路径 auto 级联与缓存降级未完整改造。

## 第二轮新增测试

- `tests/test_enterprise_hardening_round2.py`（7 项）：参数强校验、SSRF 钉扎、语义注入主链、句柄生命周期与跨租户、profile 快照刷新、路由版本刷新、async 工具路由审计线程分流。
- 既有回归 `tests/test_coverage_mcp_support.py` 中弱校验旧预期同步更新为拒绝非法参数。

## 验证命令与结果

```bash
python -m pytest -q --cov=gateway --cov-report=term-missing --cov-report=json:coverage.json
# 722 passed；total 78.49%，security 87.22%，mcp 81.58%
python scripts/check_coverage.py   # 全部门槛 PASS
python scripts/smoke_check.py      # passed
ruff check gateway tests scripts   # All checks passed
python -m gateway.security.integrity --generate  # 重新生成完整性基线
```

## 公开行为变化提示

- 新建 Agent 必须传 `tenant_id`；既有测试已同步补充租户绑定。
- 确认令牌与双人复核工单只能消费一次；重复使用会被拒绝。
- stdio MCP 子进程不再隐式继承宿主敏感环境变量，需要的变量必须在服务配置的 `env` 中显式提供。
- 个人工作区按租户分目录，旧全局 `workspace/` 文件不会自动迁移到租户目录；如需平滑升级应增加迁移脚本（本次未实现）。
- 非开发模式不再接受公开默认审计员 Key；升级后应读取启动生成的 `admin_auditor_key.txt` 或显式配置 `ADMIN_AUDITOR_KEY`。

## 2026-12-31 合入主仓库与第三轮补完

> 本副本的第一/二批修复已合入主仓库（版本 **0.3.0-alpha**，提交 `b69d158`），并在合入后继续修复了审查残留、补齐负向测试、用真实 DeepSeek Key 重跑 L1。
>
> 新的行为变化：确认令牌额外绑定 app/agent，并在确认前重跑 desc_pin/Schema/策略/涉密/工具绑定；复核工单绑定 tenant_id/action 并原子核销；新 Agent 必填 tenant_id；`tenant_admin` 写接口默认全部拒绝；`/admin/config` 需写权限；心跳需 Agent 凭证或管理员鉴权；审计员/租户管理员列表不返回明文 Key；个人工作区按租户分目录；L1 脚本已适配该目录；管理员界面移除固定默认 Key 与演示角色按钮；`tool_monitor` 仅以显式输出 Schema 判断字段漂移；`keyctl rotate` 无 `--apply` 不再更换任何密钥文件。
>
> 当前 L0/L1 数据与仍未验证项见 `docs/quality_baseline.md` 第八节、`docs/security_hardening_round3.md` 与 `docs/live_verify_report.md`（commit `b69d158`：43 pass / 0 fail / 2 blocked）。本节之前的内容是 2026-12-29 修复副本的历史记录，其中“原仓库未改动”“722 passed”“L1 未重跑”等表述以第八节和最新报告为准。
