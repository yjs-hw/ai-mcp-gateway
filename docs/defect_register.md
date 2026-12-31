# 缺陷登记表（Defect Register）

> 适用仓库：`yjs-hw/ai-mcp-gateway`
> 基线版本：`0.2.0-alpha`（main 分支 `dfac167`，2026-12-28）
> 用途：作为分批修复、负向回归测试、质量基线更新的唯一编号基准。
> 状态说明：编号 1–20 来自本轮代码审阅；实施前先按本表复现，修复后勾选状态。

## 使用规则

1. 每项修复必须具备：**修复前能复现失败、修复后能通过的负向测试**；只增加正向覆盖不算完成。
2. 测试描述或 docstring 必须明确标注「模块单测」或「生产主链路集成」，不得把单测写成运行时已生效。
3. 每批完成顺序：**小回归集 → 全量 L0 离线测试（当前 700 项口径）→ `docs/quality_baseline.md` 更新**。
4. L0 离线测试与 L1 真实验收分开记录；修复完成不自动等于 L1 通过，blocked/未验证项保持原口径。
5. 新增测试不得削弱现有 700 项全量门槛；若某修复改变了公开行为，必须在「公开行为变化」列明并在 CHANGELOG/接口文档同步。
6. 分批按修复依赖重排，不机械按编号执行。

## 缺陷一览

| 编号 | 优先级 | 缺陷 | 建议批次 | 公开行为变化 |
|---|---|---|---|---|
| 1 | P0 | 流式链路绕过涉密控制与输出策略 | 第一批 | 是（封堵绕过） |
| 2 | P0 | 租户策略串用、Agent 绑定工具可绕过 | 第一批 | 是（越权调用被拒） |
| 3 | P0 | 人工确认令牌未绑租户、可覆盖、工单可复用 | 第一批 | 是（需重新确认） |
| 4 | P0 | 智能体认证租户归属缺陷 | 第一批 | 是（无效 Agent 被拒） |
| 5 | P0 | 默认静态审计员 Key 可访问管理端只读接口 | 第一批 | 是（需显式配置审计员 Key） |
| 6 | P0 | 会话/任务预算键未按租户隔离 | 第一批 | 轻微（旧预算键失效） |
| 7 | P1 | Redis 固定窗口计数 TTL 被反复重置 | 第一批 | 是（Redis 限流窗口恢复） |
| 8 | P1 | 个人工作区全局共享、搜索可被符号链接带出 | 第一批 | 是（路径/目录可能调整） |
| 9 | P1 | stdio MCP 子进程继承完整宿主环境变量 | 第一批 | 是（子进程环境收窄） |
| 10 | P1 | MCP 2026-07-28 无状态协议未接入端点 | 第二批 | 是（新增版本支持或明确拒绝口径） |
| 11 | P1 | 多副本/多 worker 运行时状态只在单进程 | 第二批 | 否（行为一致化） |
| 12 | P1 | 流式幂等重放 SSE 形状不符合协议 | 第二批 | 是（重放响应形状修正） |
| 13 | P1 | 隐私摘要读环境默认值而非数据库生效值 | 第二批 | 仅展示值修正 |
| 14 | P1 | 流式路径缺 auto 级联、输出策略、缓存降级 | 第二批 | 文档或能力补齐 |
| 15 | P2 | PII 占位符跨消息冲突 | 第二批 | 是（掩码还原正确） |
| 16 | P2 | 管理端与个人端小问题（路径暴露/审计操作人/比较方式） | 第三批 | 轻微 |
| 17 | P2 | 工具执行异常未收口、参数校验偏弱 | 第三批 | 是（错误结构化） |
| 18 | P2 | async 路由中使用同步 SQLAlchemy Session | 第三批 | 否（性能） |
| 19 | P2 | SSRF 仅解析期校验，未钉扎 peer IP | 第三批 | 文档标注或安全加固 |
| 20 | P2 | 未接线模块（handles / semantic_inject）缺少运行时边界声明 | 第三批 | 仅文档/范围声明 |

---

## 逐项登记

### 1. 流式链路绕过涉密控制与输出策略
- **复现**：后台开启涉密模式并配置仅外网通道；`POST /v1/chat/completions` 带 `"stream": true`，请求未被按密级拦截；流式输出中包含手机号/`sk-...` 时未被掩码。
- **受影响主链路**：`gateway/pipeline.py` → `handle_stream()`（对照 `handle()` 的 6.9 涉密控制、8.1 通道过滤、`_apply_output_policy`）。
- **计划改动文件**：`gateway/pipeline.py`、`gateway/classified.py`（视需要抽取公共门禁函数）、`gateway/security/output_policy.py`（流式增量处理）、对应测试文件。
- **负向测试**：（a）涉密模式 + `stream:true` + 仅外网通道 → 403/`classification_denied`；（b）流式输出含手机号或密钥 → 返回被掩码。
- **验收证据**：pytest 负向用例通过；手工 curl 流式请求响应为 403 或合规通道；审计中存在涉密拒绝记录。
- **公开行为变化**：是。流式请求不再绕过涉密控制；流式输出开始脱敏。

### 2. 租户策略串用、Agent 绑定工具可绕过
- **复现**：（a）库中仅有全局 `ToolPolicy` 时，租户 A 调 `POST /v1/policy/me/rules`，规则写入全局 `custom_rules`；（b）租户 A/B 各自只有专属策略时，B 通过 `_policy_for()` 可能拿到 A 的 `rows[0]`；（c）Agent 的 `bound_tools=["calculator"]`，仍可通过 `/v1/tools/call` 或 `/mcp tools/call` 调用 `write_text_file`。
- **受影响主链路**：`gateway/main.py: my_add_rule()`、`gateway/personal.py: _policy_for()`、`gateway/agent_loop.py: _tool_actions()`、`gateway/pipeline.py: handle_tool()`、`gateway/mcp/server.py: tools/list`。
- **计划改动文件**：上述文件及 `gateway/mcp/policy.py`（统一策略解析函数）、测试文件。
- **负向测试**：（a）租户加规则后全局策略不变，仅生成租户专属策略行；（b）跨租户策略互不可见；（c）`bound_tools` 之外的 `tools/call` 返回 403；`tools/list` 仅返回绑定工具。
- **验收证据**：pytest 中 DB 断言 + 接口断言；审计记录越权拒绝。
- **公开行为变化**：是。租户自服务规则只作用于本租户；绑定工具从“展示过滤”变为“执行强制”。

### 3. 人工确认令牌未绑租户、可覆盖、工单可复用
- **复现**：（a）`authorize()` 对同工具同参数重复生成相同 `cf-...` token，后一次覆盖前一次 KV 记录；（b）KV 记录不含 `tenant_id`，租户 B 使用租户 A 的 `confirm_token` 可完成确认；（c）双人复核工单 `approved` 后 `assert_approved()` 不消费工单，可在有效期内重复执行同一高危调用。
- **受影响主链路**：`gateway/mcp/policy.py: authorize()/confirm_and_execute()`、`gateway/approvals.py: assert_approved()`、`gateway/pipeline.py: handle_tool()`。
- **计划改动文件**：上述文件、`gateway/models.py`（若工单增加 `used_at/consumed` 字段需迁移）、`gateway/database.py`（迁移）。
- **负向测试**：（a）token 为高熵随机值且不同请求不同；（b）跨租户确认 403/400；（c）同一 token 二次确认失败；（d）同一复核工单执行一次后再次执行被拒。
- **验收证据**：pytest 负向用例 + 手工走一遍高风险工具「挂起→确认→执行→重放失败」流程。
- **公开行为变化**：是。确认 token 不可跨租户/不可重复使用；客户端仍通过返回的 token 确认，接口形状不变。

### 4. 智能体认证租户归属缺陷
- **复现**：（a）创建绑定到已停用租户的 Agent，使用其 Key 调 `/v1/chat/completions` 可通过认证；（b）创建 `tenant_id` 为空的 Agent，认证时被回退到第一个启用租户；`status="disabled"` 等非 active 状态未被拦截。
- **受影响主链路**：`gateway/security/auth.py: authenticate_agent()`。
- **计划改动文件**：`gateway/security/auth.py`、测试文件。
- **负向测试**：停用租户的 Agent 返回 401；无租户 Agent 返回 401；非 active 状态返回 401。
- **验收证据**：pytest 覆盖上述三种场景；既有正常 Agent 用例保持通过。
- **公开行为变化**：是。无效/孤儿 Agent 不再被认证。

### 5. 默认静态审计员 Key 可访问管理端只读接口
- **复现**：未设置 `ADMIN_AUDITOR_KEY` 时，使用 `X-Admin-Key: gw-admin-auditor-key` 请求任一管理员只读 GET 接口返回 200。
- **受影响主链路**：`gateway/config.py`（`admin_auditor_key` 默认值）、`gateway/auth_session.py: actor_from_key()`、`gateway/security/keygen.py`。
- **计划改动文件**：`gateway/config.py`、`gateway/security/keygen.py`、`gateway/auth_session.py`、启动脚本/`.env.example`/`使用说明.txt`、测试文件。
- **负向测试**：未配置审计员 Key 时默认值登录失败；显式配置后只读接口可用、写接口仍 403；Key 比较使用常量时间。
- **验收证据**：pytest；启动日志提示随机审计员 Key 的保存位置（如单独文件/环境变量）。
- **公开行为变化**：是。默认静态审计员 Key 失效；部署者需显式配置或读取生成的随机值。

### 6. 会话/任务预算键未按租户隔离
- **复现**：两个不同租户使用相同的 `X-Session-Id` 或 `session_id` 请求，读写同一个 `session_budget:{session_id}`；使用相同 `Mcp-Task-Id` 共享 `task_budget:{task_id}`。
- **受影响主链路**：`gateway/governance/budget.py`（`_key`、`task_budget_key`、`extract_session_id`、`extract_task_id`）。
- **计划改动文件**：`gateway/governance/budget.py`、调用方 `gateway/pipeline.py` / `gateway/agent_loop.py`（传递 tenant_id）、测试文件。
- **负向测试**：租户 A 扣减预算后租户 B 同 `session_id` 的预算仍为初始值；A 熔断不影响 B。
- **验收证据**：pytest + 审计/预算状态断言。
- **公开行为变化**：轻微。已有预算键命名空间变化，上线后旧会话预算从零开始。

### 7. Redis 固定窗口计数 TTL 被反复重置
- **复现**：使用 Redis 后端，在 60 秒内持续调用 `authorize()` 触发 `toolrate:{tool}:{tenant}` 超过阈值；即使超过 60 秒窗口，计数仍不归零，持续返回「调用频率超过上限」。对照 `MemoryBackend.incr` 只在首次创建时设置 TTL。
- **受影响主链路**：`gateway/store.py: RedisBackend.incr()/incrbyfloat()`；`gateway/mcp/policy.py: authorize()` 限流计数。
- **计划改动文件**：`gateway/store.py`、测试文件（fakeredis 或真实 Redis）。
- **负向测试**：窗口内超限拒绝；窗口结束后恢复放行；内存与 Redis 后端语义一致。
- **验收证据**：pytest（fakeredis）+ 可选真实 Redis 集成测试。
- **公开行为变化**：是。Redis 模式下工具限流窗口按预期重置。

### 8. 个人工作区全局共享、搜索可被符号链接带出
- **复现**：在工作区创建符号链接指向 `/etc/passwd`（或 Windows 对应外部文件），调用 `search_files(query="root", path=".")` 返回外部文件内容；两个不同租户读写同一个 `workspace/` 目录。
- **受影响主链路**：`gateway/mcp/executor.py: _workspace_root()/_search_files()/_list_files()/_workspace_path()`。
- **计划改动文件**：`gateway/mcp/executor.py`、`gateway/config.py`（若增加按租户工作区配置）、测试文件。
- **负向测试**：越界符号链接不被读取；`resolve()` 后不在 root 内的文件被跳过；若实现租户分目录，A 读不到 B 文件。
- **验收证据**：pytest 使用 `tmp_path` 构造符号链接与双租户场景。
- **公开行为变化**：是。工作区路径可能从全局 `workspace/` 调整为按租户/按 Agent 分目录；需在迁移/使用说明中提示。

### 9. stdio MCP 子进程继承完整宿主环境变量
- **复现**：注册一个 stdio MCP（如输出自身环境变量的脚本），调用工具后子进程环境包含 `ADMIN_MASTER_KEY`、`MODEL_API_KEY`、`DATABASE_URL` 等。
- **受影响主链路**：`gateway/mcp/client.py: _StdioSession._start()`（`env = dict(os.environ)`）。
- **计划改动文件**：`gateway/mcp/client.py`、测试文件。
- **负向测试**：子进程环境中不存在敏感变量；`PATH`/`SystemRoot` 等必要变量与显式配置的 `env` 仍存在。
- **验收证据**：pytest 启动最小 echo 脚本/子进程检查环境变量。
- **公开行为变化**：是。依赖宿主环境变量隐式传递的 MCP Server 需改为在注册 `env` 中显式声明，需在 README/使用说明中提示。

### 10. MCP 2026-07-28 无状态协议未接入端点
- **复现**：向 `/mcp` 发送 `MCP-Protocol-Version: 2026-07-28` 的 `initialize` 或 `tools/call`，返回 JSON-RPC `-32600 Unsupported MCP-Protocol-Version`；`stateless.resolve_adapter("2026-07-28")` 在运行时无调用点，仅 `extract_stateless_context()` 在 `pipeline.handle_tool()` 中局部使用。
- **受影响主链路**：`gateway/mcp/stateless.py`、`gateway/mcp/server.py`（`PROTOCOL_VERSION`/`SUPPORTED_PROTOCOL_VERSIONS`/`handle_mcp` 版本校验）、`gateway/mcp/client.py`。
- **计划改动文件**：`gateway/mcp/server.py`、`gateway/mcp/client.py`、如不启用则更新 README/API 契约与能力声明。
- **负向测试**：若启用：2026-07-28 版本头可完成 `initialize` 与 `tools/call`，旧版本继续兼容；若暂不启用：明确返回稳定错误且文档标注“预留未启用”。
- **验收证据**：pytest + 手工 curl `/mcp`；文档与返回一致。
- **公开行为变化**：是。新增版本支持或明确拒绝口径。

### 11. 多副本/多 worker 运行时状态只在单进程
- **复现**：两进程共享同一 DB/Redis：（a）进程 A 应用目标模式后进程 B 的 `settings` 仍为旧值；（b）进程 A `sync_server` 后进程 B 的 `_ROUTES` 无该工具，调用报未实现/找不到路由；（c）租户级限流在两个进程各自计数，总放行量约 2 倍；（d）登录失败锁定只在单进程生效。
- **受影响主链路**：`gateway/profiles.py: _apply_settings`、`gateway/mcp/client.py: _ROUTES/load_routes/sync_server`、`gateway/governance/ratelimit.py`、`gateway/auth_session.py: _fails`。
- **计划改动文件**：上述模块；`gateway/store.py`（Redis 共享计数/缓存）；必要时主启动入口。
- **负向测试**：双进程 + 共享 Redis 下模式/路由/租户限流/登录锁一致；或至少在 README 明确单进程限制并加启动告警。
- **验收证据**：pytest（fakeredis 多实例模拟）+ 可选双进程 L1 脚本。
- **公开行为变化**：否。多副本行为与文档声明一致化。

### 12. 流式幂等重放 SSE 形状不符合协议
- **复现**：对 `/v1/messages` 或 `/v1/responses` 发 `stream:true` 且带相同 `Idempotency-Key` 的重复请求，第二次响应只有一条 `data: {...}`，缺少 Anthropic `message_start/content_block_delta/message_stop` 或 Responses `response.created/response.completed` 事件序列。
- **受影响主链路**：`gateway/pipeline.py: handle_stream()` 的 `except _IdempotentHit` 分支。
- **计划改动文件**：`gateway/pipeline.py`、`gateway/protocols/messages.py`、`gateway/protocols/responses.py`、测试文件。
- **负向测试**：Messages/Responses 流式重复请求输出完整事件族，SDK 解析成功；Chat 端点保持 `data: [DONE]`。
- **验收证据**：pytest 解析事件序列断言。
- **公开行为变化**：是。幂等重放流的响应形状修正为协议合法事件流。

### 13. 隐私摘要读环境默认值而非数据库生效值
- **复现**：后台将涉密模式切为开启（写入 `system_settings`），`GET /v1/workspace` 的 `privacy.classified_mode` 与 `GET /admin/privacy/summary` 仍返回 `false`。
- **受影响主链路**：`gateway/personal.py: get_workspace()`、`gateway/admin/ops.py: privacy_summary()`。
- **计划改动文件**：上述两文件及测试文件。
- **负向测试**：后台切换涉密模式后，两接口与 `classified.is_enabled(db)` 保持一致。
- **验收证据**：pytest 接口断言。
- **公开行为变化**：仅展示值修正。

### 14. 流式路径缺 auto 级联、输出策略、缓存降级
- **复现**：`stream:true` 且 `strategy:"auto"` 时，`handle_stream()` 把 auto 改为 smart，无任务复杂度预判与级联升配；首 token 前全部上游失败无缓存降级；输出策略缺失（与 #1 联动）。
- **受影响主链路**：`gateway/pipeline.py: handle_stream()`。
- **计划改动文件**：`gateway/pipeline.py`、`gateway/router.py`（如需流式判定）、`docs/personal_mcp_harness.md`/API 契约。
- **负向测试**：若短期不实现，文档明确列明流式不支持项并有测试固定当前行为；若实现，流式 auto 简单任务走轻量通道、解析失败升级旗舰，且输出策略生效。
- **验收证据**：pytest 或文档评审记录。
- **公开行为变化**：文档口径或流式能力补齐。

### 15. PII 占位符跨消息冲突
- **复现**：请求包含两条用户消息，各含一个手机号；`_redact_payload()` 分别调用 `redact_text()`，两次都生成 `{PHONE#1}`，`mask_map.update()` 后第二条映射覆盖第一条；输出还原时两处都变成第二个号码的掩码。
- **受影响主链路**：`gateway/security/policy_engine.py: redact_text()`、`gateway/pipeline.py: _redact_payload()`。
- **计划改动文件**：上述文件及测试文件。
- **负向测试**：两条消息各含不同手机号，上游看到不同占位符，输出还原后各自掩码正确。
- **验收证据**：pytest。
- **公开行为变化**：是。占位符编号策略调整，输出掩码更准确。

### 16. 管理端与个人端小问题
- **复现**：（a）`GET /v1/workspace` 返回 `mcp.bridge.python`/`script` 的宿主机绝对路径给普通租户 Key；（b）`POST /admin/privacy/clear-cache` 的审计 `operator` 硬编码为 `"admin"`；（c）`actor_from_key()` 使用 `==` 比较 Key；（d）`POST /v1/policy/me/rules` 修改策略未写审计。
- **受影响主链路**：`gateway/personal.py`、`gateway/admin/ops.py`、`gateway/auth_session.py`、`gateway/main.py: my_add_rule()`。
- **计划改动文件**：上述文件及测试文件。
- **负向测试**：（a）普通租户看不到宿主机绝对路径（或仅返回相对路径/仅管理员可见）；（b）清缓存审计 operator 为当前 actor；（c）Key 比较使用 `hmac.compare_digest`；（d）添加租户规则产生审计记录。
- **验收证据**：pytest 接口/审计断言。
- **公开行为变化**：轻微。

### 17. 工具执行异常未收口、参数校验偏弱
- **复现**：（a）调用 `list_files` 传 `{"limit": "abc"}`，`int(...)` 抛 `ValueError` 冒泡为 500；（b）`validate_params()` 不校验 enum、布尔、嵌套对象、多余字段，非法参数可进入执行器。
- **受影响主链路**：`gateway/mcp/executor.py: ToolExecutor.execute()`、`gateway/mcp/registry.py: validate_params()`。
- **计划改动文件**：上述两文件及测试文件。
- **负向测试**：非法 `limit` 返回结构化 `{"error": ...}` 而非 500；schema enum/类型/多余字段约束生效；既有工具正常调用不回归。
- **验收证据**：pytest。
- **公开行为变化**：是。错误响应结构化，非法参数更早被拒。

### 18. async 路由中使用同步 SQLAlchemy Session
- **复现**：`gateway/main.py` 中 `async def chat_completions/agents_run/tools_call` 等路由持有同步 `SessionLocal`，在高并发/慢查询下阻塞事件循环，其他请求延迟上升。
- **受影响主链路**：`gateway/main.py`、`gateway/database.py`。
- **计划改动文件**：`gateway/main.py`（纯 DB/同步路由改 `def` 放线程池）或引入异步 SQLAlchemy；测试/压测脚本。
- **负向测试**：并发压测对比 P99；单测确认路由行为不变。
- **验收证据**：压测记录（L1/基准脚本）与测试。
- **公开行为变化**：否。性能与并发能力改善。

### 19. SSRF 仅解析期校验，未钉扎 peer IP
- **复现**：`assert_url_allowed()` 解析校验与 `httpx` 实际连接是两次 DNS 解析，存在 DNS 重绑定窗口；`resolve_allowed_ips()/assert_peer_ip_pinned()` 已实现但未接入 `mcp/client._rpc()`。
- **受影响主链路**：`gateway/security/ssrf.py`、`gateway/mcp/client.py: _rpc()`。
- **计划改动文件**：`gateway/mcp/client.py`（自定义 transport/resolver 固定已校验 IP）、`gateway/security/ssrf.py`、README/能力声明。
- **负向测试**：若实现：劫持 DNS 返回内网 IP 时连接被拒；若暂不实现：文档明确标注“仅解析期校验，未钉扎连接层”，L1 保持未验证。
- **验收证据**：pytest/ssrf 回归 + 文档检查。
- **公开行为变化**：文档标注或安全加固。

### 20. 未接线模块缺少运行时边界声明
- **复现**：搜索 `create_handle`/`get_handle`，仅出现在 `gateway/mcp/handles.py`、`bench_new_modules.py`、`tests/test_coverage_handles.py`；搜索 `semantic_inject` 在生产主链路无引用。运行时不会触发任务句柄或语义注入逻辑。
- **受影响主链路**：`gateway/mcp/handles.py`、`gateway/governance/semantic_inject.py`、`README.md`、`docs/quality_baseline.md`。
- **计划改动文件**：若要接入：`gateway/pipeline.py`/`gateway/mcp/server.py`/`gateway/mcp/executor.py`；若不接入：README、质量基线、能力矩阵移除“已生效”暗示。
- **负向测试**：接入时验证入口认证、租户/应用归属、TTL/终态/取消、成本结算、跨副本行为；不接入时测试仅标「模块单测」，文档明确“未接入运行时”。
- **验收证据**：pytest 集成测试或文档检查记录。
- **公开行为变化**：仅文档/范围声明，除非接入。

---

## 批次与回归流程

| 批次 | 范围 | 包含编号 |
|---|---|---|
| 第一批 | 隔离、鉴权、计费、存储与启动安全 | 1、2、3、4、5、6、7、8、9 |
| 第二批 | 多副本一致性、流式会话、协议与状态一致性 | 10、11、12、13、14、15 |
| 第三批 | 工程质量与范围声明（含代码健壮性、性能） | 16、17、18、19、20 |

每批流程：

1. 先跑对应缺陷的小回归集（新增负向用例）；
2. 再跑全量 L0：`python -m pytest -q --cov=gateway ...` + `python scripts/check_coverage.py --json coverage.json`；
3. 运行 `python scripts/smoke_check.py` 与 ruff/bandit/pip-audit（按 `docs/quality_baseline.md` 现有口径）；
4. 更新 `docs/quality_baseline.md` 的“已修复 / 仍未验证”清单与 CHANGELOG；
5. 涉及真实外部前提的项（Redis 多进程、真实模型、公网 DNS 重绑定）继续走 `scripts/live_verify.py`，缺前提时标 `blocked`，不伪造通过。

## 本轮修复状态（2026-12-29，基于本目录副本）

> 说明：以下状态只针对本副本代码与 L0 离线测试；原仓库未改动。L1 真实验收未在本次重新执行。

| 编号 | 状态 | 实施与验证摘要 |
|---|---|---|
| 1 | 已修复（L0） | `handle_stream` 接入涉密门禁（密级/Agent clearance/通道过滤，拒绝写审计）与输出策略（占位符还原+脱敏、跨 chunk 尾部窗口、间接注入标记）；新增流式掩码单测与流式回退测试适配 |
| 2 | 已修复（L0） | 个人端专属策略优先、不再 `rows[0]` 串用；`my_add_rule` 只改租户专属策略；Agent `bound_tools` 在 `tools/list` 与 `/v1/tools/call` 均强制校验（403 `tool_not_bound`）；新增管理端/调用负向测试 |
| 3 | 已修复（L0） | 确认令牌改为 `cf-` 高熵随机值并绑定租户；跨租户/重复使用报 `invalid_confirm_token`；`ApprovalTicket` 增加 `used_at`，复核工单一次性消费（`approval_consumed`）；新增单测 |
| 4 | 已修复（L0） | Agent 认证要求存在且启用中的租户，缺失/停用/暂停/吊销一律 `(None, None)`；新注册 Agent 强制显式 `tenant_id`；同步更新既有测试数据并新增负向测试 |
| 5 | 已修复（L0） | 非开发模式拒绝默认审计员 Key，启动时自动生成随机审计员 Key 写入 `admin_auditor_key.txt`；`compare_digest` 比较；新增单测 |
| 6 | 已修复（L0） | 会话/任务预算键带 `tenant_id`，主链路调用已传入；新增租户隔离单测 |
| 7 | 已修复（L0） | `RedisBackend.incr/incrbyfloat` 仅首次 `SET NX EX` 设置 TTL，后续累加不重置；用 FakeRedis 单测 TTL 次数验证 |
| 8 | 已修复（L0） | 个人工作区按 `workspace/tenants/<tenant_id>` 隔离；符号链接解析越界拒绝读取、列表跳过；新增隔离/越界单测 |
| 9 | 已修复（L0） | stdio MCP 子进程改为最小环境变量白名单 + 显式 env；新增白名单单测；更新旧“继承宿主 env”测试为新安全语义 |
| 10 | 部分修复（L0） | `/mcp` 支持 `2026-07-28` 版本头与 `initialize` 协商；请求上下文仍复用既有 `extract_stateless_context`，完整无状态多副本语义需 L1 验证 |
| 11 | 未修复 | 多副本/多 worker 运行时状态仍在进程内，需要 Redis 化改造 |
| 12 | 已修复（L0） | 流式幂等命中按 messages/responses 翻译器重放完整 SSE 事件序列；新增协议形状单测 |
| 13 | 已修复（L0） | `privacy_summary` 与个人工作台涉密封装改用数据库生效值 `_classified_active`，并修复缺省分支 `settings` 未导入问题 |
| 14 | 部分修复 | 流式输出策略已接入；auto 级联/缓存降级等其余项未完整改造 |
| 15 | 已修复（L0） | `redact_text` 支持跨消息共享计数器，多消息占位符不再互相覆盖；新增单测 |
| 16 | 部分修复（L0） | 清缓存接口补管理员写权限与操作人审计；管理端/登录 Key 比较改 `compare_digest`；个人端 bridge 返回相对文件名。其余小项按需后续处理 |
| 17 | 部分修复（L0） | 执行器异常收口为结构化 `{"error": ...}`，`amount` 非数值拒绝；`validate_params` 的 enum/嵌套/多余字段强校验仍未完整实现 |
| 18 | 未修复 | async 路由仍使用同步 SQLAlchemy Session |
| 19 | 未修复 | SSRF 仅解析期校验，连接期 IP 钉扎未做 |
| 20 | 未接线（已声明） | `handles.py` 与 `semantic_inject.py` 仍未接入主链路；本次不伪造为已生效 |

### 验证基线（本副本）

- 全量 L0：`pytest -q --cov=gateway ...` → **715 passed**（原 700 项 + 新增/强化 15 项）
- 覆盖率：total **78.74%**、security **87.89%**、mcp **83.59%**，`scripts/check_coverage.py` 全部门槛 PASS
- 离线冒烟：`scripts/smoke_check.py` 通过
- 静态检查：`ruff check gateway tests scripts` All checks passed
- 完整性基线：已按修改后的核心文件重新生成 `gateway/security/baseline.json`
- 新增测试文件：`tests/test_security_hardening_fixes.py`



---

## 第二轮修复状态（2026-12-29）

| 编号 | 状态 | 说明 |
|---|---|---|
| 11 多副本状态 | 部分修复 | profiles 快照与 MCP 路由版本经共享数据库跨 worker 刷新；句柄经 kv_store（配置 Redis 时跨进程）；未把全部状态迁入 Redis |
| 17 参数强校验 | 已修复 | `validate_params` / `validation_error` 递归 JSON Schema 子集强校验接入主链路 |
| 18 async 路由同步 DB | 部分修复 | MCP 工具治理热路径（认证/策略/审计/涉密/确认/句柄）经 `run_db` 线程池分流；普通 chat/stream/admin 全量 AsyncSession 未迁移 |
| 19 SSRF 连接期钉扎 | 已修复 | pinned transport 连接已校验 IP，覆盖模型、语义缓存、HTTP MCP、RSS、管理探测 |
| 20 handles / semantic_inject 未接线 | 已修复 | 二者均接入 `/v1/tools/call` 主链路并新增集成回归，句柄共享化 |

---

## 第三轮整合状态（2026-12-31，已合入主仓库 0.3.0-alpha，提交 `b69d158`）

> 第一/二轮修复已从修复副本合入主仓库；本轮继续修复审查残留并完成真实模型 L1（43 pass / 0 fail / 2 blocked）。详见 `docs/security_hardening_round3.md` 与 `docs/quality_baseline.md` 第八节。

| 编号 | 最终状态 | 第三轮补充 / 证据 |
|---|---|---|
| 1 流式涉密/输出策略 | 已修复（L0 + L1 旁路回归） | 合入流式门禁/输出策略；L1 场景 1/2 真实模型流式与真实 MCP 通过 |
| 2 租户策略/Agent 绑定 | 已修复（L0） | 合入 `bound_tools` 双入口强制；确认前对令牌载荷重跑绑定；`resolve_agent` 必须有凭证 |
| 3 确认令牌 | 已修复（L0） | 追加 app/agent 绑定、确认前重跑 desc_pin/Schema/authorize/涉密/绑定、原子 `GET+DEL`；新增跨 Agent/跨租户/并发消费测试 |
| 4 Agent 认证租户归属 | 已修复（L0） | 合入停用租户/无租户拒绝；新 Agent 必填 tenant_id |
| 5 管理端 RBAC/密钥暴露 | 部分修复（L0） | 审计员 Key 随机化、不打印明文、Windows ACL/`.gitignore`；列表对 auditor/tenant_admin 掩码；tenant_admin 写接口默认拒绝；心跳鉴权；`/admin/config` 写权限。**租户管理员部分读接口/导出仍未全量按租户过滤，完整 RBAC 未完成** |
| 6 预算隔离 | 已修复（L0） | tenant_id 隔离基础上，task+session 同时检查/累计、加 TTL；新增双维度测试 |
| 7 Redis 固定窗口 TTL | 已修复（L0） | 合入；另有 Redis 多副本 L1 证据 |
| 8 工作区隔离/符号链接 | 已修复（L0） | 合入租户目录；Windows 无语义链接权限时测试用目录联接等价验证；L1 内置写文件检查已适配新目录 |
| 9 stdio 环境泄漏 | 已修复（L0） | 合入最小 env 白名单；官方 fetch/filesystem L1 在收窄环境下真实运行通过 |
| 10 MCP 2026-07-28/版本协商 | 部分修复 | 版本头/initialize 按客户端支持版本协商；完整无状态多副本语义仍需 L1/后续 |
| 11 多副本状态 | 部分修复 | profiles/路由版本（共享 DB）、句柄（kv_store）、限流与配额（Redis/共享 DB）已覆盖；其他进程内状态未迁移；L1 双进程限流/配额 429 通过 |
| 12 流式幂等重放 | 已修复（L0） | 第一/二轮已接入翻译器重放；并发幂等占位仍未实现（见 B9） |
| 13 隐私/涉密状态取值 | 已修复（L0） | 第一/二轮已改用 DB 生效值 |
| 14 auto 级联/缓存降级 | 部分修复 | 流式输出策略接入；auto 级联与缓存降级未完整改造 |
| 15 PII 占位符跨消息 | 已修复（L0） | 共享计数器已合入并回归 |
| 16 管理端/个人端小问题 | 部分修复 | 前端 XSS/默认 Key/演示角色清理、掩码、心跳/配置写权限、审计操作人等已做；其余小项未全量处理 |
| 17 参数强校验/执行异常 | 部分修复 | 递归 JSON Schema 强校验已接入；执行器未实现/上游 isError 的审计计费语义未完全收口 |
| 18 async 同步 Session | 部分修复 | MCP 工具治理热路径 `run_db` 分流已合入；普通 chat/stream/admin 全量 AsyncSession 未迁移 |
| 19 SSRF 连接期钉扎 | 已修复（L0） | pinned transport 合入并 fail-closed；模型/语义缓存/HTTP MCP/RSS/管理探测接入；真实 SSRF L1 仍为 6/8（httpbin/Ollama 外部前提 blocked） |
| 20 未接线模块 | 已修复 | handles / semantic_inject 已接 `/v1/tools/call` 主链路并有集成回归；多副本语义边界见文档 |

### 第三轮新增测试（2026-12-31）

- `tests/test_security_hardening_round3.py`：16 项，覆盖确认令牌绑定/并发消费、工单动作租户与核销、签名 nonce 顺序、限流租户隔离、双维度预算、语义缓存模型/数字实体隔离、输出密钥掩码、tool_monitor 输出 Schema 与租户隔离、Agent 身份凭证、管理端掩码逻辑。
- 全量 L0：**738 passed**；覆盖率 total **77.99%**、security **87.08%**、mcp **80.83%**（全部门槛 PASS）。
- 真实模型 L1（commit `b69d158`）：**43 pass / 0 fail / 2 blocked / 0 not_verified / 45 total，overall=partial**；场景 1/2/4 pass，场景 3 仅 httpbin 403 与 Ollama blocked。

---

## PostgreSQL 实库验证追加项（2026-12-31，0.3.1-alpha，提交 `77b505e`）

真实 PostgreSQL 16.16 升级测试新发现 1 项此前 SQLite 测试未暴露的缺陷：

| 编号 | 状态 | 修复与证据 |
|---|---|---|
| 21 长外部 MCP 工具名在 PostgreSQL 上写入复核/审计失败 | 已修复（PG 实跑 + L0 回归） | `tool_registry.name` 已允许 128 字符，但 `approval_tickets.tool_name`、`audit_logs.tool_name` 仍为 `varchar(64)`；PG 上 91 字符工具名写工单触发 `StringDataRightTruncation`。模型两列改为 128，PG 迁移对三列执行 `ALTER COLUMN ... TYPE VARCHAR(128)`，并新增 `tests/test_postgres_schema_compat.py`（2 项）。修复后在 PG 16.16 上完成 91/90 字符工具名写入/管理 API 创建与清理；CI `infra` job 在 `postgres:16` 上再次验证 93/94 字符工具名及五表写入。详见 `docs/quality_baseline.md` 第九节。 |

> 0.3.1-alpha 同时完成本地 Helm 3.21.3 lint/template、GitHub Actions 官方 Redis 7 + PostgreSQL 16 服务集成和真实 Docker 构建/容器冒烟；随后用真实 Ollama v0.1.48（qwen2:0.5b）补跑 L1，S3-08 通过，L1 更新为 44 pass / 0 fail / 1 blocked（仅公网 httpbin loopback 302 blocked）。较新 Ollama 版本未验证；其余仍未验证项（httpbin loopback 302、Helm 集群实装、Docker Compose 全栈、生产流量、独立审计、供应商账单）见质量基线 9.6，不得写成已通过。
