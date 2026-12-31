# API 端点契约（管理后台 /admin 前缀）

统一鉴权：请求头 `X-Admin-Key`。
- `require_admin`：master / auditor / admin 角色可读；错误 Key → 401 `未登录或登录已过期，请重新填写管理密钥`
- `require_admin_write`：master / admin 可写；auditor 只读 → 403 `没有权限：审计员为只读账号，不能做修改操作`
- 错误统一返回 `{"error": {"code": "...", "message": "..."}}`，不返回堆栈、不泄露密钥。

---

## 1. GET /admin/overview
首页"状态+下一步"。

**响应 200：**
```json
{
  "running": true,
  "privacy_protected": true,
  "mode": "portable",            // portable | professional（有 redis_url 且非空=professional）
  "storage_engine": "sqlite",   // sqlite | redis
  "today_calls": 0,
  "budget_used": 0.0,
  "budget_limit": 0.5,           // settings.session_budget_limit
  "anomaly_count": 0,            // 今日 status_code>=500 或 decision=deny
  "agents_online": 1,
  "agents_total": 1,
  "tools_count": 4,
  "channels_enabled": 3,
  "security": {
    "prompt_inject_enabled": true,
    "ssrf_protection_enabled": true,
    "session_budget_enabled": true,
    "fingerprint_enabled": true,
    "desensitize_enabled": true
  }
}
```

## 2. GET /admin/mode
**响应 200：**
```json
{
  "mode": "portable",
  "storage_engine": "sqlite",
  "note": "SQLite+内存缓存=便携模式(中小流量)；Redis共享存储=专业模式(多副本)"
}
```

---

## 3. Agent 注册表

### POST /admin/agents（require_admin_write）
**请求体：**
```json
{
  "name": "我的Agent",
  "capabilities": ["chat", "tools"],
  "callback_url": "http://127.0.0.1:9000/callback",
  "heartbeat_interval": 60,
  "budget_limit": 5.0,
  "risk_level": "low",           // low | medium | high
  "tenant_id": null,             // 可空
  "tool_names": ["query_stock"]  // 可选，绑定已有工具
}
```
**响应 200（credential 仅本次明文返回）：**
```json
{
  "agent_id": "agent-xxxxxxxx",
  "agent_name": "我的Agent",
  "credential": "agc-xxxxxxxx",
  "bound_tools": ["query_stock"]
}
```

### GET /admin/agents（require_admin）
卡片列表，credential 只返回掩码。
**响应 200：**
```json
[{
  "agent_id": "agent-xxx",
  "name": "我的Agent",
  "capabilities": ["chat"],
  "callback_url": "http://...",
  "credential_masked": "enc:***",
  "heartbeat_interval": 60,
  "budget_limit": 5.0,
  "budget_used": 0.0,
  "risk_level": "low",
  "tenant_id": null,
  "status": "offline",           // online | offline | paused
  "last_heartbeat_at": null,
  "today_calls": 0,
  "bound_tools": ["query_stock"]
}]
```

### POST /admin/agents/{agent_id}/heartbeat
更新 `last_heartbeat_at`、置 `status=online`。无需管理密钥（Agent 自报心跳）。
**响应 200：** `{"ok": true, "agent_id": "...", "status": "online", "last_heartbeat_at": "..."}`

### POST /admin/agents/{agent_id}/pause 与 /resume（require_admin_write）
**响应 200：** `{"ok": true, "agent_id": "...", "status": "paused" | "online"}`

### POST /admin/agents/{agent_id}/test_connection（require_admin）
对 callback_url 发轻探（回环放行，整体 try/except）。
**响应 200：**
```json
{"ok": true, "latency_ms": 12.3, "detail": "回调可达，HTTP 200"}
```

---

## 4. 三步接入向导（真实模型通道）

### GET /admin/onboarding/scenarios（require_admin）
**响应 200：**
```json
[
  {"key": "gov_query", "name": "政务/金融查询助手", "level": 1, "level_name": "只读辅助",
   "tools": [{"name": "list_files", "description": "列出工作区内的公开文档", "risk_level": "low"},
             {"name": "current_time", "description": "读取当前日期与时间", "risk_level": "low"}],
   "policy_profile": "fintech"},
  {"key": "cs_ticket", "name": "智能客服工单", "level": 2,
   "tools": [{"name": "list_files", ...}, {"name": "write_text_file", ...}],
   "policy_profile": "standard"},
  {"key": "finance_expense", "...": "..."},
  {"key": "ops_orchestrator", "...": "..."},
  {"key": "classified_docs", "...": "..."}
]
```
五个场景的 `tools` 全部是**真实内置可执行工具**（`list_files`、`current_time`、
`calculator`、`write_text_file`、`search_files`、`read_text_file`），不再包含
`policy_search` / `inventory_add` 等无执行器的演示工具。

### POST /admin/onboarding/generate（require_admin_write）
真实闭环：必须提供真实模型 API Key（演示上游已移除）。接口创建一个**禁用中的
模型通道草稿**，并创建/复用当前租户下绑定真实内置工具的 Agent；不会创建任何
`is_demo` 工具，也不会把占位 Key 当成真实通道。
**请求体：**
```json
{
  "scenario": "gov_query",
  "provider": "deepseek",
  "model": "deepseek-chat",
  "base_url": "https://api.deepseek.com/v1",
  "api_key": "<real model key>",
  "tenant_id": null
}
```
`provider` 必须是已注册适配器（`deepseek` / `openai` / `qwen` / `ernie`）；
`base_url` 必须包含实际 API 路径（例如 OpenAI 兼容端点以 `/v1` 结尾）；
`tenant_id` 为空时使用第一个启用中的租户。`use_demo_upstream=true` 会返回
400 `onboarding_demo_removed`；缺少真实 Key 返回 400 `onboarding_api_key_required`。

**响应 200：**
```json
{
  "agent_id": "agent-xxx",
  "agent_name": "政务/金融查询助手Agent",
  "tenant_id": "tenant-id",
  "channel_id": "channel-id",
  "channel_name": "向导-gov_query-ab12cd",
  "channel_enabled": false,
  "provider": "deepseek",
  "model": "deepseek-chat",
  "base_url": "https://api.deepseek.com/v1",
  "credential": "agc-xxx",       // 新建时返回；复用已存在 Agent 时为 null
  "tools": [{"name": "list_files", "description": "列出工作区内的公开文档", "risk_level": "low"},
            {"name": "current_time", "description": "读取当前日期与时间", "risk_level": "low"}],
  "policy": {"policy_profile": "fintech", "allowed_actions": "query,get,list",
             "amount_threshold": 0.0, "rate_limit": 30},
  "policy_note": "policy 为场景建议画像；实际授权仍以已配置的工具策略为准。",
  "code_snippet": "curl -X POST http://<当前请求 Host>/v1/tools/call -H \"X-API-Key: <当前租户 Key>\" -d '{...list_files...}'",
  "test_required": true,
  "next_step": "调用 /admin/onboarding/test（带 agent_id 与 channel_id）..."
}
```
`code_snippet` 使用当前请求的真实 Host/端口与当前租户 API Key，可直接执行；它
包含敏感凭据，只应在管理员本机查看，不要写入文档或 Issue。

### POST /admin/onboarding/test（require_admin）
**请求体：** `{"agent_id": "agent-xxx", "channel_id": "channel-id"}`
`channel_id` 可省略；省略时沿用旧的“测试已启用且 ready 的通道”行为；传入时测试
指定草稿通道，**只有真实调用上游成功才将其 `enabled=true`**。

**响应 200（真实成功）：**
```json
{"ok": true, "stage": "model", "agent_id": "agent-xxx",
 "channel_id": "channel-id", "channel_enabled": true,
 "provider": "deepseek", "model": "deepseek-chat",
 "latency_ms": 812.5, "detail": "真实上游 deepseek/deepseek-chat 连通（812ms）"}
```

**响应 200（无真实通道 / 上游失败）：**
```json
{"ok": false, "stage": "model", "channel_id": "channel-id",
 "detail": "真实上游调用失败：..."}
```
失败时草稿通道保持禁用；绝不返回“演示调用成功”。

---

## 5. Copilot 策略闭环

### POST /admin/copilot/plan（require_admin）
**请求体：** `{"instruction": "把所有工具切到 standard 标准业务"}`
**响应 200（不写库）：**
```json
{
  "plan_id": "xxxxxxxx",
  "steps": [{"action": "set_profile", "target_profile": "standard", "tools": ["query_stock"]}],
  "diff": [{"tool": "query_stock", "field": "policy_profile",
            "old_value": "basic", "new_value": "standard", "affects_agents": ["家庭物品管家演示Agent"]}],
  "dangerous": false,
  "dangerous_reasons": []
}
```
危险操作（plan 阶段即标 `dangerous=true`，apply 阶段刚性 403）：
- 删除/清空审计日志
- fintech→basic 违规降级
- 关闭任一安全检测开关（prompt_inject / ssrf / budget / fingerprint）

### POST /admin/copilot/preview（require_admin）
同 plan，返回影响预览（当前值→新值、影响 Agent/工具）。入参同 plan。

### POST /admin/copilot/apply（require_admin_write）
**请求体：** `{"plan_id": "xxx", "confirmed": true}`
- `confirmed` 必须为 true，否则 403。
- `dangerous=true` 的计划直接 403。
- 落库前把受影响 ToolPolicy 旧值写入 PolicySnapshot。
**响应 200：**
```json
{"applied": ["query_stock"], "blocked": [{"tool": "create_order", "reason": "违规降级 fintech→basic"}],
 "rollback_id": "rb-xxxxxxxx"}
```

### POST /admin/copilot/rollback/{rollback_id}（require_admin_write）
按快照恢复旧值。
**响应 200：** `{"ok": true, "restored": ["query_stock"], "from_rollback": "rb-xxx"}`

### GET /admin/copilot/history（require_admin）
**响应 200：**
```json
[{"rollback_id": "rb-xxx", "action": "apply", "instruction": "...",
  "applied_tools": ["query_stock"], "created_at": "2026-10-31T..."}]
```

---

## 6. GET /admin/policy/impact（require_admin）
查询参数：`tool_name`（可选，空=全部启用工具）、`new_profile`（basic/standard/fintech）。
**响应 200：**
```json
{
  "affects_agents": ["家庭物品管家演示Agent"],
  "affects_tools": ["query_stock"],
  "current": {"query_stock": {"policy_profile": "basic", "allowed_actions": "query",
                              "amount_threshold": 0.0, "rate_limit": 60}},
  "proposed": {"policy_profile": "fintech", "allowed_actions": "query,get,list",
               "amount_threshold": 0.0, "rate_limit": 30}
}
```

---

## P2 加固说明
- **MCP 无状态路由**：`/v1/tools/call` 优先读请求头 `Mcp-Method` / `Mcp-Name` 做工具路由，读不到时回退 `body.tool`。
- **A2A 委派链**：`gateway/governance/a2a.py` 逐跳校验已认证身份（不信载荷自报 agent_id），工具调用时 App 级策略与每跳授权取交集。
- **OTel GenAI**：`gateway/monitor/otel_exporter.py` 输出 `gen_ai.system` / `gen_ai.operation.name` / `gen_ai.request.model` / `gen_ai.usage.input_tokens` / `gen_ai.usage.output_tokens` / `gen_ai.tool.name` 等标准属性。
- **SSRF 防 DNS 重绑定**：`gateway/security/ssrf.py` 新增 `resolve_allowed_ips` / `assert_peer_ip_pinned`，连接后校验对端 IP 与解析期一致；禁回环/私网/链路本地（含 169.254.169.254）。
- **审计哈希链外部锚定**：配置项 `audit_chain_anchor_url`（空=不启用），配置后每跳 best-effort POST link_hash 到外部时间戳服务。
- **Copilot 自身**：`apply` 强制 `require_admin_write`（auditor 403），危险操作刚性 403。

## v1.1 协议兼容与运维接口

### POST /v1/messages（Anthropic Messages 兼容）
请求头：`X-API-Key`（或 `Authorization: Bearer`）、可选 `anthropic-version`、`X-Session-Id`。
请求体：Anthropic Messages 标准（`model` / `max_tokens` / `system` / `messages` / `tools` / `stream`）。
响应：Anthropic Message（`content` / `stop_reason` / `usage`）；`stream=true` 时返回 `message_start` / `content_block_delta` / `message_delta` / `message_stop` 事件。
错误仍为网关统一形状：`{"error":{"code":"model_not_found","message":"..."}}`（401/403/404/429/503 均为真实 HTTP 状态）。

### POST /v1/messages/count_tokens
请求体同 Messages；响应 `{"input_tokens": 123}`（轻量估算）。

### POST /v1/responses（OpenAI Responses 兼容）请求体：`model` / `input`（字符串或 item 数组）/ `instructions` / `tools` / `tool_choice` / `max_output_tokens` / `stream` / `previous_response_id` / `store`。
响应：`object=response`，`output` 含 `message` 与 `function_call`，`usage` 含 input/output/total tokens。
`previous_response_id` 对应会话状态存 KV，租户隔离，TTL 由 `RESPONSE_STATE_TTL` 控制；不存在返回 404 `previous_response_not_found`。

### POST /v1/moderations（OpenAI Moderation 兼容）
请求体：`{"input": "文本" | ["文本1", "文本2"]}`；响应：
```json
{"id":"modr-xxx","model":"gateway-guard","results":[
  {"flagged":true,
   "categories":{"prompt_injection":true,"secrets":false,"pii":false,"blocklist":false},
   "category_scores":{"prompt_injection":0.9,"secrets":0,"pii":0,"blocklist":0}}
]}
```
复用网关内建检测器，不调用上游，不产生 token 成本。

### v1.2 安全与智能接口

#### OAuth 2.0（MCP 机器令牌）
- `POST /oauth/token`：`grant_type=client_credentials`，`client_id`=租户 ID 或 API Key，`client_secret`=租户 Secret（也支持 Basic）；返回 `access_token`（HS256 JWT）/`token_type`/`expires_in`/`scope`。
- `POST /oauth/revoke`：`{"token":"..."}` 撤销令牌（jti 写入 KV 撤销列表）。
- `GET /.well-known/oauth-protected-resource`：资源元数据（`resource`/`authorization_servers`/`scopes_supported`）。
- `GET /.well-known/oauth-authorization-server`：令牌/撤销端点与 grant/scope 能力。
- `/mcp`：接受 `Authorization: Bearer <JWT>`；未认证 HTTP 401 + `WWW-Authenticate: Bearer resource_metadata="..."`；scope 不足 HTTP 403 + `insufficient_scope`。

#### 加密与密钥运营（require_admin）
- `GET /admin/security/encryption`：主密钥指纹、KDF、各字段 v2/v1/明文/占位符数量、OAuth/TLS 状态。
- `POST /admin/security/rekey`：`{"confirm":true,"apply":true}` 将敏感字段重加密为当前主密钥。
- `POST /admin/security/rotate-tenant-key/{tenant_id}`：生成新租户 API Key，旧 Key 立即失效。
- 生命周期：`python -m gateway.security.keyctl status | rekey --apply | rotate --apply`。

#### 智能成本与路由
- 请求体 `max_cost` 或请求头 `X-Max-Cost`：预估成本超限返回 `402 cost_limit_exceeded`；响应头 `X-Gateway-Estimated-Cost`。
- `POST /admin/route/explain`：`{"strategy":"smart","scenario":"balanced","messages":[...]}`，返回候选通道五维得分、权重、健康惩罚与任务分类。
- `POST /admin/channels/{id}/probe`、`POST /admin/channels/probe-all`：主动健康探测，更新 `last_probe_at`/`last_probe_ok` 与熔断器观测。

### GET /admin/compat（require_admin）
返回协议端点与能力矩阵，供接入文档/前端自动生成。

### GET /admin/otel/spans?limit=50（require_admin）
返回最近生成的 OTel GenAI span（进程内缓冲），用于对接 APM 前自检。

### PUT /admin/tenants/{tenant_id}（require_admin_write）
请求体：`rate_limit` / `quota_limit` / `quota_used` / `enabled` / `desensitize_enabled` / `signature_required`（均可选）。
用于在线调整租户 token 配额与限流，配额超限后数据面返回 429 `quota_exceeded`。

## 人话错误
- 工具未注册：`工具未注册：请到工具页注册，或让 AI 助手帮你创建`（404）
- 401：`未登录或登录已过期，请重新填写管理密钥`
- 403：`没有权限：审计员为只读账号，不能做修改操作`
- GatewayError handler 不向前端返回 traceback。
