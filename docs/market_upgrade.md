# 市场对齐升级（v1.1）：双协议兼容、流式治理与可观测性

> 本文说明 2025–2026 年 AI 网关市场的变化、本项目的差距判断，以及 v1.1 已落地的能力。
> v1.2 的加密、OAuth、成本护栏与安全中心见 [security_upgrade.md](security_upgrade.md)。
> 目标读者：项目作者、二次开发者、企业接入方。

## 1. 市场判断：网关的“入场券”变了

结合 LiteLLM、Portkey、Kong AI Gateway、Cloudflare AI Gateway、OpenRouter、Higress、One API / New API 等产品的公开能力，可以归纳出 5 条对自托管网关影响最大的变化：

1. **协议兼容从加分项变成入场券。**
   2026 年头部网关同时提供 `/v1/chat/completions`、`/v1/responses`、`/v1/messages` 三种请求形状。Cloudflare 的统一 AI REST API 明确标注 Responses 兼容与 Anthropic SDK 兼容；LiteLLM 为 Anthropic 端点提供原生透传与翻译两种模式。
   - [Cloudflare AI Gateway REST API](https://developers.cloudflare.com/ai-gateway/usage/rest-api/)
   - [LiteLLM Anthropic native passthrough](https://docs.litellm.ai/docs/anthropic_unified/native_passthrough.md)

2. **Agent 场景把“工具调用”推到中心。**
   Claude Code、Cursor、OpenAI Agents SDK 是 2025–2026 年增长最快的 AI 支出品类。它们分别依赖 Anthropic Messages 与 OpenAI Responses，而不是旧的 Chat Completions。
   - [Claude Code 网关协议兼容说明](https://code.claude.com/docs/zh-CN/llm-gateway-protocol)

3. **MCP 已标准化，治理焦点从“能代理”转向“能鉴权、能归因”。**
   MCP 2025-06-18 规范要求 OAuth 2.1、RFC 9728、RFC 8707；工具注解、结构化输出、资源与提示词成为标准能力。
   - [MCP Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
   - [MCP 2025-06-18 Changelog](https://modelcontextprotocol.io/specification/2025-06-18/changelog)

4. **可观测性向 OTel GenAI 语义约定收敛，自研大盘的边际价值下降。**
   客户要的是“接进已有 Datadog / Langfuse / Grafana”，不是再学一套看板。属性名是否正确，开始成为采购验收项。
   - [OpenTelemetry GenAI semantic conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/)

5. **中国 SMB 的付费点是“能过审、能出账、能限权”，不是参数最大。**
   私有化、离线授权、备案台账、审计导出、按租户/按次/倍率计费，比“最强性能”更接近成交。
   - 参考：`docs/api_contract.md` 中的涉密控制、双人复核、审计哈希链设计。

## 2. 本项目的差距（改造前）

改造前项目已经具备：多租户 Key、四级限流、熔断、语义缓存、注入检测、工具级授权、人工确认、审计哈希链、成本归因、智能调度、MCP Server/Client、任务状态机。

差距集中在四处：

| 差距 | 影响 |
|---|---|
| 只有 `/v1/chat/completions` | Claude Code / Cursor / Agents SDK 必须改代码才能接入 |
| 流式链路绕过配额、计费、审计、输出策略 | 流式流量“免费”，成本与合规口径失真 |
| 流式鉴权在响应头之后执行 | 401/403/429 变成 HTTP 200 的空流，客户端无法处理 |
| 无模型别名、未知模型静默路由 | 客户填 `gpt-4o` 可能被路由到任意国产模型，信任风险高 |
| 无 traceparent / OTel GenAI span | 无法接入客户已有 APM，也无法证明“标准可观测” |

## 3. v1.1 已落地

### 3.1 双协议兼容层

新增 `gateway/protocols/`：

| 端点 | 协议 | 流式 |
|---|---|---|
| `POST /v1/messages` | Anthropic Messages API | `message_start` / `content_block_*` / `message_delta` / `message_stop` |
| `POST /v1/messages/count_tokens` | Anthropic count_tokens | 近似估算 |
| `POST /v1/responses` | OpenAI Responses API | `response.created` / `output_item.added` / `output_text.delta` / `response.completed` |
| `POST /v1/moderations` | OpenAI Moderation | 复用内建 Secrets/PII/注入/黑名单检测器，零上游成本 |

支持的关键语义：

- **工具往返**：Anthropic `tool_use` / `tool_result`、Responses `function_call` / `function_call_output` 与内部 `tool_calls` 互转；
- **多模态输入**：Anthropic `image`（base64/url）、Responses `input_image` 转为 OpenAI `image_url`；
- **系统提示**：Anthropic `system`、Responses `instructions` 转为 system message；
- **结构化输出**：Anthropic `output_format`、Responses `text.format` 转为 `response_format`；
- **会话状态**：Responses `previous_response_id` 落 KV（租户隔离、TTL 可配），支持多轮无状态调用；
- **路由偏好**：协议客户端可用 `metadata.strategy` / `metadata.scenario` 传调度偏好。

翻译后完全复用既有治理链路：认证、权限、签名、限流、幂等、注入检测、PII 脱敏、会话预算、缓存、通道选择、熔断降级、成本计费、审计。

### 3.2 流式治理补全

| 能力 | 行为 |
|---|---|
| 鉴权前置 | 在返回 `StreamingResponse` 之前完成认证/限流/策略/配额/模型解析；失败返回真实 4xx JSON |
| 用量计费 | 解析上游最终 usage（注入 `stream_options.include_usage`）；上游不回传时按文本估算兜底 |
| 配额与预算 | 流结束后写入 `tenant.quota_used`、agent 预算、session 预算 |
| 审计 | 流式请求写完整审计行（tokens、cost、TTFT、provider、model） |
| 降级 | 首 token 之前上游失败自动切换下一通道；已开始输出后不再切换 |
| SSE 分帧 | 统一 `\n\n` 事件分隔，严格 SSE 客户端可正常解析 |
| 缓存 | 流式不写精确/语义缓存，避免缓存半截响应 |

### 3.3 模型别名与严格解析

- `ModelChannel.aliases`：逗号分隔，例如 `gpt-4o-mini,claude-3-5-sonnet`；
- 请求 `model` 命中主模型或任一别名即可路由；
- 未命中时默认返回 `404 model_not_found`，不再静默路由（`STRICT_MODEL_RESOLUTION=false` 可恢复旧行为）；
- `/v1/models` 同时列出主模型与别名，并带 `created` / `root` / `parent` 字段。

### 3.4 配额、幂等与路由正确性

- 租户 `quota_limit` 现在会真正拦截（429 `quota_exceeded`），并在响应头返回剩余配额；
- `Idempotency-Key` 绑定“租户 + 请求体指纹”，重复请求不再 500，也不会把 A 请求的结果返回给 B 请求；
- 修复级联升配误判：`parse_failed` 现在识别 `choices[0].message.content` / `tool_calls`，不会再对每个成功响应多打一次旗舰模型。

### 3.5 可观测性

- 入站 `traceparent` 解析，出站向上游透传同一条 trace；
- 响应头回传：`X-Request-Id`、`X-Gateway-Provider`、`X-Gateway-Model`、`X-Gateway-Cache`、`X-Gateway-Cost`、`X-Gateway-Quota-Remaining`、`X-Gateway-Protocol`、`traceparent`；
- OTel GenAI span 属性：`gen_ai.provider.name`、`gen_ai.operation.name`、`gen_ai.request.model`、`gen_ai.usage.input_tokens` / `output_tokens`、`gen_ai.response.finish_reasons`、`gen_ai.agent.id` / `name`；
- `GET /admin/otel/spans` 可查看最近 span（进程内缓冲，上限 5000）；
- `GET /admin/compat` 返回协议兼容矩阵，便于前端/接入文档自动生成。

### 3.6 MCP 规范增强

- `/mcp` 同时接受 `X-API-Key` 与 `Authorization: Bearer`；
- `tools/list` 返回 MCP 2025-06-18 工具注解：`readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint`；
- `tools/call` 对 dict/list 结果附加 `structuredContent`；
- 修复 MCP 人工确认 token 未透传的问题，客户端可在 `params.confirm_token` 中回传；
- `initialize` 返回 `resources` / `prompts` 能力与 server instructions；
- 支持 `resources/list`、`resources/templates/list`、`prompts/list` 空列表，提升客户端兼容性；
- 校验 `MCP-Protocol-Version` 请求头，拒绝不支持的版本。

### 3.7 OpenAI Moderation 兼容

`POST /v1/moderations` 返回 OpenAI 形状的 `results`，类别映射为网关四类检测器：
`prompt_injection`、`secrets`、`pii`、`blocklist`。该端点不调用上游，适合前端
在提交前做一次本地预检，也方便已有 OpenAI Moderation 代码零改动迁移。

## 4. 接入示例

### 4.1 Anthropic SDK / Claude Code

```python
from anthropic import Anthropic

client = Anthropic(
    base_url="http://127.0.0.1:8046",
    api_key="<租户 Key>",   # 网关会按 X-API-Key / Bearer 识别
)
msg = client.messages.create(
    model="gpt-4o-mini",     # 通道别名，映射到实际国产模型
    max_tokens=512,
    messages=[{"role": "user", "content": "帮我总结这段日志"}],
)
```

Claude Code 等工具只需把 `ANTHROPIC_BASE_URL` 指向网关，`ANTHROPIC_AUTH_TOKEN` 填租户 Key。

### 4.2 OpenAI SDK / Agents SDK

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8046/v1", api_key="<租户 Key>")
resp = client.responses.create(
    model="mock-chat",
    input="用三句话解释 MCP",
    tools=[{
        "type": "function",
        "name": "get_weather",
        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
    }],
)
print(resp.output_text)
```

### 4.3 curl

```bash
# Anthropic Messages
curl -X POST http://127.0.0.1:8046/v1/messages \
  -H "X-API-Key: <租户 Key>" -H "Content-Type: application/json" \
  -d '{"model":"auto","max_tokens":128,"messages":[{"role":"user","content":"你好"}]}'

# OpenAI Responses
curl -X POST http://127.0.0.1:8046/v1/responses \
  -H "X-API-Key: <租户 Key>" -H "Content-Type: application/json" \
  -d '{"model":"auto","input":"你好"}'
```

## 5. 配置项

| 开关 | 默认 | 说明 |
|---|---|---|
| `PROTOCOL_COMPAT_ENABLED` | `true` | 开启 `/v1/messages` 与 `/v1/responses` |
| `STRICT_MODEL_RESOLUTION` | `true` | 未知模型返回 404，不静默路由 |
| `QUOTA_ENFORCED` | `true` | 租户 token 配额硬约束 |
| `RESPONSE_STATE_TTL` | `3600` | `previous_response_id` 状态保留秒数 |
| `RESPONSE_STATE_MAX_MESSAGES` | `40` | 单会话最多保留消息条数 |
| `STREAM_INCLUDE_USAGE` | `true` | 注入 `stream_options.include_usage` |
| `STREAM_USAGE_ESTIMATE` | `true` | 无 usage 时按文本估算计费 |
| `STREAM_FALLBACK_ENABLED` | `true` | 首 token 前失败切换通道 |
| `OTEL_GENAI_ENABLED` | `true` | 生成 GenAI span |
| `CORS_ALLOW_ORIGINS` | 空 | 浏览器跨域白名单 |

## 6. 兼容性矩阵

| 客户端/协议 | 端点 | 非流式 | 流式 | 工具调用 | 多轮状态 |
|---|---|---|---|---|---|
| OpenAI Chat SDK | `/v1/chat/completions` | ✅ | ✅ | 透传 | 客户端维护 |
| OpenAI Responses SDK | `/v1/responses` | ✅ | ✅ | ✅ | `previous_response_id` |
| Anthropic SDK | `/v1/messages` | ✅ | ✅ | ✅ | 客户端维护 |
| Claude Code | `/v1/messages` | ✅ | ✅ | ✅ | 客户端维护 |
| MCP 客户端 | `/mcp` | JSON-RPC | — | ✅ | 无状态 |

## 7. 下一步路线（按市场优先级）

1. **MCP OAuth 2.1 + Agent 身份**：RFC 9728 发现、PKCE、短期 token、双人复核映射（壁垒项）；
2. **Batch / Files / Rerank / Moderations**：复用现有任务状态机，补半价批处理与 RAG 端点；
3. **合规套件**：模型备案号台账、输出隐式标识、审计证据包导出、出站连接证明；
4. **Prompt 版本与 A/B 路由**：把智能路由升级为可度量实验平台；
5. **原生协议透传**：对原生支持 Responses/Messages 的上游走透传，减少翻译开销（LiteLLM 同款模式）。

## 8. 参考来源

- Cloudflare AI Gateway REST API：<https://developers.cloudflare.com/ai-gateway/usage/rest-api/>
- LiteLLM Anthropic 原生透传：<https://docs.litellm.ai/docs/anthropic_unified/native_passthrough.md>
- Claude Code 网关协议：<https://code.claude.com/docs/zh-CN/llm-gateway-protocol>
- MCP 授权规范：<https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization>
- MCP 2025-06-18 Changelog：<https://modelcontextprotocol.io/specification/2025-06-18/changelog>
- OTel GenAI semconv：<https://opentelemetry.io/docs/specs/semconv/gen-ai/>
- OpenAI Responses API 参考：<https://platform.openai.com/docs/api-reference/responses>
- Anthropic Messages API 参考：<https://docs.anthropic.com/en/api/messages>
