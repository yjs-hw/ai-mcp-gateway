# 个人 MCP Harness（v1.4 → v1.5）：让网关变成打开就能用的个人 AI 工作台

> 公开版本 `0.1.0-alpha` 沿用本说明中的工作台与 API；内部版本号仅用于追溯功能来源。

> 目标：不要求用户理解“网关 / 租户 / 路由 / 策略 / MCP 协议”，也能用自然语言驱动自己的 MCP 工具；
> 同时把同一组工具接进 Cursor、Claude Desktop、Cherry Studio 等客户端。
>
> 原则：**只展示真实状态；只使用真实工具；连接测试必须发真实请求；不再用模拟上游、假成功或假统计。**

## 1. 它解决什么问题

旧版网关的问题不是“功能少”，而是“功能藏在管理后台”：

- 用户要自己拼 API Key、模型通道、工具策略、智能体绑定、Base URL，才能开始用；
- 用户版 `/ui/` 只是一个普通聊天框，只调 `/v1/chat/completions`，不会用 MCP 工具，也没有轨迹、审批；
- MCP 客户端需要自己配 HTTP Header 或 stdio 命令，很多桌面客户端只认 command/stdio；
- 示例工具（query_stock / create_order / search_docs）是本地桩，接入向导的“测试连接”甚至直接返回模拟成功——用户无法判断哪些是真数据。

v1.4 把入口改为 **「我的 MCP 工作台」**：

1. **一个 Key 进入**：租户 Key 或智能体 Key 均可（`Authorization: Bearer`）。
2. **一个页面完成三件事**：对话（Agent 自动用工具）、看工具、复制客户端连接配置。
3. **真实状态透明**：模型未配置真实 Key 时会明确提示，不会假装能用；演示工具/模拟通道默认隐藏。
4. **像 harness 一样工作**：每轮任务可看到模型→工具→模型的多步真实调用轨迹、token/成本、人工确认与恢复。

## 2. 快速开始（真实数据流程）

1. 启动网关（默认 `http://127.0.0.1:8046`）。
2. 打开 **`http://127.0.0.1:8046/ui/`**（Windows 可直接双击项目根目录的 `打开个人工作台.bat`；也可从根入口 `/` 的“我的 MCP 工作台”卡片进入）。
3. 粘贴网关 Key：
   - 租户 Key：管理后台 →「通行证」；
   - 智能体 Key：管理后台 →「智能体」创建（明文只显示一次）；
   - 本机默认租户 Key 可查看 `admin_key.txt` 后经管理后台读取（`GET /admin/tenants`）。
4. **配置真实模型**：管理后台 →「模型通道」给至少一个通道填真实 API Key。初始的 DeepSeek / 通义千问 / 文心一言槽位是占位符，`/v1/workspace` 会把它们标为 `unconfigured`；mock 通道标为 `demo` 并隐藏。
5. 回到工作台点右上角 **↻ 刷新**。模型就绪后会出现在对话的「模型」下拉框。
6. 在对话里开启 **Agent 模式**（默认开启），直接说任务。例如：“搜索今天关于人工智能的新闻”“列一下我的工作区文件”“计算 (128*37+956)/4”。
7. 需要接到自己的客户端时，进 **连接** 页复制配置或下载 `mcp.json`。

> 没有任何真实 Key 时，工作台不会展示假的模型结果：它会显示“当前没有可用的真实模型通道”，并告诉你去哪里配置。

## 3. 工作台各区域

### 3.1 对话（Agent 模式）

- 开启 Agent 模式：前端调用 `POST /v1/agents/run`，由网关内置 Agent 执行环完成：
  **模型规划 → 按策略执行工具 → 结果回填 → 继续推理 → 最终回答**。
- 关闭 Agent 模式：退化为普通 `POST /v1/chat/completions`，一次模型调用。
- 顶部可设置：自动选工具（`auto_tools`）、最大步数（2/4/6/8）、模型（仅展示 ready 的真实通道）。
- 每条回复下方显示 **执行轨迹**（真实 `steps`）：
  - 模型步骤：provider / model / tokens / cost / 缓存命中；
  - 工具步骤：工具名 / 动作 / 状态；
  - 汇总：`usage`、`cost`、`latency_ms`、`request_id`、`tools_selected`。
- **人工确认**：当工具需要确认时，回复下方会出现确认卡，展示工具、动作和实际参数；点击「确认真实执行」才调用 `/v1/tools/confirm`。确认后会显示真实结果，并可点「把结果交给 AI 继续」把工具结果回填到 Agent 环。
- **会话历史**：保存在浏览器 localStorage（按 Key 指纹隔离），最多保留 30 条；不上传服务器，符合个人私用/隐私优先。
- **真实用量**：欢迎页展示近 7 日从 `audit_logs` 聚合的请求数、tokens、成本、工具调用、缓存命中；没有数据就显示 0，不做假增长。

### 3.2 工具箱

- 列出 `GET /v1/workspace` 返回的真实工具（`is_demo=false` 且已启用，并受智能体 `bound_tools` 约束）。
- 展示：名称、真实描述、风险等级、允许动作、来源（local / MCP server）、单次成本、参数名。
- 「让 AI 用这个工具」只是把任务提示填进输入框，不会伪造调用结果。
- 旧的演示工具（query_stock/create_order/search_docs/inventory_*/classified_*）默认隐藏；管理后台仍能看到并标记 `is_demo`。

### 3.3 连接

- 展示当前实例真实地址：`http://<host>:<port>/mcp`、协议版本、服务端版本、stdio 桥绝对路径与 Python 解释器路径。
- **真实连接测试**：浏览器直接向 `/mcp` 发 JSON-RPC `initialize` → `notifications/initialized` → `tools/list`，显示真实耗时、服务端信息与工具名；错误则显示真实错误。
- **真实模型测试**：点击后向 `/v1/chat/completions` 发一次 `max_tokens=1` 的真实调用，显示 HTTP 状态、模型、tokens、耗时、估算费用（会记入网关审计与计费）。
- **客户端配置**：
  1. **stdio 客户端（推荐）**：配置 `command = 当前 Python`、`args = [workspace/mcp_bridge.py]`、`env = GW_MCP_URL / GW_MCP_API_KEY`。适用于只接受 command/stdio 的 Claude Desktop、Cursor 等。
  2. **HTTP 客户端**：`url = /mcp` + `Authorization: Bearer <Key>`；适用于支持 Streamable HTTP Header 的客户端。
  3. **Claude Code 命令**：`claude mcp add --transport http ... --header "Authorization: Bearer ..."`。
  - 默认勾选“配置中包含我的 Key”，方便复制即用；分享前请取消勾选。配置文件的 Key 是明文，注意不要提交到仓库。

## 4. MCP stdio 桥

文件：`gateway/mcp_bridge.py`

- 从 stdin 逐行读取 JSON-RPC 消息，POST 到网关 `/mcp`，把响应逐行写回 stdout；
- 日志只写 stderr，不污染 MCP 协议流；
- 通知类请求（`notifications/initialized`）按 MCP 规范返回 202，不输出内容；
- 连接失败/非 JSON 响应会返回 JSON-RPC error，不会伪造成功；
- 支持环境变量：`GW_MCP_URL`、`GW_MCP_API_KEY`、`GW_MCP_TIMEOUT`。

手工测试：

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | .gwenv/Scripts/python.exe gateway/mcp_bridge.py --url http://127.0.0.1:8046/mcp --key <你的Key>
```

## 5. 真实内置工具（v1.4）

v1.4 起默认只种真实工具，不再种 query_stock / create_order / search_docs 等模拟桩：

| 工具 | 真实行为 | 风险 |
|---|---|---|
| `calculator` | 四则运算并返回真实计算结果 | low |
| `current_time` | 读取本机时间 / 日期 / 时区 | low |
| `search_news` | 抓取中新网、人民网公开 RSS，按关键词过滤 | low |
| `list_files` | 列出个人 `workspace/` 目录真实文件 | low |
| `read_text_file` | 读取 `workspace/` 下 UTF-8 文本 | low |
| `write_text_file` | 写入/追加 `workspace/` 下文本（真实落盘） | medium |
| `search_files` | 在 `workspace/` 文本文件中搜索真实命中行 | low |

- 文件工具强制限定在 `workspace/`：路径 `../` 越界直接拒绝；读取有大小上限（默认 40000 字符），写入上限 500000 字符。
- 环境变量：`PERSONAL_WORKSPACE_DIR`（默认 `workspace`）、`PERSONAL_WORKSPACE_MAX_CHARS`、`PERSONAL_WORKSPACE_MAX_FILES`。
- 旧库中已有的演示工具会被迁移标记 `is_demo=1`，不再出现在 `/mcp tools/list`、`/v1/tools/recommend`、Agent 自动选工具与个人工作台；管理后台列表会带 `is_demo` 字段。
- 外部真实 MCP Server：管理后台 →「MCP Server」添加 URL/Token 后同步，工具会进入同一份工具表（`server=xxx`），可在工作台与 MCP 客户端统一调用。

## 6. 不再模拟数据：v1.4 的具体修改

- `gateway/seed.py`：默认种子改为 7 个真实内置工具；不再自动创建「演示 Agent」。
- 新增 `is_demo` 字段（tool_registry / model_channels），SQLite/PostgreSQL 轻量迁移自动补列并标记旧桩工具、mock 通道。
- `/mcp tools/list`、`/v1/tools/recommend`、`/v1/agents/run` 自动选工具、`/v1/workspace`、`/v1/tools` 全部默认过滤 `is_demo`。
- `/admin/onboarding/test` 不再 `ok:true` 假成功：没有真实模型通道时返回 `ok:false` 和原因；有真实通道时实际调用上游并返回真实延迟/token 费用，失败返回真实错误。
- `/v1/workspace` 的用量从 `audit_logs` 实时聚合，模型/工具/告警全部来自当前数据库状态；未配置的通道明确 `unconfigured`，演示通道 `demo`。
- 新增测试 `tests/test_personal_harness_v14.py`：验证工作区只暴露真实工具、`/mcp` 隐藏演示工具、真实文件读写/越界拒绝、stdio 桥真实转发；测试里的 mock 只用于模拟上游（测试基础设施），不参与产品数据展示。
- 全量测试：**200 passed**（v1.4 的 185 项 + v1.5/公开预览新增 15 项，覆盖缓存隔离、暴露面鉴权、请求 trace、真实 diff 审批、就绪/隐私/预览/隔离体检、个人空间一键入口、模式历史与回滚、计算器 AST 白名单、流式幂等缓存与发布卫生检查）。

## 6.1 v1.5 首批安全与可交互治理

- **缓存隔离**：`ResponseCache.key_for(payload, scope)` 与语义缓存 namespace 纳入 tenant/app/agent/interface/user 哈希；敏感输入不缓存；带 tools 的请求不缓存。修复了原先跨租户/跨 Agent 命中风险。
- **暴露面**：`/metrics`、`/metrics/prometheus`、`/docs`、`/openapi.json`、`/redoc` 需管理员 Key 或管理员会话；`/v1/models` 需管理员凭证或有效业务 Key；`/health` 仍公开。
- **干净分发**：打包脚本通配排除 `*.db`、`*.sqlite*`、`workspace/`、`_work/`、`logs/`、`data/` 等。
- **本次处理卡片**：用户端回复下方可展开“身份验证/隐私脱敏/缓存/模型路由/工具/审批/审计”真实节点与执行步骤、真实数据去向；未记录的阶段不补造。失败请求给中文下一步建议与填回输入框按钮。
- **真实 Diff 审批**：`write_text_file` 默认 `require_confirmation=true`；审批卡展示工作区真实文件 unified diff；无法预览的工具只显示真实参数并标注“无变更预览”。
- **真实请求 trace**：`GET /v1/requests/{request_id}/trace` 返回当前租户真实 AuditLog 事件；未找到/非本租户返回 404，不泄露存在性。
- **五步就绪 + 控制台体检**：`GET /admin/readiness`、`GET /admin/privacy/summary`、`POST /admin/privacy/clear-cache`、`GET /admin/profile/preview`、`GET /admin/isolation/report`；`/admin-ui/modes.html` 顶部展示并支持清空缓存。
- **模式历史与回滚**：每次模式应用/回滚写入 `profile_snapshots`（前后运行时默认值、操作人、时间、来源），`GET /admin/profile/history` 与 `POST /admin/profile/rollback/{rollback_id}` 提供查询与恢复；`/admin-ui/modes.html` 展示历史并支持逐条撤销。只覆盖模式默认值，不改 ToolPolicy、租户自定义、模型通道与密钥。
- **个人空间一键入口**：`POST /admin/personal/access` 创建/读取真实「我的个人空间」租户（仅 owner/admin；Key 密文落库与哈希索引、重复调用幂等、创建与读取都写审计）；`/admin-ui/modes.html` 按钮把 Key 仅存入当前浏览器 localStorage 并打开 `/ui/`。不创建演示数据，不改模型通道与工具策略。

## 7. API 速查

| 接口 | 用途 |
|---|---|
| `GET /v1/workspace` | 当前 Key 的真实工作台状态（模式、模型、真实工具、连接信息、7 日用量、warnings） |
| `GET /v1/tools` | 当前身份可见的真实工具列表 |
| `GET /v1/requests/{request_id}/trace` | 当前租户真实审计事件；用于「本次处理」详情/排障 |
| `POST /admin/personal/access` | 管理员一键创建/读取个人空间 Key（仅 owner/admin，写审计） |
| `POST /v1/agents/run` | Agent 执行环（多步工具调用；`requires_confirmation` 返回 pending，可选 `resume_messages`） |
| `POST /v1/tools/confirm` | 人工确认后执行（带 `confirm_token`；pending 内含 params/action） |
| `POST /v1/tools/recommend` | 语义工具推荐（隐藏演示工具） |
| `POST /v1/feedback` | 用户反馈 → 路由精度自学习 |
| `POST /mcp` | 标准 MCP JSON-RPC 端点（HTTP）；stdio 客户端经 `mcp_bridge.py` 转发 |
| `GET /admin/onboarding/test` 的对应 POST | 真实模型连通性检查（不再模拟成功） |

## 8. 已知边界

- **真实模型必须你自己配置 Key**：本文不会也不应内置或伪造 API Key；没有真实通道时，Agent 对话和模型测试会明确拒绝/失败。
- 前端目前是零构建的单页（`user-web/index.html`）；会话历史只存浏览器 localStorage，不保证跨设备同步。
- Agent 执行环仍为非流式；最多 8 步；签名租户暂不支持多步重签名。
- stdio 桥需要本机 Python（即 `.gwenv\Scripts\python.exe`），配置生成器会写入绝对路径；移动目录后需重新复制配置。
- `/v1/workspace` 不会返回 Key 明文；配置文本中的 Key 由浏览器侧的当前输入生成，请妥善保管。
