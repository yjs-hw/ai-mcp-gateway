# AI MCP Gateway · 面向 Agent 工具调用的 MCP 感知 AI 智能网关

> **版本：0.3.0-alpha（安全加固 + 真实模型验收版）** · MIT License
>
> 在 `0.2.0-alpha` 基础上，本版按 2026-12-31 的仓库审查与缺陷登记完成安全加固，并首次用**真实 DeepSeek API Key** 跑通真实模型 L1：真实模型、真实 MCP（含模型自主选择工具）、真实密钥轮换与真实 Redis 多副本场景均有真值记录（43 pass / 0 fail / 2 blocked）。**公网 httpbin、Ollama、生产流量、Docker/Helm、真实 PostgreSQL 与独立安全审计仍未验证**；这是 alpha 预览版，不建议直接承载生产敏感业务。

AI MCP Gateway 位于业务系统/客户端与大模型、MCP 工具服务之间，不只代理一次模型调用：它把 Agent 任务中的模型路由、工具授权、人工确认、缓存隔离、成本、审计与数据流串成一条可治理链路。

它**不是**通用 Agent 应用，也不训练模型。和常见 Harness/Agent 产品相比，本项目的重点在控制面：多租户鉴权、MCP 工具策略与人工确认、请求级成本与缓存治理、可回滚的运营配置、可追溯的审计链，以及一个面向个人用户的 MCP 工作台。

## 核心能力

| 能力 | 说明 |
|---|---|
| 统一接入 | OpenAI Chat Completions、Anthropic Messages、OpenAI Responses 兼容端点；SSE 流式计费；模型别名与严格解析 |
| MCP 工具治理 | 网关对外提供 MCP HTTP 端点与 stdio 桥；网关作为客户端可接入**外部 HTTP MCP 与 stdio MCP Server**（官方 `uvx mcp-server-fetch`、`npx @modelcontextprotocol/server-filesystem` 已实跑）；工具注册、动作/参数/金额阈值/频率策略；高风险动作人工确认；涉密双人复核；工具描述/schema 指纹（变更后重同步 409 拒绝） |
| Agent 执行环 | 模型规划 → 工具治理执行 → 结果回填 → 最终回答；返回真实 steps、token、费用与待审批上下文 |
| 路由与成本 | 自动/智能/成本优先/最低延迟等策略；级联升配；请求级成本护栏；租户配额与会话预算；响应缓存与语义缓存 |
| 安全与信任 | 租户/应用/Agent 级隔离；流式/非流式统一的涉密与输出策略；PII 脱敏、规则+语义注入检测、密钥检测；SSRF 防护 + 连接期 IP 钉扎；确认令牌/复核工单一次性且绑定租户/应用/Agent；AES-GCM 凭证存储与主密钥轮换；审计哈希链；TLS |
| 可观测与运营 | 管理控制台、实时指标/Prometheus、OTel GenAI span、审计/账单 CSV、成本归因、反馈回流、AI 价值看板 |
| 目标群体模式 | `solo / micro / smb / classified / platform / campus` 六种预设；应用前影响预览、真实前后快照历史与回滚、审计 |
| 个人 MCP Harness | `/ui/` 工作台：真实内置工具、连接配置、一行 Claude Code 配置、本地会话历史、待确认写操作的真实 diff、失败建议与「本次处理」轨迹 |
| 五步就绪与体检 | 真实服务/管理员/模型/身份/真实问答检查；隐私摘要与清缓存；基础隔离体检；不会把 mock 通道标成真实模型 |
| 真实验收（L1） | `scripts/live_verify.py` 按固定清单走真实模型/MCP/DNS-SSRF/密钥轮换/Redis 多副本；缺凭据或外部前提时标记 `blocked`，不伪造通过；产出带 commit、时间戳与真值的 JSON/Markdown 报告 |

## 架构

```text
 业务系统 / SDK / 个人工作台 / MCP 客户端
                 │
         鉴权 · 限流 · 签名 · 幂等 · 隐私脱敏 · 注入检测
                 ▼
     ┌───────────────────────────────────────────────┐
     │  FastAPI 网关（gateway/）                      │
     │  ├─ adapters/       模型上游适配与协议兼容      │
     │  ├─ governance/     缓存、限流、熔断、成本、重试 │
     │  ├─ mcp/            工具注册、策略、执行、桥接   │
     │  ├─ security/       加密、脱敏、SSRF、审计链    │
     │  ├─ scheduler/      路由、健康探测、调度         │
     │  ├─ protocols/      Anthropic / Responses 转换  │
     │  ├─ admin/          管理 API 与运维治理         │
     │  └─ personal.py     个人工作台与请求 trace       │
     └──────────────┬───────────────────┬────────────┘
                    │                   │
              模型供应商/内网模型       MCP 工具 / 本地工作区
```

纯 Python 包与静态前端放在同一仓库；`admin-web/` 是管理控制台，`user-web/` 是个人工作台（零构建单页）。

## 快速开始

### 方式一：一键启动（下载包，推荐首次体验）

| 平台 | 启动方式 | 诊断工具 |
|---|---|---|
| Windows | 双击 `启动网关.bat` | `诊断修复.bat` |
| macOS | 双击 `启动网关.command` | `诊断修复.sh` |
| Linux | `bash 启动网关.sh` | `bash 诊断修复.sh` |

首次启动会自动寻找本机 Python 3.10–3.13、创建本地 `.gwenv` 环境、生成随机管理员 Key 到 `admin_key.txt`，并在服务就绪后打开管理后台。默认端口为 **8046**，监听 **127.0.0.1**。详细中文说明见 [`使用说明.txt`](使用说明.txt)。

### 方式二：从源码运行（开发/评审）

```bash
python -m venv .gwenv
# Windows: .gwenv\Scripts\activate
# macOS/Linux: source .gwenv/bin/activate

python -m pip install -r requirements-dev.txt
cp .env.example .env

# 启动网关（默认 http://127.0.0.1:8000）
python -m gateway.server
```

管理员 Key 会在首次启动时自动生成并写入 `admin_key.txt`（也可以用 `ADMIN_MASTER_KEY` 显式配置）。不要提交 `admin_key.txt`、`master_key.txt`、`.env`、数据库或日志。

**没有真实模型 Key 也能启动、跑测试、浏览界面**；但没有配置真实模型通道时，真实问答和就绪清单的模型项会如实显示未完成，不会用 mock 冒充成功。

### 第一次使用

1. 打开 `http://127.0.0.1:8000/admin-ui/`（一键启动包为 `8046`），填入管理员 Key。
2. 在「模型通道」配置你自己的真实模型地址与 API Key；可用 `GET /admin/readiness` 检查五步就绪状态。
3. 打开 `http://127.0.0.1:8000/admin-ui/modes.html`，点击「进入我的个人工作台」创建/取回个人空间 Key，然后进入 `/ui/`。
4. 在个人工作台里直接提问，或粘贴自己的租户/Agent Key 使用 `/mcp`、`/v1/chat/completions` 等接口。

最小调用示例（使用租户 Key）：

```bash
curl http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer <TENANT_OR_AGENT_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"auto","messages":[{"role":"user","content":"你好"}]}'
```

更多接口、鉴权方式与协议格式见 [`docs/api_contract.md`](docs/api_contract.md)、[`docs/personal_mcp_harness.md`](docs/personal_mcp_harness.md) 和 [`docs/ai_native_v13.md`](docs/ai_native_v13.md)。

### 接入真实 MCP 服务

“真实 MCP”有两个方向，不要混淆：

1. **网关调用外部真实 MCP Server（最常见）**：管理员通过 `POST /admin/mcp_servers` 注册，网关启动 `uvx`/`npx` 子进程（stdio）或请求远端 HTTP 端点，把工具以 `前缀+原名` 注册进网关，再由 `/v1/tools/call`、`/mcp` 与 Agent 环统一治理、审计。
2. **外部 MCP 客户端连接本网关**：客户端连 `http://127.0.0.1:<端口>/mcp`（Streamable HTTP JSON 模式，`Authorization: Bearer <租户或 Agent Key>`）；只支持 command/stdio 的客户端可用 [`gateway/mcp_bridge.py`](gateway/mcp_bridge.py) 做真实 HTTP 转发桥（需要本机 Python，配置中的 `python` 与 `script` 路径来自 `/v1/workspace`）。

前置：本机安装 Node.js（提供 `npx`）与 uv（`pip install uv`，提供 `uvx`），或在下文用绝对路径；首次拉包需要网络，默认 60 秒超时，可设 `MCP_STDIO_TIMEOUT=180`。管理 API 需要管理员 Key（`admin_key.txt`）。下面端口按实际替换：一键启动默认 `8046`，源码启动默认 `8000`。

```bash
# 1) 官方 fetch（只读，readOnlyHint=true → 低风险）
curl -X POST http://127.0.0.1:8000/admin/mcp_servers \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"mcp-fetch","transport":"stdio","command":"uvx","args":["mcp-server-fetch"],"prefix":""}'

# 2) 官方 filesystem（写工具自动成为高风险，需人工确认）
curl -X POST http://127.0.0.1:8000/admin/mcp_servers \
  -H "X-Admin-Key: $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"mcp-fs","transport":"stdio","command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","C:/path/to/workspace"],"prefix":"fs_"}'
```

Windows 上 `npx` 需能被解析为 `npx.cmd`；若网关进程的 PATH 找不到，直接把 `command` 写成绝对路径（如 `C:/Users/you/AppData/Roaming/npm/npx.cmd`、`C:/path/to/venv/Scripts/uvx.exe`）。不要把真实 API Key 写进命令行历史；需要传给 MCP 子进程的密钥放 `env` 字段，它会被加密存储、随主密钥轮换重加密，且不在列表接口回显。

注册后：

- 验证：`GET /admin/mcp_servers` 查看 `transport`、`tools` 数量与 `last_sync_at`；向 `/mcp` 发 `tools/list` 可看到带前缀的外部工具。
- 只读调用：`POST /v1/tools/call`，body 为 `{"tool":"fs_read_text_file","action":"query","params":{"path":"README.md"}}`。
- 高风险写工具：首次调用返回 `human_confirmation_required` 与 `confirm_token`，确认前不会执行；核对后带 `confirm_token` 调 `POST /v1/tools/confirm` 才真实执行。官方 filesystem 写工具**没有 diff 预览**（网关返回 `preview_available=false`）；内置 `write_text_file` 才有统一 diff。需要前后对照时，以官方读工具或外部记录核验。
- 描述变更：再次 `POST /admin/mcp_servers/{id}/sync`，若工具描述/schema 与注册基线不一致，会返回 `409 mcp_tool_def_changed`，旧工具、策略与路由保留。
- HTTP MCP：`{"name":"my-http-mcp","transport":"http","url":"https://mcp.example.com/mcp","auth_token":"..."}`。出站前执行 SSRF 校验；回环/私网/链路本地/CGNAT 默认拦截，确需本机或局域网服务时用 `SSRF_ALLOW_HOSTS=host1,host2` 显式放行（只写主机名，不写 scheme/端口）。
- 安全边界：stdio MCP 等价于让管理员配置的命令在本机执行；只注册可信服务，并像保护 Shell 权限一样保护管理员 Key。

## 开源范围与真实数据说明

- 仓库**不包含**真实模型 API Key、真实用户数据、生成后的 SQLite/PostgreSQL 数据库、日志、`admin_key.txt`、`master_key.txt` 或授权私钥。
- 授权签发工具与说明（`license_tool/`）不进入公开仓库；源码运行不强制 license，商业编译分发的授权机制不在本仓库范围内。
- 个人论文、模板和旧版静态演示页不作为开源软件内容提交，仅保留在本地。
- 测试使用临时 SQLite、本地 mock 上游和构造夹具，不依赖外部账号或真实数据。**这些测试能证明工程契约与回归行为，不能证明真实供应商兼容性或生产安全性。**
- 当前 alpha 不做生产级 SLA、等保/涉密认证或大厂级高可用承诺；上线前请自行完成安全评估、压测、数据合规和备份演练。

## 质量与测试

质量证据分两层，不能混用：[`docs/quality_baseline.md`](docs/quality_baseline.md) 记录完整数据，[`docs/live_verify_report.md`](docs/live_verify_report.md) 是逐条 L1 真值记录。

### L0 离线回归（防退化，不作为真实验收证据）

```bash
# 全量测试 + 覆盖率（生成 coverage.json 供门禁脚本使用）
python -m pytest -q --cov=gateway --cov-report=term-missing --cov-report=json:coverage.json
python scripts/check_coverage.py --json coverage.json

# 离线冒烟：临时端口 + 临时数据库 + 随机管理员 Key，不接触本地真实数据
python scripts/smoke_check.py

# 静态检查、安全扫描、依赖漏洞扫描
python -m ruff check gateway tests scripts
python -m bandit -c pyproject.toml -q -r gateway -ll
python -m pip_audit -r requirements.txt --progress-spinner off

# 发布前检查（需要 Git checkout；扫描当前索引和当前分支历史）
python scripts/check_release.py
```

当前 L0 基线（0.3.0-alpha，2026-12-31 本地 Windows / Python 3.13.9 实跑）：

- **738 passed**：原 200 项 + 447 项低覆盖模块回归 + 16 项 stdio MCP + 37 项真数据缺陷回归 + 15 项安全加固回归 + 7 项第二轮加固 + 16 项第三轮加固回归。
- 覆盖率：总 **77.99%**（8916/11432）、`gateway/security` **87.08%**（1732/1989）、`gateway/mcp`（含 `mcp_bridge.py`）**80.83%**（1417/1753）；CI 门槛为总 ≥75%、security ≥85%、mcp ≥80%（`fail_under=75` + `scripts/check_coverage.py`）。
- Ruff 通过；Bandit 中/高危为 0；`pip-audit` 无已知漏洞；离线冒烟通过；发布门禁通过。
- GitHub Actions：Python 3.10/3.11/3.12/3.13 四版本回归 + lint/security/coverage/smoke 质量任务，配置见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)。

这些测试使用临时 SQLite、本地 mock 上游与构造夹具，只证明工程契约与回归行为；**不把测试全绿等同于真实验收或生产安全**。2026-12-31 的安全加固已修复审查发现的 P0/P1 项，详见 [`docs/security_hardening_fixes.md`](docs/security_hardening_fixes.md)、[`docs/defect_register.md`](docs/defect_register.md) 和 [`docs/security_hardening_round3.md`](docs/security_hardening_round3.md)。

### L1 真实验收（`scripts/live_verify.py`）

```powershell
# 只从当前进程环境变量读取凭据；不要把 Key 写进仓库、报告或聊天
# PowerShell 示例：$env:MODEL_API_KEY="..." ; $env:MODEL_BASE_URL="https://api.deepseek.com/v1"
$env:REDIS_URL = "redis://127.0.0.1:6379/0"           # 可选：真实 Redis
$env:UVX_COMMAND = "C:/path/to/uvx.exe"               # 可选：不在 PATH 时用绝对路径
$env:NPX_COMMAND = "C:/path/to/npx.cmd"               # 可选：不在 PATH 时用绝对路径
python scripts/live_verify.py --only all              # 加 --strict 时 blocked 也会返回非零
```

脚本使用真实网关子进程、临时 SQLite、临时主密钥/管理员 Key，不触碰本地真实数据库与密钥；缺少 `MODEL_API_KEY`/`MODEL_BASE_URL`、Redis、Ollama 或公网 302 依赖时，对应记录标为 `blocked`，**不 mock、不伪造通过**。报告写入 [`docs/live_verify_report.json`](docs/live_verify_report.json) / [`docs/live_verify_report.md`](docs/live_verify_report.md)（默认，`--report-dir` 可覆盖；报告会脱敏 URL、IP、路径、密钥与密文）。

**2026-12-31 全量实跑**（commit `b69d158`，Windows，Python 3.13.9，Node v26.15.1，uvx 0.14.0，Memurai 4.1.2 / Redis 7.2.5 兼容；真实模型为 DeepSeek API `deepseek-chat`，L1 配置单价 0.001/0.002 每千 tokens；完整 commit 与证据见报告）：

| 场景 | 结果 | 真实运行证据 |
|---|---|---|
| 1 · 真实模型通道 | **pass**（13 pass / 0 blocked） | 10 次真实上游调用：6 次非流式、1 次流式（末包 usage 与计费核对）、缓存首问/二次命中（二次 0 token、0 金额、253ms）、同 Idempotency-Key 重放（无新增计费/上游调用）、低配额租户真实消费后第二次请求返回 **429 `quota_exceeded`**；逐条核对 usage、审计 tokens/cost 与 `X-Gateway-Cost` 一致 |
| 2 · 真实 MCP 与工具治理 | **pass**（15 pass / 0 blocked） | 官方 `uvx mcp-server-fetch`、`npx @modelcontextprotocol/server-filesystem` 真实 stdio 握手与 tools/list；经管理 API 注册与 `/mcp tools/list`；经网关真实读取 canary；官方 `write_file` 挂起→确认→真实落盘并由官方读工具回读（无 preview/diff）；内置 `write_text_file` 真实 diff + 落盘；篡改描述 1 字符重同步 409 且旧工具仍可调用；**真实模型在 Agent 环中自主调用真实 filesystem 工具读回 canary**（2579/124 tokens，费用 0.002827） |
| 3 · 真实 DNS / 网络 SSRF | **partial**（6 pass / 2 blocked） | 真实 `localtest.me`、`127.0.0.1.nip.io` 解析为 loopback 被建连前拒绝；`169.254.169.254`、`10.0.0.1` 被拒；本地真实 302 故障注入被网关请求到，302 目标 `127.0.0.1` 被重定向目标 SSRF 校验拒绝、监听器 0 次触达；`localhost` 白名单控制面真实放行；公网 `httpbin.org` 在本网络返回 HTTP 403 故 blocked；本机无 Ollama 故 blocked |
| 4 · 真实密钥轮换 / 多副本 | **pass**（9 pass / 0 blocked） | 隔离真实 `master_key.txt` + SQLite 上 `keyctl rotate --apply`，密文 key_id 更换、历史追加、解密还原原值、重启后旧租户 Key 仍可认证；**轮换前后各发真实模型调用**（13/27 与 12/30 tokens，记账与 usage 一致）；两个真实网关进程共用真实 Redis，跨进程限流真实 429（Redis 计数=2），**真实模型调用使共享 DB 配额按 tokens 增长且两副本读数一致**，副本 B 随后被真实 429 `quota_exceeded` 拦截 |

汇总：**43 pass / 0 fail / 2 blocked / 0 not_verified / 45 total，overall=partial**；场景 1/2/4 为 `pass`，场景 3 仅剩 2 项 blocked。逐条记录（含 checks、真实 token、延迟、金额、HTTP 状态与证据类型）见报告。仍为 `blocked`/未验证的关键项：

- 公网 `httpbin.org` 302（本网络 403，已用本地真实 302 故障注入单独验证重定向目标拒绝）；真实 Ollama 白名单放行（本机未安装/未配置）。
- 真实生产用户流量、Docker 实际构建、Helm 集群安装、第三方独立安全审计、真实 PostgreSQL 升级实跑（迁移代码已补齐，但本机无 PG 服务）；官方 Redis（本轮为 Redis 兼容的 Memurai）。
- 供应商账单金额未自动读取：L1 校验的是“供应商返回 usage × 网关配置单价 = 网关记账金额”，实际账单仍需在供应商控制台核对。
- 多副本一致性目前覆盖 profiles/路由版本（共享 DB）与句柄（kv_store），其余进程内状态（语义缓存索引、tool_monitor、限流桶、熔断统计）仍为单进程；A2A 长链/任务挂起恢复、工具幂等、HTTP MCP 的完整 Streamable HTTP 会话/SSE、外部 MCP 写工具 diff 预览仍未完成。
- 租户管理员当前默认只读；其读接口仍有部分未按租户过滤，不能视为完整多租户后台 RBAC。

复现命令见 [`docs/quality_baseline.md`](docs/quality_baseline.md) 第六节；L1 凭据只从当前进程环境变量读取，不要写入 README、报告或 Issue。

## 目录结构

```text
gateway/            核心网关：协议适配、MCP、安全、治理、管理 API、工作台
admin-web/          管理控制台静态页面
user-web/           个人 MCP 工作台单页
tests/              pytest 测试（临时数据库 + 本地 mock 上游）
scripts/            冒烟检查、发布门禁、开发辅助脚本
docs/               架构、API、版本说明与安全升级记录
deploy/             Helm Chart 等部署资产
examples/           调用与模拟上游示例
docker-compose.yml  / Dockerfile：本地容器部署
```

## 部署

### Docker Compose

```bash
docker compose up -d --build
docker compose exec gateway cat data/admin_key.txt
# 管理后台：http://127.0.0.1:8000/admin-ui/
```

Compose 会在首次启动时生成管理员 Key 与主密钥，并写入 `gw-data` 卷持久化；不要在代码或 `docker-compose.yml` 中写死默认 Key。若在局域网或公网暴露服务，请自行配置 TLS、反向代理、防火墙和密钥管理。

### Kubernetes / Helm

Chart 位于 [`deploy/helm/ai-gateway/`](deploy/helm/ai-gateway/)。Helm 默认以 Secret 注入/生成管理员 Key，支持 PostgreSQL、Redis、Ingress 等选项；生产使用前请阅读该目录的 README 并替换默认配置。

### TLS

设置 `GATEWAY_TLS=1` 后，`gateway.server` 会自动生成自签名证书并以 HTTPS 启动；生产环境建议在反向代理/网关层使用受信任证书。

更多部署与配置项见 [`.env.example`](.env.example) 与 [`README` 在 `deploy/helm`](deploy/helm/ai-gateway/README.md)。

## 安全与已知限制

**安全默认值**

- 默认监听 `127.0.0.1`；如改为 `0.0.0.0`，请务必启用 HTTPS 并限制访问范围。
- 管理员 Key 默认随机生成到 `admin_key.txt`，审计员只读 Key 在非开发模式随机生成到 `admin_auditor_key.txt`（均不向控制台打印明文）；`GATEWAY_DEV_BYPASS=1` 仅用于本地开发，**不得用于生产**。
- 保护 `admin_key.txt`、`admin_auditor_key.txt`、`master_key.txt`、`.env`、数据库、备份与导出的审计文件；丢失主密钥会导致已加密凭证无法解密。
- 新建 Agent 必须显式绑定启用中的 `tenant_id`；`tenant_admin` 目前默认只读，stdio MCP 配置、换 Key、复核工单等高风险写操作仅 owner/admin 可用；审计员与租户管理员读取租户/应用列表时不返回明文 Key。
- 个人工作区按租户隔离为 `workspace/tenants/<tenant_id>/`，旧版全局 `workspace/` 文件不会自动迁移；请手动复制需要保留的文件。
- 人工确认令牌与双人复核工单均为一次性、绑定租户/应用/Agent（工单还绑定 action 与参数哈希）；确认前会重跑描述指纹、参数 Schema、策略与涉密/工具绑定校验。
- `/metrics`、`/docs`、`/openapi.json` 等暴露面需要管理员凭证；`/health` 为公开健康检查。
- 发现安全问题请按 [`SECURITY.md`](SECURITY.md) 私下报告，不要在公开 Issue 中粘贴密钥或利用细节。

**已知限制**

- 0.3.0-alpha 为预览版，未经生产负载与独立安全审计；请勿直接承载高敏感或不可逆业务。真实模型已用 DeepSeek 测试 Key 跑通 L1，但 httpbin/Ollama、生产流量与部分基础设施未验证，详见 [`docs/quality_baseline.md`](docs/quality_baseline.md)。
- Agent 执行环为非流式，步数上限默认 4（受配置控制）；个人工作台会话历史保存在浏览器 localStorage，不跨设备同步。
- 响应缓存/语义缓存默认开启，具体隔离维度与不缓存规则见 `docs/personal_mcp_harness.md`；审计日志暂无自动保留期清理。
- 多副本共享仅覆盖 profiles/路由版本（共享 DB）、句柄（kv_store）与限流/限流计数（配置 Redis 时）；熔断统计、工具监控画像、语义缓存索引等仍为单进程。A2A 长链委派、任务挂起恢复、HTTP MCP 完整会话/SSE 与工具级幂等尚未闭环。
- 本仓库当前不通过 PyPI 分发；请使用源码安装或发布包。`requirements.txt` 锁定的是已审计的精确版本，升级需同步跑 CI 与安全检查。
- 第三方模型/MCP 服务、Redis、PostgreSQL、容器底座的安全与合规由部署者负责。

## 文档

- [个人 MCP Harness](docs/personal_mcp_harness.md)：工作台、真实工具、请求 trace 与审批 preview
- [API 契约](docs/api_contract.md)：接口、鉴权、错误与协议
- [AI 原生能力](docs/ai_native_v13.md)：Agent 环、语义工具推荐、模式与反馈
- [安全升级记录](docs/security_upgrade.md)：加密、OAuth、TLS 等 v1.2 能力
- [安全加固修复说明](docs/security_hardening_fixes.md)、[缺陷登记表](docs/defect_register.md)、[第三轮加固说明](docs/security_hardening_round3.md)
- [L1 真实验收报告](docs/live_verify_report.md)：真实模型/MCP/SSRF/轮换/多副本逐条真值
- [质量基线与发布检查记录](docs/quality_baseline.md)：本次实测结果、已修复问题与已知不足
- [Helm Chart](deploy/helm/ai-gateway/README.md)
- [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md)

## 参与贡献

欢迎提交可复现的 Issue 与聚焦的 Pull Request。开始前请阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md) 和 [`SECURITY.md`](SECURITY.md)；请勿在 Issue/PR 中包含真实密钥、私有数据或完整数据库文件。

## License

本项目采用 [MIT License](LICENSE)。Copyright (c) 2026 AI Gateway Contributors.

**版本状态**：`0.3.0-alpha` 在 `0.2.0-alpha`（真实验收改造）基础上完成 2026-12-31 安全加固与真实模型 L1 验收；当前仍为公开预览版。真实模型接入、生产部署和剩余未验证项请参考本文件的质量与限制说明，并自行完成验收。
