# AI MCP Gateway · 面向 Agent 工具调用的 MCP 感知 AI 智能网关

> **版本：0.1.0-alpha（首个开源预览版）** · MIT License
>
> 这是内部迭代 v1.5 能力集的首次公开整理版。它已经能完整运行、测试和演示，但**尚未经过真实生产流量、真实模型供应商和独立安全审计验证**，不建议直接承载生产敏感业务。

AI MCP Gateway 位于业务系统/客户端与大模型、MCP 工具服务之间，不只代理一次模型调用：它把 Agent 任务中的模型路由、工具授权、人工确认、缓存隔离、成本、审计与数据流串成一条可治理链路。

它**不是**通用 Agent 应用，也不训练模型。和常见 Harness/Agent 产品相比，本项目的重点在控制面：多租户鉴权、MCP 工具策略与人工确认、请求级成本与缓存治理、可回滚的运营配置、可追溯的审计链，以及一个面向个人用户的 MCP 工作台。

## 核心能力

| 能力 | 说明 |
|---|---|
| 统一接入 | OpenAI Chat Completions、Anthropic Messages、OpenAI Responses 兼容端点；SSE 流式计费；模型别名与严格解析 |
| MCP 工具治理 | MCP HTTP 端点与 stdio 桥；工具注册、动作/参数/金额阈值/频率策略；高风险动作人工确认；涉密双人复核；工具描述指纹 |
| Agent 执行环 | 模型规划 → 工具治理执行 → 结果回填 → 最终回答；返回真实 steps、token、费用与待审批上下文 |
| 路由与成本 | 自动/智能/成本优先/最低延迟等策略；级联升配；请求级成本护栏；租户配额与会话预算；响应缓存与语义缓存 |
| 安全与信任 | 租户/应用/Agent 级隔离；PII 脱敏、提示词注入拦截、密钥检测；SSRF 防护；AES-GCM 凭证存储与主密钥轮换；审计哈希链；TLS |
| 可观测与运营 | 管理控制台、实时指标/Prometheus、OTel GenAI span、审计/账单 CSV、成本归因、反馈回流、AI 价值看板 |
| 目标群体模式 | `solo / micro / smb / classified / platform / campus` 六种预设；应用前影响预览、真实前后快照历史与回滚、审计 |
| 个人 MCP Harness | `/ui/` 工作台：真实内置工具、连接配置、一行 Claude Code 配置、本地会话历史、待确认写操作的真实 diff、失败建议与「本次处理」轨迹 |
| 五步就绪与体检 | 真实服务/管理员/模型/身份/真实问答检查；隐私摘要与清缓存；基础隔离体检；不会把 mock 通道标成真实模型 |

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

## 开源范围与真实数据说明

- 仓库**不包含**真实模型 API Key、真实用户数据、生成后的 SQLite/PostgreSQL 数据库、日志、`admin_key.txt`、`master_key.txt` 或授权私钥。
- 授权签发工具与说明（`license_tool/`）不进入公开仓库；源码运行不强制 license，商业编译分发的授权机制不在本仓库范围内。
- 个人论文、模板和旧版静态演示页不作为开源软件内容提交，仅保留在本地。
- 测试使用临时 SQLite、本地 mock 上游和构造夹具，不依赖外部账号或真实数据。**这些测试能证明工程契约与回归行为，不能证明真实供应商兼容性或生产安全性。**
- 当前 alpha 不做生产级 SLA、等保/涉密认证或大厂级高可用承诺；上线前请自行完成安全评估、压测、数据合规和备份演练。

## 质量与测试

```bash
# 全量测试 + 覆盖率
python -m pytest -q --cov=gateway --cov-report=term-missing

# 离线冒烟：临时端口 + 临时数据库 + 随机管理员 Key，不接触本地真实数据
python scripts/smoke_check.py

# 静态检查、安全扫描、依赖漏洞扫描
python -m ruff check gateway tests scripts
python -m bandit -c pyproject.toml -q -r gateway -ll
python -m pip_audit -r requirements.txt --progress-spinner off

# 发布前检查（需要 Git checkout；扫描当前索引和当前分支历史）
python scripts/check_release.py
```

当前基线（0.1.0-alpha）：**200 项测试全部通过**；总覆盖率 **71.99%**（CI 会持续更新）；Bandit 中/高危为 0；依赖审计无已知漏洞。CI 配置见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)。

测试重点覆盖：协议翻译与流式计费、缓存隔离、限流/熔断、MCP 工具治理与审批、Agent 执行环、提示词注入与 PII 脱敏、加密/密钥轮换、审计链、多租户隔离、模式历史与回滚、个人工作台真实工具、版本/界面静态资源。覆盖率与真实 provider 集成仍是后续工作，不将测试全绿等同于生产验证。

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
- 管理员 Key 默认随机生成到 `admin_key.txt`；`GATEWAY_DEV_BYPASS=1` 仅用于本地开发，**不得用于生产**。
- 保护 `admin_key.txt`、`master_key.txt`、`.env`、数据库、备份与导出的审计文件；丢失主密钥会导致已加密凭证无法解密。
- `/metrics`、`/docs`、`/openapi.json` 等暴露面需要管理员凭证；`/health` 为公开健康检查。
- 发现安全问题请按 [`SECURITY.md`](SECURITY.md) 私下报告，不要在公开 Issue 中粘贴密钥或利用细节。

**已知限制**

- 0.1.0-alpha 为预览版，未经生产负载与独立安全审计；请勿直接承载高敏感或不可逆业务。
- Agent 执行环为非流式，步数上限默认 4（受配置控制）；个人工作台会话历史保存在浏览器 localStorage，不跨设备同步。
- 响应缓存/语义缓存默认开启，具体隔离维度与不缓存规则见 `docs/personal_mcp_harness.md`；审计日志暂无自动保留期清理。
- 本仓库当前不通过 PyPI 分发；请使用源码安装或发布包。`requirements.txt` 锁定的是已审计的精确版本，升级需同步跑 CI 与安全检查。
- 第三方模型/MCP 服务、Redis、PostgreSQL、容器底座的安全与合规由部署者负责。

## 文档

- [个人 MCP Harness](docs/personal_mcp_harness.md)：工作台、真实工具、请求 trace 与审批 preview
- [API 契约](docs/api_contract.md)：接口、鉴权、错误与协议
- [AI 原生能力](docs/ai_native_v13.md)：Agent 环、语义工具推荐、模式与反馈
- [安全升级记录](docs/security_upgrade.md)：加密、OAuth、TLS 等 v1.2 能力
- [质量基线与发布检查记录](docs/quality_baseline.md)：本次实测结果、已修复问题与已知不足
- [Helm Chart](deploy/helm/ai-gateway/README.md)
- [CHANGELOG](CHANGELOG.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md)

## 参与贡献

欢迎提交可复现的 Issue 与聚焦的 Pull Request。开始前请阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md) 和 [`SECURITY.md`](SECURITY.md)；请勿在 Issue/PR 中包含真实密钥、私有数据或完整数据库文件。

## License

本项目采用 [MIT License](LICENSE)。Copyright (c) 2026 AI Gateway Contributors.

**版本状态**：`0.1.0-alpha` 对应内部迭代 v1.5 的功能集合，当前仅作为公开预览版；真实模型接入、生产部署和安全加固请参考本文件的质量与限制说明，并自行完成验收。
