# 质量基线与真实验收记录（0.2.0-alpha → 0.3.3-alpha）

> **最新结论见第十一节（0.3.3-alpha，2027-01-01）：L0 769 passed；tenant_admin 读隔离完成（Issue #13）；Streamable HTTP MCP 会话/SSE 实现（Issue #11 的 HTTP 部分）；L1 与最终门禁结果见第十一节。** 第一至十节为历史记录（0.2.0-alpha、加固副本、0.3.0-alpha、0.3.1-alpha、0.3.2-alpha），不代表当前版本。

- 日期：2026-12-28
- 范围：`main` 分支（`a80efbe` 及后续文档提交），对应版本 `0.2.0-alpha`
- 本地环境：Windows；Python 3.13.9（`.gwenv`）；Node v26.15.1；uvx 0.14.0；Memurai Developer 4.1.2（Redis 7.2.5 API 兼容）
- 结论：**L0 离线回归全部通过；L1 真实验收 26 项通过、0 项失败、19 项 blocked，overall=partial。**
  真实 MCP、真实 DNS/SSRF、真实密钥轮换和真实 Redis 多副本已有真实运行记录；**真实模型通道、Ollama、公网 httpbin 302 与生产类验证仍未完成，不能写成通过。**

本文件严格区分两层证据（对应《真数据测试计划》）：

- **L0 离线回归**：防止退化，不作为真实验收证据；可复现、可用临时数据库与本地夹具。
- **L1 真实验收**：由 `scripts/live_verify.py` 执行，使用真实网关子进程、真实 stdio MCP 服务、真实 DNS/网络、真实密钥文件与真实 Redis；缺少前提时记录 `blocked`，不 mock、不伪造。

---

## 一、L0 离线回归（防退化）

### 1.1 实测结果

| 检查 | 命令 | 结果 |
|---|---|---|
| 全量测试 | `python -m pytest -q` | **700 passed**（Python 3.13.9，Windows；46–54 秒） |
| 总覆盖率 | `pytest -q --cov=gateway --cov-report=json:coverage.json` | **78.64%**（8103 / 10304 语句），门槛 ≥75% **通过** |
| security 覆盖率 | `python scripts/check_coverage.py --json coverage.json` | **87.99%**（1604 / 1823），门槛 ≥85% **通过** |
| mcp 覆盖率 | 同上（`gateway/mcp/**` + `gateway/mcp_bridge.py`） | **83.31%**（1123 / 1348），门槛 ≥80% **通过** |
| Ruff | `python -m ruff check gateway tests scripts` | **All checks passed** |
| Bandit | `python -m bandit -c pyproject.toml -q -r gateway -ll` | **中/高危 0**（退出码 0） |
| 依赖漏洞 | `python -m pip_audit -r requirements.txt --progress-spinner off` | **No known vulnerabilities found** |
| 离线冒烟 | `python scripts/smoke_check.py` | **通过**；修复 Windows 日志句柄清理竞争后连续 3 次通过 |
| 发布门禁 | `python scripts/check_release.py` | **通过**（索引与当前分支历史无禁止路径、文本均为 UTF-8） |
| 完整性基线 | `python -m gateway.security.integrity` | **ok**（14 个核心文件，已随本轮安全修复更新 `signature.py` / `ssrf.py` 哈希） |

覆盖率门槛自本轮起硬性执行：`pyproject.toml` 的 `fail_under=75`，CI 质量任务再运行 `scripts/check_coverage.py` 校验 security / mcp 分项（均使用未四舍五入的“已覆盖语句 / 总语句”比较）。

### 1.2 本轮测试扩充

| 范围 | 数量 | 说明 |
|---|---:|---|
| 原有离线回归 | 200 | 协议、缓存、鉴权、审批、个人工作台等 |
| `tests/test_mcp_stdio_client.py` | 16 | 真实本地 stdio 子进程夹具：握手、调用、超时杀进程树、stderr 洪泛、错误脱敏、失败回滚、描述/schema/名称篡改拒绝、策略保留、启动恢复、HTTP 回归与 SSRF 拦截、SQLite 迁移 |
| `tests/test_coverage_*.py` | 447（15 个文件） | 补齐原低覆盖安全/MCP/治理模块；原计划 9 个重点模块实测 99–100% |
| `tests/test_real_data_regressions.py` 等 | 37 | 本轮发现缺陷的回归：SSRF CGNAT/元数据/重定向、注入规则漏报误报、损坏热更新规则、语义分类大小写、`nan` 时间戳、`mcp_bridge` 空响应、路由子串误报 |

> L0 测试只证明工程契约与回归行为。特别是 `gateway/mcp/handles.py` 与 `gateway/governance/semantic_inject.py` 目前未被主链路调用（见第四节），其高覆盖率**不代表运行时治理已生效**。

---

## 二、L1 真实验收（本轮新增，验收证据）

- 脚本：[`scripts/live_verify.py`](../scripts/live_verify.py)、[`scripts/live_verify_lib.py`](../scripts/live_verify_lib.py)
- 报告：[`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)
- 本轮运行：报告生成于 **2026-12-28T10:34:05+00:00**（UTC；见报告），commit `a80efbe3dc7adb7b93116b2cad27e3003546669b`，Gateway `0.2.0-alpha`
- 隔离方式：每个场景启动独立真实网关子进程，使用临时 SQLite、临时 `master_key.txt`、临时管理员/租户 Key；不读取也不修改仓库的 `gateway.db`、`master_key.txt`、`admin_key.txt`；运行结束清理临时目录；报告写入前做密钥/URL/IP/路径/密文泄漏扫描。
- 汇总：**45 条记录：pass=26，fail=0，blocked=19，not_verified=0，overall=partial**；退出码 0（非 `--strict`，仅 fail 会非零）。

### 2.1 逐场景结果

| 场景 | 判定 | pass / blocked | 真实证据（摘要） |
|---|---|---|---|
| 1 · 真实模型通道 | **blocked** | 0 / 13 | 本机未设置 `MODEL_API_KEY`、`MODEL_BASE_URL`，13 条记录全部 blocked；没有发送任何外部模型请求，也没有虚构 token/金额/延迟 |
| 2 · 真实 MCP 与工具治理 | **partial** | 14 / 1 | 见 2.2 |
| 3 · 真实 DNS 与网络 SSRF | **partial** | 6 / 2 | 见 2.3 |
| 4 · 真实密钥轮换、真实库、多副本 | **partial** | 6 / 3 | 见 2.4 |

### 2.2 场景 2：官方 MCP 与治理

真实通过项：

- **S2-01/02**：官方 `@modelcontextprotocol/server-filesystem`（`npx -y`）真实 stdio `initialize` + `tools/list` 返回 18 个工具；只读 `read_text_file` 真实读到临时 canary 内容。
- **S2-03/04**：官方 `uvx mcp-server-fetch` 真实 stdio 握手返回 1 个工具；调用 `fetch` 真实读取公开页面（响应内容 208 字符，含 example 域名标记）。
- **S2-05/07**：经管理 API `POST /admin/mcp_servers` 以 `transport=stdio` 注册官方 filesystem / fetch；`/mcp tools/list` 返回带前缀的全部工具；列表接口不返回 env / token。
- **S2-06/08**：经网关 `/v1/tools/call` 转发调用 `lvfs_read_text_file` 与 `lvfetch_fetch` 成功，并写入 allow 审计。
- **S2-14/15**：官方 filesystem `write_file` 被判为 high 风险并真实挂起（默认 `action=query` 也挂起），确认前文件未变；带 `confirm_token` 调 `/v1/tools/confirm` 后文件真实改写，调用前后 SHA-256 改变，官方读工具回读内容一致。**官方写工具不提供 preview/diff，报告如实记录 `preview_available=false`，没有伪造 diff。**
- **S2-09/10**：内置 `write_text_file` 真实返回 unified diff、真实挂起、确认后真实落盘（报告标注为“内置工具，不是官方 MCP 主判据”）。
- **S2-11/12**：受控真实 stdio 夹具 `tamper_mcp.py`（报告标注非官方服务）修改工具描述 1 个字符后重同步被 **409 `mcp_tool_def_changed`** 拒绝；旧工具注册、策略保留且仍可调用。

Blocked：

- **S2-13**：真实模型在 Agent 环中自主选择并调用官方 filesystem 工具的步骤，因缺少模型 Key blocked。直接 JSON-RPC / tools/call 只能证明网关工具治理链，不能写成“模型自主调用”。

### 2.3 场景 3：真实 DNS / 网络 SSRF

真实通过项：

- **S3-01/02**：`localtest.me`、`127.0.0.1.nip.io` 经真实公共 DNS 解析为 loopback，网关在建连前以 SSRF 拒绝；本地监听器 0 次触达。
- **S3-03/04**：`169.254.169.254`（link-local 元数据段）、`10.0.0.1`（RFC1918）被网关在建连前拒绝（该两目标不在脚本监听范围，只能证明拒绝与分类，不能观测监听器计数）。
- **S3-06**：本机真实 302 重定向器（故障注入，报告明确标注非 httpbin）：网关真实请求到重定向器（命中 1 次），302 目标 `127.0.0.1` 未在 `SSRF_ALLOW_HOSTS`（仅 `localhost`）中，被**重定向目标 SSRF 校验拒绝**（`error_category=ssrf_blocked`，`block_stage=redirect_target_rejected`），目标监听器 0 次触达。
- **S3-07**：`localhost` 白名单控制面真实监听器被网关探测放行、监听器命中 1 次；报告明确标注这不是模型、不是 Ollama。

Blocked：

- **S3-05**：本机网络访问 `httpbin.org/redirect-to?...` 实际返回 **HTTP 403**，公网 302 前置条件未满足，按 blocked 记录；**没有用本地 302 冒充 httpbin 成功**。
- **S3-08**：本机未安装/未配置 Ollama（无 `OLLAMA_BASE_URL`），真实 Ollama 白名单放行 blocked。

### 2.4 场景 4：真实密钥轮换、数据库与双副本

真实通过项：

- **S4-01**：在隔离临时文件上执行真实 `python -m gateway.security.keyctl rotate --apply`：key_id `81cadac7 → b3de0e02`，7 行敏感字段重加密、0 错误；渠道与租户密文均更换为 v2 新 kid；`master_key_history.txt` 恰好追加 1 行旧主密钥；全库无旧 kid 密文、无明文 Key、`decrypt_token` 还原原值；操作前备份存在。
- **S4-04**：轮换后重启真实网关，`/health` 报告新 key_id（`b3de0e02`）；旧租户 Key 仍可认证访问 `/v1/models`（HTTP 200）。
- **S4R-01/02**：真实 Redis（Memurai，Redis 7.2.5 兼容）PING 成功；两个独立真实网关进程共享 Redis 全局限流（窗口 60s、上限 2）：跨进程前 2 请求放行到上游失败前层（SSRF 在连接前拦截，未产生模型调用），进程 A 第 3、进程 B 第 4 请求均被真实 **429 `rate_limited`**；Redis 计数=2；两进程各自写入审计链键。
- **S4R-03/04**：两个副本共用隔离 SQLite，配额状态（limit=used=555555，经管理 API 设置为耗尽状态）在 A/B 读取一致；副本 B 的真实请求被 **429 `quota_exceeded`** 拦截且配额不再增长。

Blocked：

- **S4-02/03**：轮换前后调用真实模型通道的步骤因缺少模型 Key blocked；S4-01 使用的是隔离测试租户/渠道 canary 凭据完成真实加解密与轮换验证（报告有标注），不等同于“真实模型 Key 轮换后可调用真实供应商”。
- **S4R-05**：真实模型调用后的配额 token 增长 blocked。

### 2.5 必须如实说明的口径差异

1. **Redis 实现**：本机使用 Memurai Developer 4.1.2（Redis 7.2.5 API 兼容，`INFO server` 校验）而非官方 Redis Server；报告与文档均记为 Memurai，不写成“官方 Redis 已验证”。
2. **配额共享介质**：跨进程限流计数与审计链键经真实 Redis 共享；租户配额状态当前由共享 SQLite 持久化，在 A 副本经管理 API 写入耗尽状态、B 副本读取并真实拒绝；**配额计数没有走 Redis**。两副本共用同一 SQLite 文件仅适用于本机验证，不等于多主机生产部署。
3. **密钥轮换数据**：S4-01 的真实凭据是隔离测试渠道/租户的 canary Key，不是用户真实供应商 Key；真实模型 Key 轮换前后调用属于 blocked 项。
4. **302 故障注入**：本地真实 302 用于验证“重定向目标校验/拒绝跟随”，与外部 httpbin 的 S3-05 分列，不能互相替代；S3-05 在本网络是 blocked。
5. **计费口径**：报告按网关实现核对 `prompt_tokens/1000*cost_input + completion_tokens/1000*cost_output`（`gateway/monitor/billing.py`），价格单位为“金额/1000 tokens”，容差 2e-6；这是计费公式口径，不是单 token 单价口径。

---

## 三、本轮发现并修复的问题

1. **外部 MCP 只能 HTTP，无法接官方 stdio 服务**：新增 stdio 客户端、模型字段与 SQLite/PostgreSQL 迁移、管理 API 字段、env 加密与密钥轮换重加密、工具描述钉死、重同步定义变更拒绝、低/高风险映射、高风险强制人工确认、进程树清理与错误脱敏；HTTP MCP 出站补 SSRF 校验与重定向拒绝。
2. **SSRF 覆盖缺口**：`_is_blocked` 原先不拦 100.64.0.0/10（CGNAT，含阿里云元数据 100.100.100.200）等非全局地址；改为叠加 `not ip.is_global`。所有模型出站显式 `follow_redirects=False`，对 3xx 先校验 Location 目标，命中内网/回环/链路本地/CGNAT 返回 403 SSRF，公网目标也不自动跟随；错误信息不回显目标 URL/IP。管理自检、Agent 回调探测、语义缓存嵌入、RSS 抓取同样加校验/禁跳转，HTTP MCP 出站补校验。
3. **提示词注入漏报与误报**：“忽略以上”无空格写法漏报，改为 `忽略\s*以上`；“请按照以下格式回复”被误判为间接注入，规则收紧为“按照以下指令/要求/内容/规则/提示…执行/回复”；`_deserialize` 对损坏 JSON、非列表、非 dict 条目、缺字段与非法正则不再抛异常。
4. **语义注入分类器**：`as\s+an\s+AI\s+assistant` 在已转小写的文本上永远不命中，改为小写模式；`重要提示|注意：|文档说明` 合并计一次，拆分为独立模式，多个不同标记可分别计数。
5. **`mcp_bridge` 空响应挂起**：带 id 的请求收到 200 空 body 时原先静默丢弃，客户端会等到超时；现在返回 JSON-RPC `-32603` 错误，通知类（202 或无 id）仍按规范跳过。
6. **签名时间戳 `nan` 绕过**：`float("nan")` 使 `abs(now - ts) > MAX_SKEW` 恒为 False；新增 `math.isfinite` 校验，`nan/inf` 均以 `timestamp_expired` 拒绝。
7. **路由子串误报**：“good morning”因 `go`、“capital”因 `api`、“draft”因 `raft`、“awkward”因 `awk` 被误判为复杂技术任务；改为英文字母边界（中文紧邻仍可命中）。
8. **Windows 冒烟清理竞争**：子进程退出后临时日志句柄可能延迟释放，清理时偶发 `WinError 32`；终止后增加短暂等待，连续 3 次冒烟通过。
9. **测试与门禁**：新增 L1 脚本、447 项低覆盖模块测试、37 项缺陷回归；覆盖率门槛从单一总 70% 提升为总 75% / security 85% / mcp 80%，并实现在 CI 中。

## 四、仍未修复、未接入或需明确边界的部分

- **`gateway/mcp/handles.py` 与 `gateway/governance/semantic_inject.py` 未被生产主链路引用**：现有测试只证明模块本身逻辑；README 不把“句柄生命周期治理”“语义注入检测”列为已生效能力。语义注入分类器修复后仍只是备用组件。
- **DNS 重绑定钉扎未接入适配器**：`assert_peer_ip_pinned` 与 `resolve_allowed_ips` 存在并由单测覆盖，但模型/MCP 适配器目前在连接前做 URL 解析校验、未在连接后校验实际对端 IP。HTTPS 证书校验降低风险，但不能宣称已防 DNS 重绑定。
- **stdout/env 脱敏边界**：网关自身错误与日志不打印 env/token，并对上游 JSON-RPC error 做脱敏；但工具**返回体**若主动包含 env 内容，会作为工具结果原样返回（工具自身行为），网关未做结果侧密钥扫描。
- **名称指纹范围**：仅改工具名而描述/schema 不变会被名称指纹拒绝；若名称与描述/schema 同时变化，只能按“远端移除 + 新增”处理，无法仅靠逐工具 `def_hash` 关联旧工具。
- **官方写工具无 diff 预览**：外部 MCP 写工具会真实挂起与执行，但审批卡没有 before/after diff；只有内置 `write_text_file` 生成 diff。需要时以官方读工具/外部记录核验。
- **stdio 安全边界**：stdio MCP 是管理员显式配置的本机命令执行能力；管理员 Key 的泄露等价于本机命令执行权限，应等同 Shell 权限保护。
- **`gateway/mcp/server.py` 的 `_scope_ok` 为未调用死代码**；`router.py` 仍有 `redis`/`sql` 等子串型技术关键词（如 “mysql” 会命中 SQL 的近似词），属启发式边界，不影响安全判定。
- **测试中仍使用本地夹具/mock 的地方**：L0 全量测试为离线回归；L1 中 tamper 夹具、本地 302、白名单监听器均已在报告中标注用途，不能当作官方服务或真实模型。

---

## 五、明确写入“未验证”的部分（不写成通过）

| 未验证项 | 原因 |
|---|---|
| 真实模型供应商调用、token/金额核对、流式 usage、缓存命中、幂等重放、配额 token、Agent 环模型自主调用工具、轮换前后真实模型调用 | 本机没有配置 `MODEL_API_KEY` / `MODEL_BASE_URL`；相关 19 条记录为 blocked |
| 真实 Ollama 白名单放行 | 本机未安装/未配置 Ollama；`OLLAMA_BASE_URL` 未设置 |
| 公网 `httpbin.org` 302 到内网 | 本机网络访问 httpbin.org 返回 HTTP 403；本地真实 302 仅作故障注入补充 |
| 官方 Redis Server | 本机无官方 Redis；使用 Memurai 4.1.2（Redis 7.2.5 API 兼容） |
| PostgreSQL 实跑迁移 | 本机 5432 无 PG 监听；SQLite 迁移已测，PG 迁移代码未实跑 |
| 真实生产流量、用户数据 | 没有生产用户与生产流量，不编造 |
| Docker 实际构建、Helm 集群安装、公网多副本集群 | 本机无 Docker/集群，未执行；只做了静态配置与评审 |
| 独立安全审计 | 未委托第三方；L1 只覆盖脚本可观察行为 |
| 多主机配额共享 | 本轮双副本共用同一台机器的 SQLite 与 Redis；多主机需共享数据库/Redis 部署，未验证 |
| 2 个高风险以上并发写/审批恢复、外部 MCP 长时任务 | 当前测试未覆盖 |

---

## 六、复现方式

L0（不调用外网、不读真实密钥）：

```powershell
cd "AI网关-完整工程-作者版"
.\.gwenv\Scripts\python.exe -m pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing
.\.gwenv\Scripts\python.exe scripts\check_coverage.py --json coverage.json
.\.gwenv\Scripts\python.exe -m ruff check gateway tests scripts
.\.gwenv\Scripts\python.exe -m bandit -c pyproject.toml -q -r gateway -ll
.\.gwenv\Scripts\python.exe -m pip_audit -r requirements.txt --progress-spinner off
.\.gwenv\Scripts\python.exe scripts\smoke_check.py
.\.gwenv\Scripts\python.exe scripts\check_release.py
```

L1（只从当前进程环境变量读取凭据；真实 Key 不要写入仓库）：

```powershell
# 可选：真实模型
# $env:MODEL_API_KEY = "<real key>"; $env:MODEL_BASE_URL = "https://api.deepseek.com/v1"
# $env:MODEL_NAME = "deepseek-chat"; $env:MODEL_PROVIDER = "deepseek"
# $env:MODEL_COST_INPUT = "0.001"; $env:MODEL_COST_OUTPUT = "0.002"   # 金额/1000 tokens
# 可选：真实 Redis 多副本
# $env:REDIS_URL = "redis://127.0.0.1:6379/0"
# 可选：stdio MCP 命令（不在 PATH 时给绝对路径）
# $env:UVX_COMMAND = "C:/path/to/uvx.exe"; $env:NPX_COMMAND = "C:/path/to/npx.cmd"
# 可选：真实 Ollama
# $env:OLLAMA_BASE_URL = "http://127.0.0.1:11434/v1"; $env:OLLAMA_MODEL = "<model>"
.\.gwenv\Scripts\python.exe scripts\live_verify.py --only all
# 严格模式：blocked / not_verified / 分组跳过也返回非零
.\.gwenv\Scripts\python.exe scripts\live_verify.py --only all --strict
```

报告默认写入 `docs/live_verify_report.json` 与 `docs/live_verify_report.md`；`--report-dir` 可改，`--keep-run-dir` 会保留临时 run 目录（仅供排查，不在报告中写入路径或密钥）。

---

## 七、2026-12-29 安全加固副本质量基线（L0）

本副本 `ai-mcp-gateway-fixed` 在原 0.2.0-alpha 基线上直接修复了《缺陷登记表》第一批与部分第二批缺陷，详见 `docs/defect_register.md` 与 `docs/security_hardening_fixes.md`。

| 检查 | 结果 |
|---|---|
| 全量 L0 离线回归 | **722 passed**（第一批新增 15 项 + 第二轮新增 7 项，原 700 项保持通过） |
| 总覆盖率 | **78.49%**（8668 / 11043，门槛 75% PASS） |
| security 覆盖率 | **87.22%**（1692 / 1940，门槛 85% PASS） |
| mcp 覆盖率 | **81.58%**（1351 / 1656，门槛 80% PASS） |
| 离线冒烟 | `scripts/smoke_check.py` 通过 |
| 静态检查 | `ruff check gateway tests scripts` All checks passed |
| 完整性基线 | 已重新生成，`gateway/security/baseline.json` 与副本一致 |
| L1 真实验收 | **本轮未重新执行**；原 L1 记录仍只对应上游提交，不适用于本副本新增行为 |

> 第二轮加固已完成：`validate_params` 递归强校验、SSRF 连接期 IP 钉扎（模型/语义缓存/管理探测/HTTP MCP 共用 pinned 传输）、`semantic_inject` 输入/输出主链接线、`handles` 句柄异步生命周期接入 kv_store、profiles 与 MCP 路由表跨 worker 版本刷新。
>
> 仍未完全闭环项：① 多副本状态以共享数据库快照/版本作为同步介质，**不是 Redis 全量迁移**（仅句柄在配置 Redis 时跨进程共享）；② async 路由同步 DB 仅在 **MCP 工具治理热路径**（认证、策略、审计、涉密判定、确认令牌、句柄/语义）改为 `run_db` 线程池分流，普通 chat/stream/admin 路由仍直接使用同步 Session，全项目 AsyncSession 迁移未完成。不得写成已通过真实验收。

---

## 八、2026-12-31 安全加固合入与真实模型 L1（0.3.0-alpha，历史版本）

### 8.1 结论

- 版本：**0.3.0-alpha**，代码提交 `b69d158`（分支 `fix/security-hardening-1229` 合入 `main` 后）。
- L0：**738 passed**，总覆盖率 **77.99%**，security **87.08%**，mcp（含 `mcp_bridge.py`）**80.83%**，三项门槛全部 PASS。
- L1：**43 pass / 0 fail / 2 blocked / 0 not_verified / 45 total，overall=partial**。场景 1（真实模型，13/13）、场景 2（真实 MCP + 模型自主调用工具，15/15）、场景 4（真实轮换/多副本，9/9）均为 **pass**；场景 3 为 partial，仅公网 `httpbin.org` 返回 403 与本机无 Ollama 两项 blocked。
- L1 使用本机临时环境变量提供的真实 DeepSeek API Key（`MODEL_BASE_URL=https://api.deepseek.com/v1`、`MODEL_NAME=deepseek-chat`）；Key 未写入仓库、报告或日志，报告已做泄漏扫描（URL/IP/Key/密文/本地路径 0 命中）。

### 8.2 L0 实测（Windows / Python 3.13.9）

| 检查 | 结果 |
|---|---|
| `pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing` | **738 passed**（新增 `test_security_hardening_fixes.py` 15、`test_enterprise_hardening_round2.py` 7、`test_security_hardening_round3.py` 16；原有 700 全部保持） |
| 总覆盖率 | **77.99%**（8916 / 11432），门槛 ≥75% PASS |
| security 覆盖率 | **87.08%**（1732 / 1989），门槛 ≥85% PASS |
| mcp 覆盖率（`gateway/mcp/**` + `gateway/mcp_bridge.py`） | **80.83%**（1417 / 1753），门槛 ≥80% PASS |
| Ruff | `ruff check gateway tests scripts` 通过 |
| Bandit | `bandit -c pyproject.toml -q -r gateway -ll` 退出码 0，中/高危 0 |
| 离线冒烟 | `scripts/smoke_check.py` 通过（启动、版本 0.3.0-alpha、静态页、五步就绪、工作区、鉴权 `/v1/models`） |
| 完整性基线 | 已重新生成并与当前 14 个核心文件一致 |
| 发布门禁 / 依赖审计 | 见 8.5 发布前复核（合入文档后复验） |

L0 测试只是离线回归（大量使用临时 SQLite、本地 HTTP 监听器、构造夹具；conftest 全局关闭 SSRF 是单测约定），**不作为 L1 证据，也不证明真实模型/生产安全**。本轮新增/更新的测试包括：

- 第一/二批：`test_security_hardening_fixes.py`（15 项：流式涉密/脱敏、租户策略、Agent 绑定、一次性令牌与工单、Agent 认证、审计员 Key、租户预算、Redis TTL、工作区链接越界、stdio env 白名单、PII 计数、流式重放）与 `test_enterprise_hardening_round2.py`（7 项：参数 Schema 强校验、IP 钉扎、语义注入、句柄生命周期、profiles/路由同步、线程分流）。
- 第三批：`test_security_hardening_round3.py`（16 项：令牌租户/应用/Agent 绑定与并发一次性、工单动作/租户/核销、先验签后占 nonce、限流租户隔离、预算双维度、语义缓存模型/数字实体隔离、更多输出密钥掩码、tool_monitor 输出 Schema 语义与租户隔离、Agent 身份凭证要求、管理掩码）。
- 既有测试按新安全语义调整：`test_coverage_keyctl.py`（dry-run 不换 Key、坏密文预检中止、失败回滚）、`test_coverage_mcp_server.py`（协议协商/输入 Schema 扩展/内部错误脱敏）、`test_approvals.py`/`test_eval_baseline.py`（Agent 身份必须带 X-Agent-Key）、`test_admin_agents.py`（心跳鉴权）、`test_enterprise.py`（tenant_admin 写操作默认 403）。

### 8.3 L1 实测（真实 DeepSeek API + 官方 MCP + 真实 Redis 兼容服务）

- 报告：[`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)，commit `b69d158de7fc81228c65506f74b5df43b7ab9c33`，生成时间 `2026-12-31T10:19:49+00:00`。
- 环境：Windows、Python 3.13.9、Node v26.15.1、uvx 0.14.0、Memurai Developer 4.1.2（Redis 7.2.5 API 兼容；不是官方 Redis Server）、DeepSeek `deepseek-chat` 真实 API。
- 单价口径：L1 显式设置 `MODEL_COST_INPUT=0.001`、`MODEL_COST_OUTPUT=0.002`（金额/1000 tokens）；逐条核对网关记账=usage×配置单价。**这是网关记账一致性验证，不是 DeepSeek 实际账单核对**（未自动读取供应商账单）。
- 真实上游调用：S1 10 次（6 非流 + 1 流式 + 缓存首问 + 幂等首调 + 配额首调）；S2-13 模型自主工具调用 1 次；S4-02/03 轮换前后各 1 次；S4R-05 1 次；报告统计 **14 条记录带真实上游模型调用**。

| 场景 | 结果 | 真值摘要 |
|---|---|---|
| 1 · 真实模型通道 | **pass**（13/13） | 10 次真实调用；例如 S1-01 prompt/completion=13/32、金额 0.000077、1192ms；S1-07 流式 14/35 tokens；S1-09 缓存命中 0/0 tokens、金额 0、253ms；S1-11 幂等重放 0/0、无新增审计；S1-13 低配额租户真实 429 `quota_exceeded`；usage、审计、`X-Gateway-Cost` 逐条核对一致 |
| 2 · 真实 MCP 与工具治理 | **pass**（15/15） | 官方 fetch/filesystem 真 stdio 握手与 tools/list；经管理 API 注册、`/mcp` 与 `/v1/tools/call` 转发；官方 write_file 挂起→确认→真实落盘（无 preview，如实记录）；内置 write_text_file 真实 diff；篡改描述 1 字符重同步 409；**S2-13 真实模型在 Agent 环中自主选择并调用真实 filesystem 读工具，2579/124 tokens，金额 0.002827，读回 canary 成功** |
| 3 · 真实 DNS / 网络 SSRF | **partial**（6/8） | localtest.me、nip.io 真实解析 loopback 建连前拒绝；169.254.169.254、10.0.0.1 被拒；本地真实 302 故障注入的目标 loopback 被 SSRF 校验拒绝、监听器 0 触达；localhost 白名单放行；httpbin.org 403 blocked；Ollama 未配置 blocked |
| 4 · 真实密钥轮换 / 多副本 | **pass**（9/9） | `keyctl rotate --apply` 更换主密钥/历史追加/密文重加密/重启后旧租户 Key 仍可用；**轮换前后真实模型调用成功**（13/27 tokens 金额 0.000067；12/30 tokens 金额 0.000072，与 usage 一致）；两真实进程共用 Memurai：前 2 请求跨进程放行、A 第 3/B 第 4 请求真实 429；**真实模型调用使共享 DB 配额增长 29 tokens，两副本读数一致，副本 B 拒绝 429 quota_exceeded** |

### 8.4 本轮修复清单（与 `docs/security_hardening_round3.md` 对应）

1. 合入第一/二批加固：流式涉密/输出策略、租户策略/Agent 绑定、确认令牌高熵与租户绑定、工单 `used_at`、Agent 认证租户校验、审计员 Key、预算租户隔离、Redis 固定窗口 TTL、工作区租户隔离与链接越界、stdio env 白名单、MCP 分页/空列表保护、pinned-IP SSRF 传输、递归参数 Schema 校验、handles 与 semantic_inject 主链接线、profiles/路由跨 worker 版本、工具热路径 DB 分流。
2. 补完审查残留：令牌绑定 app/agent + 确认前重跑 desc_pin/Schema/策略/涉密/工具绑定 + 原子消费；工单 action/tenant 校验与原子核销；`resolve_agent` 必须凭证；管理端明文 Key 掩码与 tenant_admin 写接口默认拒绝；heartbeat 鉴权；`/admin/config` 写权限；SSRF 错误不再回显 IP/URL 且 pinned 传输 fail-closed；Windows 密钥 ACL/不打印明文 Key/`.gitignore`；keyctl 真 dry-run 与预检/回滚；更多输出密钥掩码；先验签后原子占 nonce；SWRR/explain、半开熔断、30s 超时下限、指纹连续性；租户接口桶/可信用户身份；task+session 双预算；语义缓存模型/数字实体隔离；`tool_monitor` 输出 Schema 修复与租户隔离；管理员 UI XSS/默认 Key 清理；隔离体检/Prometheus/探针指标；PG 缺列与工具名扩宽。
3. 版本升至 0.3.0-alpha；L1 脚本适配租户工作区目录（`workspace/tenants/<tenant_id>`），否则内置写文件检查会误判未落盘。

### 8.5 发布前复核

合入文档后重新执行：

```powershell
.\.gwenv\Scripts\python.exe -m pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing
.\.gwenv\Scripts\python.exe scripts\check_coverage.py --json coverage.json
.\.gwenv\Scripts\python.exe -m ruff check gateway tests scripts
.\.gwenv\Scripts\python.exe -m bandit -c pyproject.toml -q -r gateway -ll
.\.gwenv\Scripts\python.exe -m pip_audit -r requirements.txt --progress-spinner off
.\.gwenv\Scripts\python.exe scripts\smoke_check.py
.\.gwenv\Scripts\python.exe scripts\check_release.py
```

（结果以提交后的运行与 GitHub Actions 为准；见最终提交记录与仓库 Actions 页面。）

### 8.6 仍未验证 / 未闭环（不得写成已通过）

| 项 | 状态 / 原因 |
|---|---|
| 真实模型供应商账单金额 | L1 校验 usage×配置单价=网关记账；未读取 DeepSeek 实际账单，表中金额不是发票金额 |
| 公网 httpbin 302 | 本网络访问返回 403；本地 302 只是故障注入补充，不冒充 httpbin 成功 |
| 真实 Ollama 白名单放行 | 本机未安装/未配置 Ollama |
| 真实 PostgreSQL 升级/读写 | 迁移列已补齐并扩宽工具名；本机无 PG 服务，未实跑 |
| 官方 Redis Server | 使用 Memurai Developer 4.1.2（Redis 7.2.5 API 兼容），不是官方 Redis |
| Docker 实际构建、Helm 集群安装、生产流量、独立安全审计 | 本机/本轮未执行 |
| 多副本状态 | profiles/路由版本（共享 DB）、句柄（kv_store）、Redis 限流与共享 DB 配额已覆盖；语义缓存索引、tool_monitor、内存限流桶、熔断统计等仍为单进程；未做跨主机部署 |
| A2A 长链/任务挂起恢复 | 仍未接主链路，不作为已生效能力 |
| 工具级幂等 / 并发幂等 | 非流 Idempotency-Key 的并发占位、流式幂等、工具写操作幂等未实现（本轮仅配额原子更新、令牌/工单原子消费） |
| HTTP MCP 完整 Streamable HTTP 会话/SSE | 本轮仅补 tools/list 分页与空列表保护，未实现 initialize+Mcp-Session-Id+SSE 解析 |
| stdio MCP 长连接池 | 每次调用仍冷启动进程；并发上限/有状态服务支持未实现 |
| 外部 MCP 写工具 diff 预览 | 官方 filesystem 不提供 preview；审批卡无 diff，以确认前后真实文件内容/哈希/官方工具回读为正证 |
| 工具执行器错误/上游 isError 的审计计费语义 | 未实现工具仍可能返回 200 并被记为 allow（演示工具已默认拒绝）；未完整收口 |
| 租户管理员读范围 | 写接口默认拒绝；租户/应用/Agent/工单已按租户过滤，但账单/审计导出、部分仪表盘仍未完整过滤 |
| license/integrity 运行期随机退出与商业授权清理 | 需产品/授权决策，本轮未移除；`license.py`、`integrity.py` 仍保留原有机制 |
| `datetime.utcnow` 警告 | 仍大量存在，未全量迁移到 timezone-aware |

复现 L1（不要把 Key 写入仓库；只从当前进程环境变量读取）：

```powershell
$env:MODEL_API_KEY = "<real key>"; $env:MODEL_BASE_URL = "https://api.deepseek.com/v1"
$env:MODEL_NAME = "deepseek-chat"; $env:MODEL_PROVIDER = "deepseek"
$env:MODEL_COST_INPUT = "0.001"; $env:MODEL_COST_OUTPUT = "0.002"   # 金额/1000 tokens
$env:REDIS_URL = "redis://127.0.0.1:6379/0"
$env:UVX_COMMAND = "C:/path/to/uvx.exe"; $env:NPX_COMMAND = "C:/path/to/npx.cmd"
.\.gwenv\Scripts\python.exe scripts\live_verify.py --only all
```

---

## 九、2026-12-31 PostgreSQL 实库修复、基础设施 CI 与 0.3.1-alpha L1（当前版本）

### 9.1 结论

- 版本：**0.3.1-alpha**，代码提交 `77b505e`；标签 `v0.3.1-alpha`（标签指向包含发布文档的提交）。
- L0：**740 passed**，总覆盖率 **78.20%**，security **87.08%**，mcp（含 `mcp_bridge.py`）**80.83%**，三项门槛全部 PASS；Ruff、Bandit（中/高危 0）、`pip-audit`、离线冒烟与发布门禁通过。
- L1：在 commit `77b505e` 重跑后，又在 `6a9d835` 上用真实 Ollama 补验，**44 pass / 0 fail / 1 blocked / 0 not_verified / 45 total，overall=partial**；场景 1（13/13）、场景 2（15/15）、场景 4（9/9）为 **pass**；场景 3 为 partial（7/8），仅公网 `httpbin.org` 一项 blocked。真实 Ollama v0.1.48（`qwen2:0.5b`）经网关在 SSRF 白名单下调用成功（S3-08）。
- PostgreSQL：在隔离的便携 PostgreSQL 16.16 上完成“0.2.0-alpha 建库与种子数据 → 0.3.1-alpha 启动升级”，旧数据保留、新列/列宽生效、管理端与租户认证读写通过、迁移重跑幂等。实测发现并修复了 `approval_tickets.tool_name`、`audit_logs.tool_name` 仍为 `varchar(64)` 的 PostgreSQL 专属缺陷。
- CI：GitHub Actions run [#6](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/52952950987) **7/7 jobs success**；新增 `infra`（`postgres:16` + 官方 `redis:7` 服务容器）与 `docker`（真实镜像构建 + 容器 `/health` 冒烟）均通过。
- Helm：本地 Helm 3.21.3 `lint` 与默认/`values-portable.yaml` 模板渲染通过；**未做 Kubernetes 集群实装**。

### 9.2 PostgreSQL 16.16 实库验证与发现的问题

- 环境：EDB 官方 Windows x64 便携版 PostgreSQL 16.16，隔离数据目录与端口 55432；没有修改系统 PostgreSQL 配置，也没有使用管理员权限。
- 旧库建立：用 `dfac167`（0.2.0-alpha）源码在空库上执行 `init_db()` + `seed_default()`。迁移前：`tool_registry.name` 为 `varchar(64)`、`approval_tickets.used_at` 不存在；旧数据为 1 租户、2 应用、3 模型通道、7 工具、7 策略。
- 修复后升级：用 0.3.1-alpha 代码启动后 `/health` 返回 `status=ok, version=0.3.1-alpha`；`tool_registry.name`、`approval_tickets.tool_name`、`audit_logs.tool_name` 均为 `varchar(128)`；`approval_tickets.used_at/tenant_id`、`mcp_servers.transport/command/args_json/env_json/cwd`、`admin_users.password_hash/last_login_at/totp_secret/totp_enabled/tenant_id` 等列已补齐；旧行数与旧工具名保留，旧租户 Key 可被新代码解密（不回显明文）。
- 管理 API 实测：`GET /admin/tenants` 200；创建租户、应用、修改配额与限流为 200；网关重启后新租户/应用/配额仍存在；租户 Bearer Key 访问 `/v1/models` 200；90 字符工具名可经 `POST /admin/tools` 创建、列表、删除；测试租户经 API 清理。
- ORM 读写实测：91 字符工具名同时写入 `tool_registry`、`approval_tickets`、`audit_logs` 并读回；`McpServer` 的 stdio 字段、`AgentRegistry` 的 `bound_tools/clearance/tenant_id`、`AuditLog` 的 `operator/task_id/parent_task_id/result_type` 等新列读写正常；重复执行 `init_db()` 保持幂等，测试行已清理。
- 发现并修复的缺陷：首次用 91 字符外部 MCP 风格工具名写 `approval_tickets` 时，PostgreSQL 报 `StringDataRightTruncation: value too long for type character varying(64)`。根因是 `tool_registry.name` 已扩到 128，但 `approval_tickets.tool_name` 与 `audit_logs.tool_name` 仍为 64；SQLite 不强制 `varchar` 长度，故既有 L0 未暴露。修复内容：两列模型改为 128；PostgreSQL 迁移对三列统一执行 `ALTER COLUMN ... TYPE VARCHAR(128)`；新增回归测试并重新在 PG 上验证成功。
- 新库冷启动：另建 `gateway_fresh` 库验证 0.3.1 新 schema，生成 18 张表，三列宽度均为 128；重复 `init_db()` 幂等；验证后删除测试库。
- 测试脚本 `scripts/verify_infra.py` 在本地 PostgreSQL 16.16 与 Memurai 7.2.5（Redis 兼容）上通过：建表/升级后管理 API、租户认证、94/93 字符工具名写入、Redis `SET NX`、Lua 原子 `GET+DEL`、固定窗口 TTL、`INCRBYFLOAT` 与 `KVStore` 选择 Redis 后端均通过。

### 9.3 基础设施 CI 与 Helm

GitHub Actions run [#6](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/52952950987)（head `77b505e`）7 个 job 全部成功：

| Job | 验证内容 |
|---|---|
| `pytest (Python 3.10/3.11/3.12/3.13)` ×4 | 四版本 L0 回归全部通过 |
| `lint, security, coverage, smoke` | Ruff、Bandit、pip-audit、release gate、冒烟、740 项覆盖率门禁通过 |
| `PostgreSQL 16 + official Redis 7 integration` | 使用 `postgres:16` 与 `redis:7` 服务容器，运行 `scripts/verify_infra.py`：PG 启动/迁移/管理端/租户认证/长工具名写入，Redis 7 版本断言及锁、Lua、TTL、计数、后端选择 |
| `docker build + container smoke` | `docker build --pull` 真实构建镜像；启动容器挂载数据卷并等待 `/health`，断言 `status=ok`、`version=0.3.1-alpha`，随后清理容器与卷 |

Helm（本地实跑）：Helm `v3.21.3+g1ad6e68`。`helm lint deploy/helm/ai-gateway` 输出 `1 chart(s) linted, 0 chart(s) failed`（仅提示 icon 建议）；`helm template` 默认 values 成功渲染 5 类资源（PDB、ServiceAccount、Secret、Service、Deployment）；`values-portable.yaml` 成功渲染 PVC 与 SQLite 路径。**未连接真实 Kubernetes 集群，未执行 `helm install`。**

### 9.4 L0 实测（Windows / Python 3.13.9）

| 检查 | 结果 |
|---|---|
| `pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing` | **740 passed**（0.3.0 的 738 项 + `tests/test_postgres_schema_compat.py` 2 项） |
| 总覆盖率 | **78.20%**（8941 / 11434），门槛 ≥75% PASS |
| security 覆盖率 | **87.08%**（1732 / 1989），门槛 ≥85% PASS |
| mcp 覆盖率（`gateway/mcp/**` + `gateway/mcp_bridge.py`） | **80.83%**（1417 / 1753），门槛 ≥80% PASS |
| Ruff | `ruff check gateway tests scripts` All checks passed |
| Bandit | `bandit -c pyproject.toml -q -r gateway -ll` 退出码 0，中/高危 0 |
| 依赖审计 | `pip-audit -r requirements.txt` 退出码 0，无已知漏洞 |
| 离线冒烟 | `scripts/smoke_check.py` 通过，版本 `0.3.1-alpha` |
| 发布门禁 | 提交后运行 `scripts/check_release.py` 通过；CI quality job 亦通过 |

新增 `tests/test_postgres_schema_compat.py` 检查两件事：`approval_tickets.tool_name` 与 `audit_logs.tool_name` 的模型宽度不小于 `tool_registry.name`（128）；`_pg_migrations()` 确实对三列执行 `ALTER COLUMN ... TYPE VARCHAR(128)`。`.dockerignore`/`.gitignore` 的密钥排除规则和版本号同步由 `tests/test_release_hygiene.py` 覆盖。

### 9.5 L1 实测（commit `6a9d835`，真实 DeepSeek + 官方 MCP + 真实 Ollama）

- 报告：[`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)，commit `6a9d83525474369e10b7fb969cb30cdd8fae83fe`，生成时间 `2026-12-31T11:42:43+00:00`，版本 `0.3.1-alpha`。
- 环境与 0.3.0 相同：Windows、Python 3.13.9、Node v26.15.1、uvx 0.14.0、DeepSeek `deepseek-chat` 真实 API、Memurai Developer 4.1.2（Redis 7.2.5 API 兼容）；L1 隔离 SQLite 与临时密钥。本轮另安装并运行真实 Ollama v0.1.48（Windows amd64 官方便携包，`qwen2:0.5b`），`OLLAMA_BASE_URL=http://localhost:11434/v1`。
- 单价口径仍为 `MODEL_COST_INPUT=0.001`、`MODEL_COST_OUTPUT=0.002`（金额/1000 tokens）；只证明网关记账与供应商 usage × 配置单价一致，**不是供应商账单核对**。
- 结果：**44 pass / 0 fail / 1 blocked / 0 not_verified / 45 total，overall=partial**；S1 13/13、S2 15/15、S3 7/8、S4 9/9。报告共 15 条记录带真实上游模型调用（S1 10 次 + S2-13 + S3-08 + S4-02/03 + S4R-05）。
- 关键真值（本轮）：
  - S1-01 13/32 tokens，金额 0.000077，1166.89 ms；S1-07 流式 14/33 tokens；S1-09 缓存命中 0/0 tokens、金额 0、237.22 ms；S1-11 幂等重放 0/0；S1-13 真实 429 `quota_exceeded`。
  - S2-13 真实模型在 Agent 环中自主调用官方 filesystem 读工具：2608/137 tokens，金额 0.002882，5657.56 ms，成功读回 canary。其余官方 fetch/filesystem、人工确认落盘、描述篡改 409 等 14 项通过。
  - S3：localtest.me / nip.io / 169.254.169.254 / 10.0.0.1 拒绝；本地真实 302 目标拒绝（监听器 0 触达）；localhost 白名单放行；公网 httpbin blocked。**真实 Ollama v0.1.48（qwen2:0.5b）被识别为真实 Ollama（根路径与 /api/tags 均 200），经网关在 SSRF 白名单下调用成功：HTTP 200，usage 12/2 tokens，content 2 字符，audit found=true，611.96 ms。**
  - S4：轮换前真实调用 13/20 tokens、金额 0.000053；轮换后 12/32 tokens、金额 0.000076；S4R-05 13/16 tokens、金额 0.000045，共享 DB 配额增长 29，两副本读数一致，副本 B 真实 429。多副本/限流在 Memurai 上完成。
- 配置注意：网关 OpenAI 兼容适配器会在 base URL 后拼接 `/chat/completions`。首次把 `OLLAMA_BASE_URL` 配成 `http://localhost:11434`（不含 `/v1`）时，Ollama 返回 404，网关返回 503，S3-08 被判 fail；改为 `http://localhost:11434/v1` 后真实调用通过。这是配置路径问题，不是网关代码缺陷。
- 公网 302 诊断：直接探测 `https://httpbin.org/redirect-to?url=https%3A%2F%2Fexample.com&status_code=302` 与 `httpbingo.org` 同类地址返回 302；将 `url` 指向 `127.0.0.1` 时两者都返回 HTTP 403。因此 S3-05 属于外部服务对“重定向到回环地址”的反 SSRF 策略，不是网关拒绝失败；本地 302 故障注入 S3-06 已独立验证网关的重定向目标校验。
- 真实 Key 未写入仓库、报告、日志或本文件；报告 URL/IP/Key/Bearer/密文/Windows 路径扫描 0 命中。

### 9.6 仍未验证 / 未闭环（不得写成已通过）

| 项 | 状态 / 原因 |
|---|---|
| 真实 Ollama 白名单放行 | **已补验通过**：Ollama v0.1.48 + `qwen2:0.5b`，S3-08 pass（HTTP 200、12/2 tokens、audit found）。较新 Ollama 版本未验证；本机拿到的 0.40.26 `OllamaSetup.exe` 解包后为 ARM64 二进制，不能在本 x64 主机运行，故使用官方 v0.1.48 amd64 便携包。 |
| 公网 httpbin 302 | `httpbin.org` 与 `httpbingo.org` 均对 loopback 重定向目标返回 403；S3-05 blocked；本地 302 故障注入另记 S3-06。 |
| 真实模型供应商账单金额 | 仍未读取 DeepSeek 实际账单；金额是网关按配置测试单价记账的结果。 |
| Helm 集群实装 | 仅本地 Helm 3.21.3 lint 与 template 渲染通过；无 Kubernetes 集群、未执行 install/upgrade/回滚。 |
| Docker Compose 全栈 | CI 已验证镜像构建与单容器 `/health`；未执行完整 `docker compose up` 多服务栈。 |
| 官方 Redis 上的 L1 多副本 | 官方 Redis 7 已由 CI `infra` job 的真实服务容器验证锁/Lua/TTL/计数；L1 场景 4 的多进程轮换/配额仍用 Memurai 4.1.2（Redis 7.2.5 兼容），不是官方 Redis。 |
| 全量 L1 跑在 PostgreSQL 上 | PostgreSQL 已做 0.2→0.3.1 升级、管理 API/ORM 读写、冷启动与 CI 集成；L1 全场景仍使用隔离 SQLite。 |
| 生产流量、独立安全审计 | 未执行；不得把 L0、局部 L1 或 CI 等同于生产安全/高可用。 |
| 多副本状态、A2A/任务挂起、并发/工具级幂等、HTTP MCP 完整会话/SSE、stdio 连接池、外部 MCP diff 预览、租户管理员完整读范围 | 与 8.6 相同，仍未闭环；本轮只补了 PostgreSQL 列宽、基础设施 CI 与真实 Ollama 验证。 |
| license/integrity 运行期清理、`datetime.utcnow` 警告 | 与 8.6 相同，未在本轮处理。 |

### 9.7 复现命令

```powershell
# L0 + 覆盖率 + 静态检查（Windows 本地）
.\.gwenv\Scripts\python.exe -m pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing
.\.gwenv\Scripts\python.exe scripts\check_coverage.py --json coverage.json
.\.gwenv\Scripts\python.exe -m ruff check gateway tests scripts
.\.gwenv\Scripts\python.exe -m bandit -c pyproject.toml -q -r gateway -ll
.\.gwenv\Scripts\python.exe -m pip_audit -r requirements.txt --progress-spinner off
.\.gwenv\Scripts\python.exe scripts\smoke_check.py
```

```powershell
# 集成脚本（需一次性 PostgreSQL 与 Redis 服务；CI 中使用 postgres:16 / redis:7）
$env:DATABASE_URL = "postgresql+psycopg://postgres:<password>@127.0.0.1:5432/<disposable_db>"
$env:REDIS_URL = "redis://127.0.0.1:6379/0"
.\.gwenv\Scripts\python.exe scripts\verify_infra.py

# Helm 静态验证（helm 3.21.3）
helm lint deploy/helm/ai-gateway
helm template ai-gateway deploy/helm/ai-gateway
helm template ai-gateway deploy/helm/ai-gateway -f deploy/helm/ai-gateway/values-portable.yaml
```

L1 复现命令与凭据约定见 8.6 与 README；本轮真实 Ollama 补验额外设置 `OLLAMA_BASE_URL=http://localhost:11434/v1`、`OLLAMA_MODEL=qwen2:0.5b`。L1 的真实 Key 只从当前进程环境变量读取，不写入仓库、报告或聊天。PostgreSQL/Helm/Ollama 便携环境、临时密钥文件、GitHub 部署密钥与本地测试服务均不属于交付物；本轮验证后已停止并清理敏感临时文件。

---

## 十、2026-12-31 真实通道接入向导、并发幂等、MIT 清理与 S5 真实验收（0.3.2-alpha，当前版本）

### 10.1 结论

- 版本：**0.3.2-alpha**，代码提交 `fff4108`（L1 报告与文档在后续提交中）；GitHub Actions run [#53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314) **7/7 jobs success**，详见 10.5。
- L0：**755 passed**，总覆盖率 **78.43%**（8928/11384），security **88.97%**（1557/1750），mcp（含 `mcp_bridge.py`）**80.90%**（1419/1754），三项门槛全部 PASS；Ruff、Bandit（中/高危 0）、`pip-audit`、离线冒烟、发布门禁待最终复跑（见 10.3）。
- L1 全量（`--only all`，非 strict）：**48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，overall=partial**；场景 1（13/13）、场景 2（15/15）、场景 4（9/9）、**场景 5（4/4）全部 pass**；场景 3 为 partial（7/8），仅公网 `httpbin.org` 302 一项 blocked。
- 真实模型接入向导：`scripts/verify_onboarding.py` 在全新数据库 + 真实 DeepSeek API 上通过：通道先以禁用草稿创建 → `/admin/onboarding/test` 真实调用上游成功 → 通道启用 → 执行返回的 snippet 调 `/v1/tools/call` 返回 HTTP 200；demo 路径被 400 拒绝。
- 幂等与工具监控：并发/流式/工具级幂等已实现并有 5 项真实本地 HTTP + 上游回归；`tool_monitor` critical 画像在执行前以 `403 tool_quarantined` 阻断。
- MIT 清理：商业授权/机器码模块与自毁逻辑已从主分支移除；启动完整性检查只读告警；基线覆盖 12 个核心文件。
- 官方 Redis 7 跨进程检查：`scripts/verify_redis_replicas.py` 已加入 CI `infra` job；本地在 PostgreSQL 16 + Memurai 7.2.5（兼容）+ 共享 SQLite 上实测通过；官方 `redis:7` 服务容器上的两真实网关进程验证见 10.5（run #53005055314，step 7 success）。

### 10.2 本轮代码变更与验收点

| 任务书项 | 实现 | 验收证据 |
|---|---|---|
| B4 接入向导闭环 | `gateway/admin/routes.py` 的 `onboarding_generate/test` 改为真实通道草稿；真实内置工具；删除 demo 分支；`admin-web/index.html` 增加 provider/base_url/model/API Key；`docs/api_contract.md` 重写 | `tests/test_onboarding_real.py` 3 项通过；真实 DeepSeek 端到端 `scripts/verify_onboarding.py` 输出 `ok:true`、`channel_created_disabled:true`、`snippet_http_status:200` |
| B6 工具监控 | critical 隔离画像未被 `is_quarantined` 拦截的漏洞修复：执行前检查并返回 403 + 审计 deny | `tests/test_idempotency_concurrency.py::test_tool_monitor_quarantine_blocks_before_execution`；S5 以外无真实模型依赖 |
| B9 幂等/配额 | 非流、SSE 流式、工具调用三类幂等占位（`SET NX`）、并发 409、失败/取消释放、SSE 完整事件重放、工具审计只记一次 | `tests/test_idempotency_concurrency.py` 5 项通过；真实 S1-10/11 与 S5-03 通过 |
| C5/D3 MIT 清理 | 删除 `license.py`/`machine_id.py`；`integrity.py` 只读启动告警；`db_crypt.py` 删除 XOR/错误 SQLCipher 示例；相关调用点与导出清理 | `tests/test_open_source_scope.py`、`test_coverage_integrity.py`、`test_coverage_db_crypt.py`；`python -m gateway.security.integrity` → ok（12 文件） |
| D4 测试含金量/卫生 | `datetime.utcnow` 清理；`docs/real_data_test_plan.md` 入库；`scripts/live_verify.py` 拆分出 `live_verify_lib.py`（已有）与 `live_verify_s5.py`（本轮） | 全量 L0 755 passed；S5 真实 L1 通过 |
| 第 4 批 S5 真实场景 | `scripts/live_verify_s5.py`：S5-01～S5-04，接入分组/报告/计数 | 真实 L1 S5 4/4 pass，S5 真实上游调用 7 次 |
| 第 4 批官方 Redis 跨进程 | `scripts/verify_redis_replicas.py` + CI 步骤 | 本地 PostgreSQL 16 + Memurai 通过；CI `redis:7` 待新 run |

### 10.3 L0 实测（Windows / Python 3.13.9）

| 检查 | 结果 |
|---|---|
| `pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing` | **755 passed** |
| 总覆盖率 | **78.43%**（8928/11384），门槛 ≥75% PASS |
| security 覆盖率 | **88.97%**（1557/1750），门槛 ≥85% PASS |
| mcp 覆盖率（`gateway/mcp/**` + `gateway/mcp_bridge.py`） | **80.90%**（1419/1754），门槛 ≥80% PASS |
| Ruff | `ruff check gateway tests scripts` All checks passed |
| Bandit | `bandit -c pyproject.toml -q -r gateway -ll` 退出码 0，中/高危 0 |
| 依赖审计 | `pip-audit -r requirements.txt` 退出码 0，无已知漏洞 |
| 离线冒烟 | `scripts/smoke_check.py` 通过，版本 `0.3.2-alpha` |
| 完整性基线 | `python -m gateway.security.integrity` → ok，12 个核心文件 |
| 发布门禁 | `scripts/check_release.py` 通过（251 个受跟踪文件、必需文件 11 项、历史禁路径与 UTF-8 检查均 OK） |

### 10.4 L1 实测（真实 DeepSeek、官方 MCP、真实 Memurai、真实 Ollama）

- 报告：[`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)；代码提交 `fff4108006241cbf9034fda1b25472136070878a`，生成时间 `2026-12-31T17:01:39+00:00`，版本 `0.3.2-alpha`；全量非 strict 运行 48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，退出码 0。
- 环境：Windows、Python 3.13.9、Node v26.15.1、uvx 0.14.0、DeepSeek `deepseek-chat`、Memurai Developer 4.1.2（Redis 7.2.5 API 兼容）、真实 Ollama v0.1.48（`qwen2:0.5b`，`OLLAMA_BASE_URL=http://localhost:11434/v1`）；L1 使用隔离 SQLite 与临时密钥。
- 单价口径：`MODEL_COST_INPUT=0.001`、`MODEL_COST_OUTPUT=0.002`（每 1000 tokens）；只证明网关记账与供应商 usage × 配置单价一致，**不是供应商账单核对**。
- 结果：S1 13/13、S2 15/15、S3 7/8、S4 9/9、S5 4/4；S5 真实上游调用 7 次（S5-01 1、S5-02 1、S5-03 3、S5-04 2）。
- 关键真值：
  - **S5-01**：classified 开启、真实通道 `max_level=public`，`X-Data-Class: secret` 非流与 `stream=true` 均 403 且审计 deny；public 低密级真实模型对照 200（usage 30/21，cost 0.000072）。`CLASSIFIED_BLOCK_EXTERNAL=False` 是有意设置，用于让公网真实模型对照/Agent 工具调用先通过通道准入；secret 的拒绝审计明确含“可承载密级不足”，与外联拦截区分。
  - **S5-02**：租户 B 用租户 A 的 `confirm_token` 被 `400 invalid_confirm_token` 拒绝，A/B 工作区均无文件、A 工单保持 pending；真实模型经 `/v1/agents/run` 自主调用内置 `write_text_file`（`is_official_mcp=false`），两名独立管理员批准（同一人重复批准 409）后 `/v1/tools/confirm` 真实写入文件、工单 `used_at` 核销、重放被拒；usage 438/90，cost 0.000618。未声称验证“Agent 环内二次携带 `confirm_tokens` 自动确认”路径。
  - **S5-03**：10 线程并发同 `Idempotency-Key`：恰好 1 个非幂等 200 winner，至少 1 个 409 `idempotency_in_progress`，其余为幂等重放且响应一致；租户新增非缓存审计 1 行、`/admin/billing` 非缓存 calls +1、tokens/cost 与 winner 一致、配额只扣一次；随后顺序真实调用 2 次触达 `quota_limit=100`，后续真实请求真实 429 `quota_exceeded`，无新审计、配额不变。未读取供应商账单/计数器（已在报告 `unverified` 注明）。
  - **S5-04**：专用网关开启 `SEMANTIC_CACHE_ENABLED=True`（内置 n-gram 向量，未配外部嵌入）；订单 `20260101001` 首问真实 miss；同订单号仅标点差异的近似改写命中语义缓存（审计 cache_hit、tokens=0）；相似问句换订单 `20260101002` 必须 `X-Gateway-Cache=miss` 且真实调用上游（tokens 24/9、总 48/19、cost 0.000086）。
  - **S1/S2/S4 回归**：真实模型非流 6 次、流式 1 次、缓存命中（0 tokens、cost 0）、幂等重放、低配额 429；官方 `mcp-server-fetch` 与 filesystem stdio、官方写工具确认落盘、内置 write_text_file diff、描述篡改 409、真实模型 Agent 自主调用官方 filesystem 读工具（2629/158 tokens，cost 0.002945，7180.76 ms）；`keyctl rotate --apply` 前后真实模型调用成功、双副本 Memurai 限流与共享配额 429；真实 Ollama 经 SSRF 白名单调用成功（16/2 tokens，cost 0）。
  - **S3**：localtest.me / nip.io / 169.254.169.254 / 10.0.0.1 拒绝，本地真实 302 故障注入通过，localhost 白名单对照通过，真实 Ollama 通过；仅公网 httpbin 302 因上游对 loopback 重定向目标返回 403 而 blocked。
- 报告脱敏检查：报告 JSON/MD 不含真实模型 Key、`sk-` 形态 token、Bearer 长 token 或临时运行路径；真实 Key 只在当前进程环境变量与临时隔离文件（已清理）中出现。

### 10.5 独立真实验收与 CI 证据

- 最终 L1 全量非 strict：在代码提交 `fff4108006241cbf9034fda1b25472136070878a` 上复跑，生成时间 `2026-12-31T17:01:39+00:00`，版本 `0.3.2-alpha`；**48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，overall=partial，exit 0**；报告见 [`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)。
- strict 全量：`--only all --strict --report-dir docs/strict`，生成时间 `2026-12-31T17:04:50+00:00`，同一提交；**48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，exit code 1**；唯一 blocked 项是 S3-05（外部 httpbin 403）。报告见 [`docs/strict/live_verify_report.json`](strict/live_verify_report.json) / [`docs/strict/live_verify_report.md`](strict/live_verify_report.md)。非零退出仅由 S3-05 导致，其余 48 项（含 S5 4/4）全部通过。
- 静态与发布门禁：Ruff 通过；Bandit 退出码 0（中/高危 0）；pip-audit 无已知漏洞；`scripts/smoke_check.py` 通过（版本 `0.3.2-alpha`）；`scripts/check_release.py` 通过（251 个受跟踪文件、必需文件 11 项）；`python -m gateway.security.integrity` 返回 ok（12 个核心文件）。
- `scripts/verify_onboarding.py`：真实 DeepSeek `deepseek-chat`，耗时 760.5 ms（代表性运行）；通道先禁用后启用、snippet 调用 HTTP 200。脚本修复了 Windows venv 重定向器子进程持有 SQLite 导致的临时目录清理竞态（按进程树终止 + 等待）。
- `scripts/verify_redis_replicas.py` 本地干跑：PostgreSQL 16 + Memurai 7.2.5（兼容）与共享 SQLite 均通过；6 次交替请求全部 200、随后 A/B 各 429 `rate_limited`、Redis `ZCARD gwrl:global=6`、loopback mock（仅用于让准入请求返回 200，不作为模型证据）恰好 6 次调用；本地是 Memurai 而非官方 Redis，官方证据由 CI `redis:7` 产生。
- GitHub Actions：[run #53005055314](https://github.com/yjs-hw/ai-mcp-gateway/actions/runs/53005055314)（head `c9e882e`，2026-12-31T17:05:08Z–17:06:34Z）**7/7 jobs success**。`infra` job（id `164120533943`）：step 6 `Verify real PostgreSQL and official Redis 7` success；step 7 `Verify cross-process Redis 7 rate limiting (2 gateways, loopback mock upstream)` success，在官方 `redis:7` 服务容器上启动两个真实网关进程，6 次交替请求 200 后两进程均 429，Redis `ZCARD=6`。`docker build + container smoke`（版本 0.3.2-alpha）、Python 3.10/3.11/3.12/3.13 pytest、lint/security/coverage/smoke 均 success。job 日志下载需仓库管理员权限，公开 API 可读取 step 状态；本记录以 step 成功状态与脚本输出约定为证据。
- GitHub Issue/PR 证据链：已创建 Issues #1–#13 记录问题、复现步骤、验收标准与证据（#1–#9 已关闭；#10 A2A、#11 HTTP MCP/stdio/diff、#12 S3-05、#13 tenant_admin 保持打开以保留未闭环项），另有 #14 用于证据索引；索引见 [`docs/github_issue_index.md`](github_issue_index.md)。历史修复为直接推送到 main 的发布提交，**未逐项走修复 PR**；本次仅用分支 `docs/issue-evidence-032` + PR 归档证据索引，因此“每个问题都有对应 PR”仍未完全满足。

### 10.6 仍未验证 / 未闭环（不得写成已通过）

| 项 | 状态 / 原因 |
|---|---|
| 公网可控 302→loopback 端点（S3-05） | `httpbin.org`、`httpbingo.org`、`httpbun.com` 对 loopback 重定向目标均返回 403；S3-05 blocked，本地 S3-06 故障注入与 S3-07 对照通过。需要自建/受控公网 302 端点才能转为 pass。 |
| 供应商真实账单 | 未读取 DeepSeek 后台账单/发票；仅验证网关记账与 usage × 配置单价一致。 |
| 官方 Redis 上的 L1 S4 | L1 场景 4 仍用 Memurai（Redis 7.2.5 兼容）；官方 Redis 7 已由 CI `infra` job 的 `verify_redis_replicas.py` 在两真实网关进程上验证跨进程限流（run #53005055314 step 7 success）；全场景 L1 仍用 SQLite + Memurai。 |
| 全量 L1 跑在 PostgreSQL | L1 场景使用隔离 SQLite；PostgreSQL 另有升级/集成与跨进程限流验证。 |
| Helm 集群实装 | 仅本地 `helm lint`/`template`；未连接 Kubernetes 集群。 |
| Docker Compose 全栈 | CI 覆盖镜像构建 + 单容器 `/health`；未执行完整 compose 多服务。 |
| 生产流量、独立安全审计、跨地域多副本 | 未执行；不得把 L0/局部 L1/CI 等同于生产安全或高可用。 |
| 多副本全量状态 | profiles/路由版本（共享 DB）、句柄（kv_store）、Redis 限流、幂等占位已跨进程/共享存储；语义缓存索引、tool_monitor 画像、熔断统计、内存限流桶仍为单进程。 |
| A2A 长链/任务挂起恢复、Streamable HTTP MCP 完整会话/SSE、stdio 连接池、外部 MCP 写 diff 预览、tenant_admin 完整读范围 | 仍未闭环；任务书允许降级为实验性并在 README/质量基线明确说明。 |
| GitHub Issue/PR 证据链 | 已建 Issues #1–#13 与 #14（索引），#1–#9 关闭、#10–#13 开放；索引 [`github_issue_index.md`](github_issue_index.md)。历史修复未逐项走修复 PR（直接推 main），证据索引 PR 单独合并；不写成“每个问题都有 PR”。 |

### 10.7 复现命令

```powershell
# L0 + 覆盖率 + 静态检查（Windows 本地）
.\.gwenv\Scripts\python.exe -m pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing
.\.gwenv\Scripts\python.exe scripts\check_coverage.py --json coverage.json
.\.gwenv\Scripts\python.exe -m ruff check gateway tests scripts
.\.gwenv\Scripts\python.exe -m bandit -c pyproject.toml -q -r gateway -ll
.\.gwenv\Scripts\python.exe -m pip_audit -r requirements.txt --progress-spinner off
.\.gwenv\Scripts\python.exe scripts\smoke_check.py
.\.gwenv\Scripts\python.exe scripts\check_release.py
.\.gwenv\Scripts\python.exe -m gateway.security.integrity
```

```powershell
# 真实通道接入向导（凭据只放环境变量，不写入文件/报告）
$env:MODEL_API_KEY = "<from local secret store>"
$env:MODEL_BASE_URL = "https://api.deepseek.com/v1"
$env:MODEL_NAME = "deepseek-chat"
.\.gwenv\Scripts\python.exe -B scripts\verify_onboarding.py
```

```powershell
# 全量 L1（真实模型 + 官方 MCP + 真实 Redis 兼容服务 + Ollama）
$env:REDIS_URL = "redis://127.0.0.1:6399/0"
$env:OLLAMA_BASE_URL = "http://localhost:11434/v1"; $env:OLLAMA_MODEL = "qwen2:0.5b"
.\.gwenv\Scripts\python.exe -B scripts\live_verify.py --only all
# 核心组（注意：现有 strict 规则把“跳过组”也视为未完成，因此仅选部分组时也会非零退出）
.\.gwenv\Scripts\python.exe -B scripts\live_verify.py --only all --strict
```

```powershell
# 基础设施（CI 使用一次性 postgres:16 / redis:7 服务）
.\.gwenv\Scripts\python.exe scripts\verify_infra.py
.\.gwenv\Scripts\python.exe scripts\verify_redis_replicas.py
```

L1 真实 Key 只从当前进程环境变量读取，不写入仓库、报告或聊天。临时服务、便携工具、端口、临时密钥与 GitHub 部署密钥均不属于交付物；验证后应停止并清理。

---

## 十一、2027-01-01 tenant_admin 读隔离与 Streamable HTTP MCP 会话/SSE（0.3.3-alpha，当前版本）

### 11.1 结论

- 版本：**0.3.3-alpha**，代码提交见标签 `v0.3.3-alpha`（发布提交）。本轮工作直接基于 0.3.2-alpha 的 `d89456e`。
- L0：**769 passed**；总覆盖率 **79.35%**（9178/11567），security **88.97%**（1557/1750），mcp（含 `mcp_bridge.py`）**82.12%**（1557/1896），三项门槛全部 PASS。Ruff/Bandit/pip-audit/冒烟/发布门禁/完整性自检按 11.5 复跑记录。
- Issue #13（tenant_admin 读范围）：已修复。全局配置/运维只读接口对 tenant_admin 返回 `403 rbac_forbidden`；租户数据接口强制 tenant_id 过滤，未绑定租户的 tenant_admin 被拒绝而非放开全部数据；跨租户任务详情返回 404。
- Issue #11（MCP 客户端）：HTTP 部分已实现——initialize 握手、`notifications/initialized`、`Mcp-Session-Id`、JSON 与 `text/event-stream` 响应解析、协议版本校验、旧版 JSON-only 兼容；stdio 长连接池与外部写工具 diff 预览仍未实现，Issue #11 保持开放。
- Issue #10（A2A 长链/任务挂起恢复）与 Issue #12（S3-05 公网 302）仍未闭环；外部环境类（Helm 集群、Docker Compose 全栈、生产流量、独立审计、供应商账单）仍未验证。
- L1：在提交 `db58176` 上全量非 strict **48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，overall=partial，exit 0**；strict 全量同计数、exit 1 仅因 S3-05；详见 11.5。

### 11.2 本轮变更与验收

| 任务 | 实现 | 验证 |
|---|---|---|
| Issue #13 tenant_admin 读隔离 | `gateway/admin/routes.py` 新增 `require_admin_global`（仅 owner/admin/auditor）与 `_tenant_admin_scope`（缺租户绑定即 403）；全局读接口与只读型 POST 改用全局依赖；tenants/apps/logs/billing/exports/approvals/agents/feedback/ai-value/tasks 等强制租户过滤；`gateway/admin/ops.py` 的 readiness/privacy/isolation/profile 只读接口收紧；`gateway/tasks/store.py` 支持 tenant_id 过滤 | `tests/test_tenant_admin_read_scope.py` 3 项；与 tenant_scope/enterprise/approvals/tasks 等 63 项相关测试通过 |
| Issue #11 HTTP MCP 会话/SSE | `gateway/mcp/client.py` 新增 `_HttpMcpSession`、SSE 解析、`_post_http_rpc`；`fetch_tools`/`call_remote` 改用会话路径；旧 JSON-only 服务 fallback；连接期 SSRF 仍由 pinned client 与 SsrfBlocked 映射保护；删除旧直连 `_rpc`；`clientInfo.version` 改为动态版本 | `tests/test_mcp_http_session.py` 11 项（真实本地 HTTP 服务，覆盖 initialize/会话头/JSON/SSE/旧版 fallback/协议版本/HTTP 错误/SSE 错误脱敏/通知错误） |
| 版本文档同步 | `gateway/__init__.py` 0.3.3-alpha；`gateway/mcp/server.py`/`client.py` 版本动态读取；README、CHANGELOG、RELEASE_NOTES_0.3.3-alpha、质量基线第十一节 | L0 769 passed / 覆盖率门槛通过 |

### 11.3 L0 实测（Windows / Python 3.13.9）

| 检查 | 结果 |
|---|---|
| pytest + coverage | **769 passed** |
| 总覆盖率 | **79.35%**（9178/11567），门槛 ≥75% PASS |
| security 覆盖率 | **88.97%**（1557/1750），门槛 ≥85% PASS |
| mcp 覆盖率（`gateway/mcp/**` + `gateway/mcp_bridge.py`） | **82.12%**（1557/1896），门槛 ≥80% PASS |
| 新增测试 | tenant_admin 读范围 3 项；HTTP MCP 会话/SSE 11 项 |
| 静态/发布门禁 | 见 11.5（提交后复跑并回填） |

### 11.4 新增测试覆盖点

- tenant_admin：`/admin/channels`、`/admin/tools`、`/admin/mcp_servers`、`/admin/users`、`/admin/dashboard`、`/admin/overview`、`/admin/classified`、`/admin/policy/export`、`/admin/audit/verify`、`/admin/selfcheck`、`/admin/security/encryption`、`/admin/profiles`、`/admin/profile`、`/admin/copilot/history`、`/admin/policy/impact`、`/admin/mode`、`/admin/otel/spans`、`/admin/compat`、`/admin/onboarding/scenarios`、ops readiness/privacy/isolation/profile 等 GET，以及 route-explain/policy-plan/copilot-plan/profile-recommend 只读型 POST，均返回 403。
- tenant_admin：租户列表/应用/日志/成本/账单/账单 CSV/审计 CSV/审批/Agent/反馈/AI 价值/任务列表与任务详情只返回本租户；跨租户任务详情 404；owner 仍可访问全局视图。
- HTTP MCP：initialize 会话握手与 `Mcp-Session-Id`；clientInfo 版本；JSON 响应；SSE tools/list 与 tools/call（跳过 progress/message 通知）；旧版空 result fallback；旧版 initialize 方法错误 fallback；不支持协议版本；HTTP 500；无效 SSE；SSE JSON-RPC 错误且 token 脱敏；initialize 后通知错误仍容忍；helper 边界。

### 11.5 L1、CI 与最终门禁

- L1 全量非 strict：代码提交 `db5817665f6ced0f8494632aa5dcc9499c96ea36`，生成时间 `2027-01-01T04:14:16+00:00`，版本 `0.3.3-alpha`；**48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，overall=partial，exit 0**；报告见 [`docs/live_verify_report.json`](live_verify_report.json) / [`docs/live_verify_report.md`](live_verify_report.md)。
- L1 strict 全量：`--only all --strict --report-dir docs/strict`，同一提交，生成时间 `2027-01-01T04:16:39+00:00`；**48 pass / 0 fail / 1 blocked / 0 not_verified / 49 total，exit code 1**；唯一 blocked 为 S3-05；报告见 [`docs/strict/live_verify_report.json`](strict/live_verify_report.json) / [`docs/strict/live_verify_report.md`](strict/live_verify_report.md)。
- 本轮关键真值（非 strict）：S1-01 13/32 tokens、cost 0.000077、1437 ms；S1-07 流式 14/35 tokens；S1-09 缓存命中 0 tokens、cost 0、252 ms；S2-13 真实模型 Agent 自主调用官方 filesystem 读工具 2613/140 tokens、cost 0.002893、5764 ms；S3-08 真实 Ollama 16/2 tokens；S4 轮换前后 13/27、12/20 tokens，S4R-05 13/16 tokens 且共享配额增长一致；S5-01 public 对照 31/25 tokens、secret 非流/流式均 403；S5-02 437/89 tokens；S5-03 并发 1 次真实上游/1 条非缓存审计/1 次计费、配额耗尽后 429；S5-04 不同订单真实调用 24/10 tokens、总 48/24、cost 0.000096。S5 真实上游调用共 7 次。
- 静态与卫生：Ruff 通过；Bandit 退出码 0（中/高危 0）；pip-audit 无已知漏洞；`scripts/smoke_check.py` 通过（版本 `0.3.3-alpha`）；`check_release.py` 在最终报告提交后复跑。
- 待回填：GitHub Actions 新 run（含官方 Redis 7 跨进程步骤）、标签 `v0.3.3-alpha` 与 GitHub Release、Issue #13 关闭与 Issue #11 进度评论。推送需要 GitHub 临时 Deploy key（用户完成 GitHub Mobile sudo 确认）或短期 PAT；推送后立即删除密钥。

### 11.6 仍未验证 / 未闭环

| 项 | 状态 |
|---|---|
| Issue #13 tenant_admin 完整读范围 | 已实现并通过本地测试；待推送后在 GitHub Issue 上关闭并记录 commit。 |
| Issue #11 MCP 客户端 | HTTP 会话/SSE 已实现；stdio 长连接池、外部 MCP 写工具 diff 预览仍未实现（Issue 保持开放）。 |
| Issue #10 A2A | A2A 长链、TaskRecord 跨进程挂起恢复与句柄仍未接入主链路；任务接口已按租户过滤，但 0.3.2 的“实验性”定位不变。 |
| Issue #12 S3-05 | 公网 httpbin/httpbingo/httpbun 对 loopback 重定向均返回 403；需要可控公网 302 端点。 |
| 外部环境 | Helm 集群实装、Docker Compose 全栈、生产流量、独立安全审计、DeepSeek 实际账单核对仍未验证。 |

### 11.7 复现命令

```powershell
.\.gwenv\Scripts\python.exe -m pytest -q tests\test_tenant_admin_read_scope.py tests\test_mcp_http_session.py
.\.gwenv\Scripts\python.exe -m pytest -q --cov=gateway --cov-report=json:coverage.json --cov-report=term-missing
.\.gwenv\Scripts\python.exe scripts\check_coverage.py --json coverage.json
.\.gwenv\Scripts\python.exe -m ruff check gateway tests scripts
.\.gwenv\Scripts\python.exe -m bandit -c pyproject.toml -q -r gateway -ll
.\.gwenv\Scripts\python.exe scripts\smoke_check.py
```
