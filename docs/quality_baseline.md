# 0.2.0-alpha 质量基线与真实验收记录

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
