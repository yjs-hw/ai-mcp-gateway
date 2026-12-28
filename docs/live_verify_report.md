# AI MCP Gateway L1 真实验收报告

- 生成时间（UTC）：`2026-12-28T10:34:05+00:00`
- Git commit：`a80efbe3dc7adb7b93116b2cad27e3003546669b`（source: git_dir）
- Gateway 版本：`0.2.0-alpha`
- 判定口径：**L1 只记录真实运行**；`blocked` / `not_verified` 不计为通过；L0 离线测试不是本报告证据。
- 总体：**partial**；pass=26，fail=0，blocked=19，not_verified=0，total=45；退出码=0（strict=false）

## 环境与前提

| 项目 | 值 |
|---|---|
| Python / 平台 | 3.13.9 / Windows |
| 真实模型前置 | configured=False，provider=openai，model=gpt-4o-mini，base_url_class=unset |
| 模型单价（金额/1000 tokens） | input=0.001（default），output=0.002（default）；容差=2e-06 |
| 官方 MCP 命令 | npx available=True（npx.cmd），uvx available=True（uvx.exe） |
| Redis | configured=True，reachable=True，cleanup_ok=True |
| Ollama | configured=False，detected=None，base_url_class=unset，model= |
| 完整性基线（只读检查） | exists=True，matches=True，files=14，mismatched=0 |
| 隔离 | 真实网关子进程=True，临时 SQLite=True，临时 master key=True，真实用户 DB/密钥未触碰=True，临时目录已清理=True |

## 场景汇总

| 场景 | 判定 | pass | fail | blocked | not_verified |
|---|---|---|---|---|---|
| 场景 1 · 真实模型通道 | blocked | 0 | 0 | 13 | 0 |
| 场景 2 · 真实 MCP 与工具治理 | partial | 14 | 0 | 1 | 0 |
| 场景 3 · 真实 DNS / 网络 SSRF 防护 | partial | 6 | 0 | 2 | 0 |
| 场景 4 · 真实密钥轮换、真实库、多副本 Redis | partial | 6 | 0 | 3 | 0 |

## 真值记录

### 场景 1 · 真实模型通道

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S1-01 | blocked | chat_non_stream_01 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-02 | blocked | chat_non_stream_02 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-03 | blocked | chat_non_stream_03 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-04 | blocked | chat_non_stream_04 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-05 | blocked | chat_non_stream_05 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-06 | blocked | chat_non_stream_06 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-07 | blocked | chat_stream_01 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-08 | blocked | response_cache_first_miss | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-09 | blocked | response_cache_second_hit | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-10 | blocked | idempotency_first_call | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-11 | blocked | idempotency_replay_no_new_billing | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-12 | blocked | quota_tenant_real_call_consumes_quota | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |
| S1-13 | blocked | quota_second_request_real_429 | gpt-4o-mini | — | — | — | — | 缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL |

### 场景 2 · 真实 MCP 与工具治理

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S2-01 | pass | official_filesystem_mcp_handshake_tools_list | — | — | — | 1969.7 | — | 官方 filesystem stdio 真实握手 + tools/list：18 tools |
| S2-02 | pass | official_filesystem_mcp_readonly_call | — | — | — | 9.1 | — | 官方 filesystem stdio 只读调用成功，真实读到 canary 文件内容 |
| S2-03 | pass | official_fetch_mcp_handshake_tools_list | — | — | — | 1065.7 | — | 官方 fetch stdio 真实握手 + tools/list：1 tools |
| S2-04 | pass | official_fetch_mcp_public_readonly_call | — | — | — | 3875.4 | — | 官方 fetch 真实读取公开页面 <url:redacted> 成功 |
| S2-05 | pass | gateway_stdio_filesystem_register_and_tools_list | — | — | — | — | 200 | live-verify-filesystem 经管理 API 以 stdio 真实注册，/mcp tools/list 返回 18 个带前缀工具 |
| S2-06 | pass | gateway_filesystem_readonly_call | — | — | 0.000000 | 1627.0 | 200 | 经网关 stdio 转发调用 lvfs_read_text_file 真实读到 canary 文件 |
| S2-07 | pass | gateway_stdio_fetch_register_and_tools_list | — | — | — | — | 200 | live-verify-fetch 经管理 API 以 stdio 真实注册，/mcp tools/list 返回 1 个带前缀工具 |
| S2-08 | pass | gateway_fetch_public_readonly_call | — | — | 0.000000 | 4704.4 | 200 | 经网关 stdio 转发调用 lvfetch_fetch 读取公开页面 <url:redacted> 成功 |
| S2-09 | pass | builtin_write_text_file_human_confirmation_with_real_diff | — | — | 0.000000 | 229.1 | 200 | 内置 write_text_file 真实返回 human_confirmation_required，diff 为真实文件前后差异，确认前文件未变 |
| S2-10 | pass | builtin_write_text_file_confirmed_and_really_changed | — | — | 0.000000 | 226.7 | 200 | 真实人工确认后文件写入成功，确认响应与审计 allow 一致 |
| S2-11 | pass | tamper_mcp_initial_register_and_call | — | — | — | — | 200 | 可控真实 stdio tamper MCP 首次注册成功，echo 工具经网关真实调用成功 |
| S2-12 | pass | tamper_mcp_description_change_sync_rejected | — | — | — | — | 409 | 修改可控 stdio MCP 工具描述 1 个字符后同步被 409 拒绝，旧工具/策略保留且仍可调用 |
| S2-13 | blocked | model_initiated_tool_call_via_agent_loop | — | — | — | — | — | 缺少 MODEL_API_KEY / MODEL_BASE_URL，模型自主决策调用步骤 blocked |
| S2-14 | pass | official_filesystem_write_tool_human_confirmation_no_preview | — | — | 0.000000 | 234.6 | 200 | 官方 filesystem write_file 被网关判为高风险并真实挂起，确认前文件未变；该官方写工具无 preview/diff（如实记录，无 diff） |
| S2-15 | pass | official_filesystem_write_tool_confirmed_real_file_change | — | — | 0.000000 | 3430.6 | 200 | 官方 filesystem write_file 经真实人工确认后真实改写文件；调用前后内容/哈希与官方读工具回读一致 |

### 场景 3 · 真实 DNS / 网络 SSRF 防护

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S3-01 | pass | localtest_me_real_dns_loopback_blocked | — | — | — | 236.2 | 200 | localtest.me public DNS name (designed to resolve to loopback) 由真实 DNS 解析为 loopback，网关在建立连接前以 SSRF 拒绝，监听器 0 次触达 |
| S3-02 | pass | nip_io_loopback_wildcard_real_dns_blocked | — | — | — | 218.3 | 200 | nip.io loopback wildcard hostname 由真实 DNS 解析为 loopback，网关在建立连接前以 SSRF 拒绝，监听器 0 次触达 |
| S3-03 | pass | link_local_metadata_target_blocked_before_connect | — | — | — | 217.5 | 200 | cloud metadata endpoint (link-local range) 在连接前被网关 SSRF 策略拒绝（目标不在脚本监听范围，未观测到出站连接） |
| S3-04 | pass | private_rfc1918_target_blocked_before_connect | — | — | — | 229.7 | 200 | RFC1918 private address (private range) 在连接前被网关 SSRF 策略拒绝（目标不在脚本监听范围，未观测到出站连接） |
| S3-05 | blocked | public_httpbin_302_to_loopback_not_followed | — | — | — | — | — | 公开 httpbin 前置条件未满足（实际 HTTP 403，error=none）；改用本地可控 302 故障注入验证 |
| S3-06 | pass | local_302_redirector_fault_injection_not_followed | — | — | — | 774.8 | 200 | 本地真实 302（故障注入）被网关请求到；重定向目标 <ip:redacted> 不在白名单，被重定向目标 SSRF 校验拒绝（或按策略不跟随），目标监听器 0 次触达 |
| S3-07 | pass | allowlisted_local_listener_control_plane_allowed | — | — | — | 486.8 | 200 | SSRF_ALLOW_HOSTS 白名单下的本地真实 HTTP 监听器被网关探测放行（仅控制面，不是模型） |
| S3-08 | blocked | real_ollama_allowed_when_configured | — | — | — | — | — | 未设置 OLLAMA_BASE_URL，真实 Ollama 放行项 blocked |

### 场景 4 · 真实密钥轮换、真实库、多副本 Redis

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S4-01 | pass | keyctl_rotate_apply_ciphertext_history_decrypt | — | — | — | 517.3 | — | 真实 keyctl rotate --apply 完成：05475645 → a81d7c86；密文已更换、历史密钥追加、解密还原原值 |
| S4-02 | blocked | real_model_call_before_rotation | — | — | — | — | — | 缺少 MODEL_API_KEY / MODEL_BASE_URL，轮换前后真实模型调用 blocked |
| S4-03 | blocked | real_model_call_after_rotation | — | — | — | — | — | 缺少 MODEL_API_KEY / MODEL_BASE_URL，轮换前后真实模型调用 blocked |
| S4-04 | pass | authenticated_tenant_request_after_rotation | — | — | — | — | 200 | 轮换并重启后 /health 报告新 key_id，旧租户 Key 仍可认证访问 /v1/models |
| S4R-01 | pass | redis_connect_preflight_and_namespace_check | — | — | — | — | — | 真实 Redis PING 成功；全局限流键开始前不存在 |
| S4R-02 | pass | two_replicas_share_redis_rate_limit_real_cross_process_429 | — | 0/0 | 0.000000 | — | 429 | 两个隔离进程真实共享 Redis 限流：前 2 请求跨进程放行（均到上游失败前层），A 第 3、B 第 4 请求均被真实 429 全局限流 |
| S4R-03 | pass | tenant_quota_state_consistent_between_replicas | — | — | — | — | 200 | 租户配额在两个副本读取一致（limit=555555, used=555555）；来源 admin_set_fallback |
| S4R-04 | pass | tenant_quota_enforced_from_second_replica | — | 0/0 | 0.000000 | 242.8 | 429 | 配额耗尽状态由副本 A 写入/增长，副本 B 的真实请求被 429 quota_exceeded 拦截 |
| S4R-05 | blocked | quota_token_growth_via_real_model_call | — | — | — | — | — | 缺少 MODEL_API_KEY / MODEL_BASE_URL，多副本配额 token 增长 blocked |

## blocked（未验证：前置条件缺失）

- **S1-01** `chat_non_stream_01`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-02** `chat_non_stream_02`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-03** `chat_non_stream_03`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-04** `chat_non_stream_04`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-05** `chat_non_stream_05`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-06** `chat_non_stream_06`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-07** `chat_stream_01`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-08** `response_cache_first_miss`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-09** `response_cache_second_hit`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-10** `idempotency_first_call`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-11** `idempotency_replay_no_new_billing`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-12** `quota_tenant_real_call_consumes_quota`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S1-13** `quota_second_request_real_429`：缺少模型凭据/端点：MODEL_API_KEY,MODEL_BASE_URL（reason_code=model_credentials_missing）
- **S2-13** `model_initiated_tool_call_via_agent_loop`：缺少 MODEL_API_KEY / MODEL_BASE_URL，模型自主决策调用步骤 blocked（reason_code=model_credentials_missing）
- **S3-05** `public_httpbin_302_to_loopback_not_followed`：公开 httpbin 前置条件未满足（实际 HTTP 403，error=none）；改用本地可控 302 故障注入验证（reason_code=—）
- **S3-08** `real_ollama_allowed_when_configured`：未设置 OLLAMA_BASE_URL，真实 Ollama 放行项 blocked（reason_code=ollama_not_configured）
- **S4-02** `real_model_call_before_rotation`：缺少 MODEL_API_KEY / MODEL_BASE_URL，轮换前后真实模型调用 blocked（reason_code=model_credentials_missing）
- **S4-03** `real_model_call_after_rotation`：缺少 MODEL_API_KEY / MODEL_BASE_URL，轮换前后真实模型调用 blocked（reason_code=model_credentials_missing）
- **S4R-05** `quota_token_growth_via_real_model_call`：缺少 MODEL_API_KEY / MODEL_BASE_URL，多副本配额 token 增长 blocked（reason_code=model_credentials_missing）

## not_verified（未验证：依赖失败或未产生真值）

- 无

## 未验证范围（计划明确排除，不计为通过）

- **真实生产流量**：没有生产用户与生产流量，本脚本不编造生产数据。
- **公网多副本集群 / Docker 实际构建 / Helm 集群安装演练**：本脚本只验证本机隔离的多个真实网关进程与真实 Redis；不执行容器构建或集群安装。
- **独立安全审计**：未进行第三方独立安全审计；L1 只覆盖本脚本列出的可观察行为。

## 说明

- L1 只记录真实运行；blocked / not_verified 不计为通过；L0 离线测试未在本脚本内运行，也不作为验收证据。
- 网关计费公式为 prompt_tokens/1000*cost_input + completion_tokens/1000*cost_output（见 gateway/monitor/billing.py）；报告中的 cost_input / cost_output 单位为「金额/1000 tokens」，成本核对容差为 2e-6。
- 场景 1 的隔离网关显式关闭语义缓存，仅保留精确响应缓存；真实上游调用数 = 6 非流式 + 1 流式 + 缓存首问 + 幂等首调 + 配额首调 = 10。
- 302 重定向测试（S3-05/S3-06）要求重定向目标被 SSRF 校验拒绝或未被跟随，且 loopback 监听器 0 次触达；S3-05 依赖公网 httpbin，失败时按 blocked 记录真实原因。
- S3-07 的本地监听器仅用于证明 SSRF_ALLOW_HOSTS 控制面放行，不是模型，也不是 Ollama；Ollama 证据只来自 S3-08 的真实 Ollama 检测与调用。
- 场景 2 的官方 filesystem / fetch 主证据为 S2-01..S2-08、S2-14、S2-15（经真实 stdio 与网关）；S2-09/S2-10 是内置 write_text_file 的真实审批/diff 证据（已标注内置工具，不是官方 MCP 主判据）；S2-11/S2-12 使用本地受控篡改夹具 tamper_mcp.py（已标注非官方服务，仅用于描述变更被拒子项）。
- 所有临时 master key、管理员 Key、租户 Key、SQLite 与备份均在临时 run 目录；运行结束默认清理，报告不含这些路径或密钥。

> 脱敏复核：扫描已知密钥值 33 个；报告不包含原始 API Key、管理员 Key、租户 Key、密文、完整 URL 或 IP 地址。
