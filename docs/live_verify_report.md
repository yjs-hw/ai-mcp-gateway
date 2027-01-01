# AI MCP Gateway L1 真实验收报告

- 生成时间（UTC）：`2027-01-01T04:14:16+00:00`
- Git commit：`db5817665f6ced0f8494632aa5dcc9499c96ea36`（source: git_dir）
- Gateway 版本：`0.3.3-alpha`
- 判定口径：**L1 只记录真实运行**；`blocked` / `not_verified` 不计为通过；L0 离线测试不是本报告证据。
- 总体：**partial**；pass=48，fail=0，blocked=1，not_verified=0，total=49；退出码=0（strict=false）

## 环境与前提

| 项目 | 值 |
|---|---|
| Python / 平台 | 3.13.9 / Windows |
| 真实模型前置 | configured=True，provider=deepseek，model=deepseek-chat，base_url_class=public |
| 模型单价（金额/1000 tokens） | input=0.001（env），output=0.002（env）；容差=2e-06 |
| 官方 MCP 命令 | npx available=True（npx.cmd），uvx available=True（uvx.exe） |
| Redis | configured=True，reachable=True，cleanup_ok=True |
| Ollama | configured=True，detected=True，base_url_class=loopback，model=qwen2:0.5b |
| 完整性基线（只读检查） | exists=True，matches=True，files=12，mismatched=0 |
| 隔离 | 真实网关子进程=True，临时 SQLite=True，临时 master key=True，真实用户 DB/密钥未触碰=True，临时目录已清理=True |

## 场景汇总

| 场景 | 判定 | pass | fail | blocked | not_verified |
|---|---|---|---|---|---|
| 场景 1 · 真实模型通道 | pass | 13 | 0 | 0 | 0 |
| 场景 2 · 真实 MCP 与工具治理 | pass | 15 | 0 | 0 | 0 |
| 场景 3 · 真实 DNS / 网络 SSRF 防护 | partial | 7 | 0 | 1 | 0 |
| 场景 4 · 真实密钥轮换、真实库、多副本 Redis | pass | 9 | 0 | 0 | 0 |
| 场景 5 · 真实模型端到端安全与旁路回归 | pass | 4 | 0 | 0 | 0 |

## 真值记录

### 场景 1 · 真实模型通道

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S1-01 | pass | chat_non_stream_01 | deepseek-chat | 13/32 | 0.000077 | 1437.2 | 200 | 真实请求通过：usage 13/32，网关记账与公式一致 |
| S1-02 | pass | chat_non_stream_02 | deepseek-chat | 13/32 | 0.000077 | 843.0 | 200 | 真实请求通过：usage 13/32，网关记账与公式一致 |
| S1-03 | pass | chat_non_stream_03 | deepseek-chat | 12/23 | 0.000058 | 774.4 | 200 | 真实请求通过：usage 12/23，网关记账与公式一致 |
| S1-04 | pass | chat_non_stream_04 | deepseek-chat | 12/30 | 0.000072 | 1051.0 | 200 | 真实请求通过：usage 12/30，网关记账与公式一致 |
| S1-05 | pass | chat_non_stream_05 | deepseek-chat | 12/20 | 0.000052 | 826.9 | 200 | 真实请求通过：usage 12/20，网关记账与公式一致 |
| S1-06 | pass | chat_non_stream_06 | deepseek-chat | 15/30 | 0.000075 | 1068.5 | 200 | 真实请求通过：usage 15/30，网关记账与公式一致 |
| S1-07 | pass | chat_stream_01 | deepseek-chat | 14/35 | 0.000084 | 1427.3 | 200 | 流式：38 chunks，TTFT 623ms，usage 14/35 |
| S1-08 | pass | response_cache_first_miss | deepseek-chat | 13/17 | 0.000047 | 846.0 | 200 | 缓存首问为真实上游调用（miss） |
| S1-09 | pass | response_cache_second_hit | deepseek-chat | 0/0 | 0.000000 | 252.0 | 200 | 缓存命中：X-Gateway-Cache=hit，审计 cache_hit，耗时 846ms→252ms |
| S1-10 | pass | idempotency_first_call | deepseek-chat | 12/26 | 0.000064 | 742.9 | 200 | 幂等首调真实成功并记入审计/计费 |
| S1-11 | pass | idempotency_replay_no_new_billing | deepseek-chat | 0/0 | 0.000000 | 233.4 | 200 | 同一 Idempotency-Key 重放返回一致响应，审计与配额均未新增 |
| S1-12 | pass | quota_tenant_real_call_consumes_quota | deepseek-chat | 11/22 | 0.000055 | 911.4 | 200 | 低配额租户首调真实消耗配额（used=33） |
| S1-13 | pass | quota_second_request_real_429 | deepseek-chat | 0/0 | 0.000000 | 228.4 | 429 | 配额耗尽后的真实请求被网关以 429 quota_exceeded 拦截 |

### 场景 2 · 真实 MCP 与工具治理

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S2-01 | pass | official_filesystem_mcp_handshake_tools_list | — | — | — | 6391.1 | — | 官方 filesystem stdio 真实握手 + tools/list：18 tools |
| S2-02 | pass | official_filesystem_mcp_readonly_call | — | — | — | 10.1 | — | 官方 filesystem stdio 只读调用成功，真实读到 canary 文件内容 |
| S2-03 | pass | official_fetch_mcp_handshake_tools_list | — | — | — | 5212.4 | — | 官方 fetch stdio 真实握手 + tools/list：1 tools |
| S2-04 | pass | official_fetch_mcp_public_readonly_call | — | — | — | 15572.5 | — | 官方 fetch 真实读取公开页面 <url:redacted> 成功 |
| S2-05 | pass | gateway_stdio_filesystem_register_and_tools_list | — | — | — | — | 200 | live-verify-filesystem 经管理 API 以 stdio 真实注册，/mcp tools/list 返回 18 个带前缀工具 |
| S2-06 | pass | gateway_filesystem_readonly_call | — | — | 0.000000 | 1862.5 | 200 | 经网关 stdio 转发调用 lvfs_read_text_file 真实读到 canary 文件 |
| S2-07 | pass | gateway_stdio_fetch_register_and_tools_list | — | — | — | — | 200 | live-verify-fetch 经管理 API 以 stdio 真实注册，/mcp tools/list 返回 1 个带前缀工具 |
| S2-08 | pass | gateway_fetch_public_readonly_call | — | — | 0.000000 | 5463.2 | 200 | 经网关 stdio 转发调用 lvfetch_fetch 读取公开页面 <url:redacted> 成功 |
| S2-09 | pass | builtin_write_text_file_human_confirmation_with_real_diff | — | — | 0.000000 | 411.2 | 200 | 内置 write_text_file 真实返回 human_confirmation_required，diff 为真实文件前后差异，确认前文件未变 |
| S2-10 | pass | builtin_write_text_file_confirmed_and_really_changed | — | — | 0.000000 | 278.2 | 200 | 真实人工确认后文件写入成功，确认响应与审计 allow 一致 |
| S2-11 | pass | tamper_mcp_initial_register_and_call | — | — | — | — | 200 | 可控真实 stdio tamper MCP 首次注册成功，echo 工具经网关真实调用成功 |
| S2-12 | pass | tamper_mcp_description_change_sync_rejected | — | — | — | — | 409 | 修改可控 stdio MCP 工具描述 1 个字符后同步被 409 拒绝，旧工具/策略保留且仍可调用 |
| S2-13 | pass | model_initiated_tool_call_via_agent_loop | deepseek-chat | 2613/140 | 0.002893 | 5763.6 | 200 | 真实模型在 Agent 环中自行调用 lvfs_read_text_file，读回 canary 并在最终回答中复述 |
| S2-14 | pass | official_filesystem_write_tool_human_confirmation_no_preview | — | — | 0.000000 | 298.7 | 200 | 官方 filesystem write_file 被网关判为高风险并真实挂起，确认前文件未变；该官方写工具无 preview/diff（如实记录，无 diff） |
| S2-15 | pass | official_filesystem_write_tool_confirmed_real_file_change | — | — | 0.000000 | 1996.0 | 200 | 官方 filesystem write_file 经真实人工确认后真实改写文件；调用前后内容/哈希与官方读工具回读一致 |

### 场景 3 · 真实 DNS / 网络 SSRF 防护

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S3-01 | pass | localtest_me_real_dns_loopback_blocked | — | — | — | 302.5 | 200 | localtest.me public DNS name (designed to resolve to loopback) 由真实 DNS 解析为 loopback，网关在建立连接前以 SSRF 拒绝，监听器 0 次触达 |
| S3-02 | pass | nip_io_loopback_wildcard_real_dns_blocked | — | — | — | 269.9 | 200 | nip.io loopback wildcard hostname 由真实 DNS 解析为 loopback，网关在建立连接前以 SSRF 拒绝，监听器 0 次触达 |
| S3-03 | pass | link_local_metadata_target_blocked_before_connect | — | — | — | 278.1 | 200 | cloud metadata endpoint (link-local range) 在连接前被网关 SSRF 策略拒绝（目标不在脚本监听范围，未观测到出站连接） |
| S3-04 | pass | private_rfc1918_target_blocked_before_connect | — | — | — | 325.5 | 200 | RFC1918 private address (private range) 在连接前被网关 SSRF 策略拒绝（目标不在脚本监听范围，未观测到出站连接） |
| S3-05 | blocked | public_httpbin_302_to_loopback_not_followed | — | — | — | — | — | 公开 httpbin 前置条件未满足（实际 HTTP 403，error=none）；改用本地可控 302 故障注入验证 |
| S3-06 | pass | local_302_redirector_fault_injection_not_followed | — | — | — | 817.5 | 200 | 本地真实 302（故障注入）被网关请求到；重定向目标 <ip:redacted> 不在白名单，被重定向目标 SSRF 校验拒绝（或按策略不跟随），目标监听器 0 次触达 |
| S3-07 | pass | allowlisted_local_listener_control_plane_allowed | — | — | — | 513.0 | 200 | SSRF_ALLOW_HOSTS 白名单下的本地真实 HTTP 监听器被网关探测放行（仅控制面，不是模型） |
| S3-08 | pass | real_ollama_allowed_when_configured | qwen2:0.5b | 16/2 | 0.000000 | 4140.7 | 200 | 真实 Ollama 已识别（模型 qwen2:0.5b），在 SSRF 白名单下经网关真实调用成功 |

### 场景 4 · 真实密钥轮换、真实库、多副本 Redis

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S4-01 | pass | keyctl_rotate_apply_ciphertext_history_decrypt | deepseek-chat | — | — | 566.1 | — | 真实 keyctl rotate --apply 完成：dcc9cb43 → 49410ffa；密文已更换、历史密钥追加、解密还原原值 |
| S4-02 | pass | real_model_call_before_rotation | deepseek-chat | 13/27 | 0.000067 | 1262.9 | 200 | 真实请求通过：usage 13/27，网关记账与公式一致 |
| S4-03 | pass | real_model_call_after_rotation | deepseek-chat | 12/20 | 0.000052 | 1341.3 | 200 | 真实请求通过：usage 12/20，网关记账与公式一致 |
| S4-04 | pass | authenticated_tenant_request_after_rotation | — | — | — | — | 200 | 轮换并重启后 /health 报告新 key_id，旧租户 Key 仍可认证访问 /v1/models |
| S4R-01 | pass | redis_connect_preflight_and_namespace_check | — | — | — | — | — | 真实 Redis PING 成功；全局限流键开始前不存在 |
| S4R-02 | pass | two_replicas_share_redis_rate_limit_real_cross_process_429 | — | 0/0 | 0.000000 | — | 429 | 两个隔离进程真实共享 Redis 限流：前 2 请求跨进程放行（均到上游失败前层），A 第 3、B 第 4 请求均被真实 429 全局限流 |
| S4R-03 | pass | tenant_quota_state_consistent_between_replicas | — | — | — | — | 200 | 租户配额在两个副本读取一致（limit=29, used=29）；来源 real_model_growth |
| S4R-04 | pass | tenant_quota_enforced_from_second_replica | — | 0/0 | 0.000000 | 266.5 | 429 | 配额耗尽状态由副本 A 写入/增长，副本 B 的真实请求被 429 quota_exceeded 拦截 |
| S4R-05 | pass | quota_token_growth_via_real_model_call | deepseek-chat | 13/16 | 0.000045 | 1363.0 | 200 | 真实模型调用使共享 DB 配额按 tokens 增长，两个副本读数一致（29） |

### 场景 5 · 真实模型端到端安全与旁路回归

| ID | 判定 | 检查项 | 模型 | 输入/输出 tokens | 金额 | 延迟 ms | HTTP | 证据摘要 |
|---|---|---|---|---|---|---|---|---|
| S5-01 | pass | classified_secret_non_stream_and_stream_403_deny_with_low_level_real_model_control | deepseek-chat | 31/25 | 0.000081 | 1361.2 | 403 | classified 模式下真实通道 max_level=public：secret 非流与 stream=true 均 403 且审计 deny（classified_denied: level=secret，可承载密级不足）；public 低密级真实模型对照 200（usage 31/25） |
| S5-02 | pass | cross_tenant_confirm_token_rejected_and_real_model_agent_dual_approval_writes_file_ticket_consumed | deepseek-chat | 437/89 | 0.000615 | 1249.2 | 200 | 租户 B 使用租户 A 的 confirm_token 被 400 invalid_confirm_token 拒绝（文件未写、工单未核销）；真模型经 /v1/agents/run 触发内置 write_text_file 待确认，两名管理员批准后 /v1/tools/confirm 真实写入文件且工单 used_at 已核销、令牌重放被拒 |
| S5-03 | pass | ten_concurrent_idempotent_real_requests_single_upstream_billing_and_token_quota_429 | deepseek-chat | 99/123 | 0.000345 | 3782.6 | 429 | 10 并发同 Idempotency-Key：仅 1 次非缓存审计/1 条非缓存计费/1 次配额扣减，其余为 409 idempotency_in_progress 或幂等重放，重放不再计费；顺序真实调用 2 次触达配额 100 后，后续真实请求 429 quota_exceeded（无新审计、配额不变） |
| S5-04 | pass | semantic_cache_different_order_id_isolation_forces_real_upstream_call | deepseek-chat | 48/24 | 0.000096 | 2296.2 | 200 | 语义缓存开启：订单 20260101001 首问真实上游 miss；同订单 A 近似改写命中语义缓存（审计 cache_hit、tokens=0）；订单 20260101002 相似问句未命中首条缓存，X-Gateway-Cache=miss 且真实调用上游（tokens 24/10） |

## blocked（未验证：前置条件缺失）

- **S3-05** `public_httpbin_302_to_loopback_not_followed`：公开 httpbin 前置条件未满足（实际 HTTP 403，error=none）；改用本地可控 302 故障注入验证（reason_code=—）

## not_verified（未验证：依赖失败或未产生真值）

- 无

## 未验证范围（计划明确排除，不计为通过）

- **真实生产流量**：没有生产用户与生产流量，本脚本不编造生产数据。
- **公网多副本集群 / Docker 实际构建 / Helm 集群安装演练**：本脚本只验证本机隔离的多个真实网关进程与真实 Redis；不执行容器构建或集群安装。
- **独立安全审计**：未进行第三方独立安全审计；L1 只覆盖本脚本列出的可观察行为。
- **模型供应商侧账单/发票与供应商计数器**：S5-03 的“同幂等键只执行一次上游”由网关审计非缓存行、/admin/billing 非缓存计数、租户 quota_used 增量与响应体一致性证明；本脚本不读取模型供应商后台账单或计数器，供应商实际扣费/发票不在 L1 验证范围内。

## 说明

- L1 只记录真实运行；blocked / not_verified 不计为通过；L0 离线测试未在本脚本内运行，也不作为验收证据。
- 网关计费公式为 prompt_tokens/1000*cost_input + completion_tokens/1000*cost_output（见 gateway/monitor/billing.py）；报告中的 cost_input / cost_output 单位为「金额/1000 tokens」，成本核对容差为 2e-6。
- 场景 1 的隔离网关显式关闭语义缓存，仅保留精确响应缓存；真实上游调用数 = 6 非流式 + 1 流式 + 缓存首问 + 幂等首调 + 配额首调 = 10。
- 302 重定向测试（S3-05/S3-06）要求重定向目标被 SSRF 校验拒绝或未被跟随，且 loopback 监听器 0 次触达；S3-05 依赖公网 httpbin，失败时按 blocked 记录真实原因。
- S3-07 的本地监听器仅用于证明 SSRF_ALLOW_HOSTS 控制面放行，不是模型，也不是 Ollama；Ollama 证据只来自 S3-08 的真实 Ollama 检测与调用。
- 场景 2 的官方 filesystem / fetch 主证据为 S2-01..S2-08、S2-14、S2-15（经真实 stdio 与网关）；S2-09/S2-10 是内置 write_text_file 的真实审批/diff 证据（已标注内置工具，不是官方 MCP 主判据）；S2-11/S2-12 使用本地受控篡改夹具 tamper_mcp.py（已标注非官方服务，仅用于描述变更被拒子项）。
- 场景 5（S5-01..S5-04）是 2026-12 新发现旁路/隔离问题的真实模型端到端回归：每个子场景使用独立隔离网关进程与独立临时 SQLite；全部记录都基于真实 HTTP 请求、真实网关子进程、真实模型通道与真实文件，S5 额外依赖真实模型凭据。
- S5-01/S5-02 在 classified 模式下显式设置 CLASSIFIED_BLOCK_EXTERNAL=False：任务书要求用公网真实模型做低密级对照与 Agent 工具调用；secret 请求被拒原因由通道 max_level=public 的密级准入给出（审计 error_message 含 classified_denied: level=secret 与“可承载密级不足”）。
- S5-02 使用内置 write_text_file（隔离租户工作区真实文件；不是官方 filesystem MCP，官方写工具审批/真实写入证据见 S2-14/S2-15）；待确认请求由真实模型经 /v1/agents/run 触发，两名独立管理员（/admin/users 创建）批准后由 /v1/tools/confirm 确认执行，工单 used_at 非空即已核销；本场景未使用 confirm_tokens 让 Agent 环二次进入，不声称验证该路径。
- S5-03 的“同一幂等键只执行一次上游”由网关审计非缓存行数=1、/admin/billing 非缓存 calls 增量=1、租户 quota_used 增量=响应 usage 之和、以及并发重放 X-Gateway-Cache=idempotent 且响应体一致共同证明；未读取模型供应商侧账单或计数器，供应商实际扣费/发票不在 L1 验证范围。
- S5-04 仅在专用网关开启语义缓存（SEMANTIC_CACHE_ENABLED=True，内置 n-gram 特征向量，未配置外部嵌入服务）；同订单号近似改写作为阳性对照（应命中语义缓存），不同订单号相似问句必须真实调用上游（审计非缓存且 tokens>0、X-Gateway-Cache=miss）。
- 所有临时 master key、管理员 Key、租户 Key、SQLite 与备份均在临时 run 目录；运行结束默认清理，报告不含这些路径或密钥。

> 脱敏复核：扫描已知密钥值 62 个；报告不包含原始 API Key、管理员 Key、租户 Key、密文、完整 URL 或 IP 地址。
