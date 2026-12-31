# 2026-12-31 安全加固与真实模型验收（0.3.0-alpha）

基线：`0.2.0-alpha`（`dfac167`）。本轮合入了 2026-12-29 修复副本的第一/二批加固，并继续修补审查中尚未闭环的项；对应提交 `b69d158`。更早的缺陷编号与第一/二批状态见 [`defect_register.md`](defect_register.md)，第一/二批技术说明见 [`security_hardening_fixes.md`](security_hardening_fixes.md)。

## 一、本轮新增/补完的修复

### 1. 确认令牌、复核工单与身份

- 确认令牌载荷绑定 `tenant_id + app_id + agent_id`；`/v1/tools/confirm` 先只读校验绑定并重跑 desc_pin、参数 Schema、`authorize`（不重新签发）、涉密 `check_tool`/`check_agent`、当前 Agent 的 `bound_tools`，再按令牌中的 tool/action/params 判断双人复核，最后才用原子 `GET+DEL`（Redis Lua / 内存锁）消费令牌。
- 复核工单新增 `tenant_id`；`assert_approved` 校验工具、动作、参数哈希、租户，使用条件 `UPDATE ... WHERE used_at IS NULL` 原子核销，重复使用返回 409 `approval_consumed`。
- `classified.resolve_agent` 不再信任无凭证的 `X-Agent-Id`：仅复用已认证 Agent，或要求 `X-Agent-Key` 且 agent_id/租户匹配；缺凭证返回 `agent_key_required`。主链路 handle/stream/tool 均已传入认证结果。
- 新注册 Agent 必须绑定启用中的租户（第一/二批已加）；心跳接口要求该 Agent 的 `X-Agent-Key` 或管理员会话/Key，审计员与跨租户租户管理员被拒绝。

### 2. 管理端权限与密钥暴露

- `tenant_admin` 当前没有按租户开放的写接口，`require_admin_write` 默认拒绝其全部写操作；`/admin/config` 改为写权限依赖。
- 租户/应用列表：`auditor` 与 `tenant_admin` 只得到掩码（`_mask_secret`），仅 owner/admin 可见完整值；`tenant_admin` 只能看到本租户的租户/应用/Agent/复核工单。
- `admin_auditor_key.txt` 加入 `.gitignore`；非开发模式自动生成随机审计员 Key，启动日志不再打印明文 Key；POSIX 下密钥文件收紧为 0600，Windows 下用 `icacls` 仅保留当前用户（失败回退 chmod）。
- `/admin/users` 原本只返回掩码；`admin_key.txt`、`admin_auditor_key.txt`、`master_key.txt` 等仍由 `.gitignore` 排除。

### 3. 出站与密钥运维

- SSRF 错误文本不再拼接 `{exc}`（不泄露目标 URL/解析到的内部 IP）；模型适配器、语义缓存、HTTP MCP、管理端通道/Agent 探测、RSS 抓取均使用不自动跟随重定向的客户端；pinned transport 在 httpcore 连接池缺少 `_network_backend` 时 fail-closed 抛错而不是静默退化。
- 模型适配器 `get_adapter` 移入 try（密钥损坏不会 500 直接泄漏），200 非 JSON 响应包装为 `AdapterError`；上游 4xx 与通道故障的语义区分仍保留为已知限制。
- `keyctl rotate` 改成真 dry-run：不带 `--apply` 不生成新主密钥、不写任何密钥文件、不写库；`--apply` 先全量预检可解密性，坏密文会中止轮换且不改磁盘 Key；`rekey_database` 有错误时整批回滚并标记 `rolled_back`，`applied` 仅在无错误提交后为真。
- 签名校验改为先验 HMAC 再 `SET NX` 原子占用 nonce，未持有密钥的伪造请求不会抢先烧掉合法 nonce。

### 4. 输出策略、注入与模型缓存

- `output_policy.mask_sensitive` 在保留原有 PII/sk-/password 掩码基础上，新增 Bearer Token、AWS AKIA/ASIA、api_key/secret_key 字段（含空格分隔）、数据库连接串、PEM 私钥块（有/无 END）。
- 流式/非流式 `declared_level` 使用管理员配置的默认密级（传入 db）；流式涉密门禁、输出占位符还原/脱敏、尾部窗口由第一/二批加固接入。
- 语义缓存隔离域加入 model、system、response_format、temperature/top_p/max_tokens；数字实体（订单号/ID）不同时直接跳过候选；命中返回已解析条目，避免二次读取时过期导致 500；非法 temperature 不再抛 ValueError。
- 令牌数配额使用 SQL 原子增量更新；预算同时累计并校验 task 与 session 两个维度，Redis/内存预算键加 TTL；接口级限流桶按租户隔离，用户级桶使用认证身份（App/Agent/租户）并清理空闲桶；死循环指纹改为“与上一次指纹相同才递增”（A→B→A 重新计数）。

### 5. 调度、工具监控与外部 MCP

- SWRR 只在当前候选通道内选最大当前权重，清理已下线通道；`explain` 对轮询/加权轮询做只读模拟，不改变生产轮询状态。
- 熔断 HALF_OPEN 只放行一个在途探测，其余请求继续拒绝。
- 动态超时下限从 0.5 秒提高到 30 秒（真实模型非流式回答常需 10–60 秒）。
- HANDSHAKE：`tool_monitor` 只把**显式输出 Schema**（`output_schema`）当作响应字段基线，不再把入参 Schema 当输出 Schema（修复内置 `read_text_file`/`write_text_file` 第二次调用被误隔离）；critical 画像按租户维度隔离并带 300 秒 TTL，超时放行一次恢复探测。
- 外部 MCP 的 HTTP/stdio `tools/list` 均处理 `nextCursor`（最多 20 页、防重复游标）；空工具列表不会清空既有工具与策略（409 `mcp_empty_tool_list`）；工具新增 `remote_name` 列用于重启后正确恢复冲突回退命名，`load_routes` 不再用错本地名覆盖其他服务器路由。
- 演示/占位通道种子默认 `enabled=False, is_demo=True`，启动时把仍为 `REPLACE_WITH_REAL_KEY` 的通道禁用；真实路由排除 `is_demo` 与占位 Key；演示工具默认拒绝执行（`ALLOW_DEMO_MODE=true` 才放行）。

### 6. 前端、指标与数据库

- 管理界面移除固定默认 master/auditor Key 与演示角色入口，无 Key 时显示登录提示；`esc()` 转义单引号；`editKey`/`delUser`/`viewAgentTools` 的 onclick 不再拼接用户名或 JSON 数组（改用 id/data-* 属性 + 解析）。
- `isolation_report` 中备份/白名单/保留期改为 info 建议，Redis 缓存配置不再自动判 warn，`healthy` 只由真实 warn 决定；健康探针使用独立 `probe_metrics`，不再污染业务请求成功率；Prometheus 输出每个 metric 的 HELP/TYPE 只出现一次。
- PostgreSQL 迁移补齐 SQLite 侧已有的缺列（audit_logs、tool_registry、model_channels、agent_registry、admin_users 等），并扩宽 `tool_registry.name` 到 VARCHAR(128)、`description` 到 TEXT；迁移失败写 error 日志。
- 版本升至 `0.3.0-alpha`。

## 二、仍明确未完成或未验证

1. **真实模型以外的 L1 blocked 项**：公网 httpbin 在本网络仍返回 403；Ollama 未安装/未配置。两者在报告中保持 blocked，没有用本地监听器冒充。
2. **多副本一致性**：profiles 与 MCP 路由版本通过共享数据库同步，句柄通过 kv_store；但语义缓存进程内索引、tool_monitor、限流内存桶、熔断统计、Copilot 计划缓存仍为单进程。没有宣称全部状态已 Redis 化。
3. **HTTP MCP 完整协议**：本轮补了分页与空列表保护，但未实现完整 `initialize` + `Mcp-Session-Id` + SSE 响应流解析；当前 HTTP MCP 仍是简化 JSON-RPC POST 客户端。
4. **stdio 长连接池**：每次工具调用仍冷启动子进程；有状态 MCP 服务与高并发进程上限仍需后续实现。
5. **幂等并发与工具级幂等**：非流幂等键仍有“同时 miss 双扣费”的并发窗口；流式幂等写回、工具调用幂等键未实现；已修复的只是配额原子增量、令牌/工单原子消费。
6. **A2A 长链与任务状态机**：`governance/a2a.py`、`tasks/dispatch.py` 的挂起/恢复、`reassign_stale_tasks` 仍未接入主链路；不能作为已生效能力宣称。
7. **工具执行器未实现/上游 isError 记账**：外部 MCP 返回 `isError` 或执行器未实现的工具时，审计/计费仍可能按成功处理；演示工具已默认拒绝，但执行器错误语义未完全收口。
8. **租户管理员读范围**：写接口已默认拒绝，但部分读接口（如账单/审计导出、部分仪表盘）尚未全量按 tenant_id 过滤，不能当作完整多租户后台。
9. **供应商真实账单金额**：L1 校验的是“供应商 usage × 网关配置单价 = 网关记账金额”，没有自动读取 DeepSeek 账单；报告中的价格来源为环境配置，不是发票核对。
10. **PostgreSQL 实跑、Docker/Helm、独立安全审计、生产流量**：本机无 PG/Docker/集群，仍为未验证。
11. **开源与商业授权清理**：`license.py`、`integrity.py` 的运行期随机退出机制、`db_crypt.py` 历史兼容等尚未按审查建议移除或拆分为独立企业插件；需要产品/授权决策，本轮未改动。
12. **其他**：`tool_monitor` 对没有显式输出 Schema 的内置工具只能做体量/错误码监控，不能做字段漂移；Python 3.10–3.13 CI 以 Linux 为准，Windows 本地仅 Python 3.13 实跑；`datetime.utcnow` 警告未全量清理。

## 三、验证记录

- L0（Windows / Python 3.13.9）：**738 passed**；总覆盖率 **77.99%**（8916/11432），security **87.08%**（1732/1989），mcp（含 mcp_bridge.py）**80.83%**（1417/1753），`scripts/check_coverage.py` 三项门槛全部 PASS；Ruff 通过、Bandit 中/高危 0、离线冒烟通过。
- L1（真实 DeepSeek `deepseek-chat` 测试 Key，隔离库/临时密钥；commit `b69d158`，2026-12-31）：**43 pass / 0 fail / 2 blocked / 0 not_verified / 45 total，overall=partial**；场景 1/2/4 为 pass，场景 3 仅 httpbin 403 与 Ollama 未配置 blocked。真实模型 10 次上游调用（S1）与 Agent 自主工具调用 1 次（S2-13）、轮换前后真实调用（S4-02/03）与配额增长（S4R-05）均已记录 usage、延迟、金额与审计。
- 真实 Key 只从本机临时环境变量读取，未写入仓库、报告或日志；报告脱敏扫描对 URL/IP/密钥/密文/本地路径均为 0 命中。
