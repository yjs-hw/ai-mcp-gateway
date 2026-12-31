# AI MCP Gateway 真数据测试计划（v1.0）

> 本文件由仓库外的 `真数据测试计划.txt` 正式收入 `docs/`，保留 0.1.0-alpha 时期的原始验收口径与基线。
> 当前版本（0.3.x-alpha）的实际 L0/L1 结果、已修复项与仍未验证项见 `docs/quality_baseline.md` 第九节；
> 真实模型、官方 MCP、密钥轮换、PostgreSQL/Redis、Ollama 等最新证据见 `docs/live_verify_report.md`。

日期：2026-12-28
适用仓库：https://github.com/yjs-hw/ai-mcp-gateway
适用版本：0.1.0-alpha（main 分支，CI 5 job 全绿）
核心原则：验收只看真实运行，不看模拟；离线测试只做回归，不当证据。

## 一、目标
把“测试全部通过”改成“README 声称的每项能力，都有一次真实运行记录可查”。
每条判据必须是真值：真实拒绝 / 真实放行 / 真实 token 数 / 真实金额 /
真实文件变更。做不到真实验证的，写进“未验证”，不写成通过。

## 二、现状（改造前基线，2026-12-28 本地实跑）
总测试：200 passed
总覆盖率：72.01%
覆盖率分布问题（这是“牵强”的根因）：
  gateway/security/keyctl.py                 0%（51 行未执行）
  gateway/mcp/handles.py                     0%（53 行未执行）
  gateway/mcp_bridge.py                      0%（71 行未执行）
  gateway/governance/semantic_inject.py      0%（34 行未执行）
  gateway/security/ssrf.py                  17%
  gateway/security/signature.py             38%
  gateway/router.py                         43%
  gateway/mcp/client.py                     48%
  gateway/security/db_crypt.py              50%
  gateway/security/prompt_inject.py         52%
结论：总覆盖率高是因为大模块拉平均；被宣称的关键安全能力几乎未被执行。

## 三、两层结构（严禁混用）
L0 离线回归层（保留现有 200 条测试，CI 必须绿）
  作用：防退步。
  定位：不作为验收证据，不写进论文“实测结果”。
  CI：Python 3.10 / 3.11 / 3.12 / 3.13 四矩阵 + ruff + bandit +
      pip-audit + 覆盖率 + smoke + 发布门禁。

L1 真实验收层（新建 scripts/live_verify.py）
  作用：产出验收数据。
  要求：全部走真实外部环境（真实模型、真实 MCP 服务、真实 DNS 与网络、
        真实密钥文件与数据库），不 mock、不 monkeypatch、不伪造响应。
  产出：docs/live_verify_report.json + docs/live_verify_report.md
        每条记录带时间戳、模型名、token 数、延迟、金额、commit。

## 四、四类真实验收场景

【场景 1】真实模型通道
配置：管理后台/管理 API 建一条真实模型通道（如 DeepSeek 或 OpenAI 兼容端点），
      使用自己的真实 API Key（只放 .env，不进仓库）。
步骤：
  1. 发送 8~10 条真实短请求（含一次流式请求）。
  2. 另发两条相同问题，验证响应缓存命中。
  3. 用同一 Idempotency-Key 重放一次，验证不重复计费。
  4. 把配额临时调到极小值，验证真实触发配额拦截。
采集真值：
  - 输入 / 输出 token 数（来自供应商返回的 usage 字段）
  - 网关记账金额（应等于 usage × 单价，需逐条核对一致）
  - 端到端延迟、首字节延迟（真实计时）
  - 流式 chunk 数、末包 usage
  - 第二次同问的耗时（缓存命中收益）
断言规则：
  - 只断言协议事实（token、金额、状态码、审计记录），
    不断言模型回答文案（文案不是数据）。

【场景 2】真实 MCP 服务与工具治理
使用官方参考服务，不写假 server：
  - stdio：npx @modelcontextprotocol/server-filesystem
  - stdio：uvx mcp-server-fetch
步骤：
  1. 通过 stdio 桥真实握手，tools/list 取真实工具描述。
  2. 让真实模型自行决定调用工具（例：“读 workspace 里 README 前 50 行”）。
  3. 观察：策略判定 -> 高风险挂起 -> 人工批准 -> 真实执行 -> 真实 diff 输出。
  4. 指纹校验：改工具描述一个字符后重连，必须被拒绝。
采集真值：工具描述原文、挂起记录、审批记录、真实文件内容/diff、拒绝原因。

【场景 3】真实 DNS 与网络（SSRF 防护）
不再 monkeypatch DNS，全部走真实网络栈：
  1. localtest.me / 127.0.0.1.nip.io —— 真实 DNS 解析到回环，验证被拒。
  2. 直连 169.254.169.254、10.0.0.1 —— 验证在建立连接前被拦。
  3. 真实 302：httpbin.org/redirect-to?url=http://127.0.0.1:8080
     —— 外网公开地址重定向到内网，验证跳转后被拒。
  4. 白名单分支：本机跑真实 Ollama，把 127.0.0.1 加进 SSRF_ALLOW_HOSTS，
     确认真能调通（真实放行）。
采集真值：解析结果、拦截阶段（解析前/连接前/跳转后）、放行是否成功。

【场景 4】真实密钥轮换、真实数据库、真多副本
  1. 用真实 master_key.txt + 真实 SQLite 文件（不用内存库）。
  2. 通过管理接口存入一条真实模型 Key，调通道确认真能用。
  3. 执行 rotate --apply，再次调通道仍能用（旧密文确已被新密钥重加密），
     确认 master_key_history.txt 追加记录。
  4. 多副本：本机启动两个网关进程，共用同一个真实 Redis 实例，
     验证限流与租户配额在两个进程间共享（不再是“多副本未验证”）。
采集真值：轮换前后密文/解密结果、历史文件内容、两个进程的配额计数。

## 五、故障注入的说明（不算假数据）
429 / 超时 / 半截断流在外网不可控，允许本机起真实 HTTP 服务返回 429，
这是真 HTTP、真 socket、真重试逻辑，只是工况可控。
论文与文档中必须写明“故障注入”，不得写成“模拟”或“模拟环境”。

## 六、采集与留证
脚本：scripts/live_verify.py
  - 从环境变量读 MODEL_API_KEY、MODEL_BASE_URL（只读环境变量）
  - 按固定清单依次执行场景 1~4
  - 输出 docs/live_verify_report.json 与 docs/live_verify_report.md
报告字段（JSON 每条）：
  timestamp / scenario / model / prompt_tokens / completion_tokens /
  latency_ms / amount / http_status / verdict / commit / gateway_version
安全要求：报告中不出现任何 Key、Token、完整卡号、内部地址。

## 七、执行顺序与时间表
D1  配真实模型通道，跑 8~10 条短请求，采 token / 延迟 / 计费
    产出：第一批真值表
D2  接官方 MCP 服务（filesystem + fetch），跑真实工具调用 + 审批 + 文件 diff
    产出：真实工具链证据
D3  SSRF 真实网络验证（localtest.me、302、169.254、白名单 Ollama）
    产出：拦截 / 放行真值
D4  真实密钥轮换 + 真实库重加密 + 双进程共 Redis 配额共享
    产出：轮换与多副本真值
D5  汇总报告、更新 docs/quality_baseline.md、填写论文测试章节
    产出：报告 + 文档

## 八、验收标准（全部为真值判据）
1. 四类场景各至少一次真实运行记录，报告带时间戳与 commit。
2. 每条判据是“真实拒绝 / 真实放行 / 真实金额 / 真实 token 对得上”，
   不是“函数返回 True”。
3. README 每条能力至少能指向一条真实验收记录；做不到的进“未验证”。
4. 离线 200 条测试继续跑并全绿，但文档中明确属于 L0 回归，不计入实测结论。
5. 覆盖率仍保留按模块门槛（security ≥ 85%、mcp ≥ 80%、总 ≥ 75%），
   作为 L0 回归的质量下限。

## 九、明确写进“未验证”的部分
- 真实生产流量（无生产用户，不编造）
- 公网多副本集群 / Docker 实际构建 / Helm 集群安装演练
- 独立安全审计
以上不写成通过，只写“未验证”，并说明原因。

## 十、成本与风险
成本：真实模型 8~10 条短请求 + 若干工具调用，预计人民币几元以内。
风险：
  - 外网服务波动（httpbin、npm 拉包）-> 重试一次，失败记录原因
  - 真实 Key 泄露风险 -> 只从 .env 读，报告脱敏，.gitignore 已覆盖
  - 轮换操作破坏本地库 -> 操作前备份 .db 与 master_key.txt

十一、一句话总结
离线测试保证不退化，真实运行才叫数据。
本计划完成后，测试章节的表格由“测试项 / 手段 / 判据 / 结果”四列组成，
其中结果列全部填入真实运行得到的数值。
