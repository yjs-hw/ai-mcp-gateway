"""全局配置：基于 pydantic-settings 从环境变量读取。"""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # 默认仅监听本机；容器/局域网部署请显式设置 GATEWAY_HOST=0.0.0.0 并启用 TLS。
    gateway_host: str = "127.0.0.1"
    gateway_port: int = 8000
    gateway_debug: bool = True
    edition: str = "both"  # both / enterprise / user：入口页展示哪些版本
    # 浏览器跨域白名单（逗号分隔；空=不开启 CORS）
    cors_allow_origins: str = ""

    database_url: str = "sqlite:///./gateway.db"
    redis_url: str = ""

    admin_master_key: str = "gw-admin-master-key"

    signature_required: bool = False
    desensitize_enabled: bool = True
    cache_enabled: bool = True
    cache_ttl: int = 300

    default_rate_limit: int = 600

    # 上游请求超时（秒）
    upstream_timeout: float = 120.0
    # 最大重试次数
    max_retries: int = 2

    # ---- MCP 工具治理 ----
    tool_governance_enabled: bool = True
    tool_confirm_ttl: int = 300  # 人工确认 token 有效期（秒）
    # 外部 stdio MCP Server 握手/调用总超时（秒）；npx/uvx 首次拉包可能较慢
    mcp_stdio_timeout: float = 60.0
    # 演示/占位工具默认禁止执行；仅显式设置 ALLOW_DEMO_MODE=true 时放行
    allow_demo_mode: bool = False
    # ---- v1.4 个人 MCP Harness：真实本地工具工作区 ----
    personal_workspace_dir: str = "workspace"       # 相对工程根目录；可设为绝对路径
    personal_workspace_max_chars: int = 40000       # 单次读取/返回的最大字符数
    personal_workspace_max_files: int = 200         # 单次列举/搜索的最大文件数

    # ---- 提示词注入检测 ----
    prompt_inject_enabled: bool = True
    semantic_inject_enabled: bool = True
    prompt_inject_policy: str = "block"  # block / mark

    # ---- 语义缓存 ----
    semantic_cache_enabled: bool = True
    semantic_cache_threshold: float = 0.70  # 余弦相似度阈值（轻量特征向量）
    semantic_cache_ttl: int = 3600
    # 可选嵌入后端（OpenAI 兼容 /embeddings 接口）：配置后语义缓存改用真实词向量，
    # 提升深度同义改写识别能力；留空则继续使用内置字符 n-gram 轻量特征。
    semantic_cache_embed_url: str = ""
    semantic_cache_embed_api_key: str = ""
    semantic_cache_embed_model: str = ""
    semantic_cache_embed_timeout: float = 2.0

    # ---- SSE 流式透传 ----
    sse_enabled: bool = True
    ttft_monitor_enabled: bool = True

    # ---- 动态自适应超时 ----
    adaptive_timeout_enabled: bool = True
    timeout_safety_factor: float = 2.5    # 动态超时 = 历史P95 * 安全冗余系数
    # 动态超时下限：真实大模型非流式回答常需 10–60 秒，过低会把正常请求误判超时
    timeout_min_ms: float = 30000.0

    # ---- Agent 会话级预算熔断 ----
    session_budget_enabled: bool = True
    session_budget_ttl: int = 86400  # 秒；会话/任务预算计数最长保留一天
    session_budget_limit: float = 0.5     # 会话累计成本阈值（元），超限熔断

    # ---- 死循环指纹检测 ----
    fingerprint_enabled: bool = True
    fingerprint_same_count: int = 3       # 会话内相同指纹连续次数阈值

    # ---- 分布式限流（Redis+Lua）----
    distributed_ratelimit_enabled: bool = True
    global_rate_limit: int = 0            # 全局限流（请求/秒），0=不启用
    dist_window_ms: int = 1000

    # ---- EMA 动态自适应调度 ----
    ema_alpha: float = 0.3                # EMA 平滑系数
    health_penalty_factor: float = 2.0    # 健康惩罚系数（错误率放大衰减）

    # ---- 自动化路由与级联升配 ----
    routing_auto_enabled: bool = True
    cascade_enabled: bool = True

    # ---- 注入规则热更新 ----
    inject_rules_store_key: str = "inject:rules:data"
    inject_rules_version_key: str = "inject:rules:version"

    # ---- 双向策略执行链（检测器-策略分离 / 输出策略 / 工具运行时监控 / 防篡改审计）----
    security_bidirectional_enabled: bool = True   # 输入侧检测器+策略引擎
    security_output_policy_enabled: bool = True   # 输出侧 Output Policy
    security_tool_monitor_enabled: bool = True    # 工具运行时异常监控
    security_audit_chain_enabled: bool = True     # 防篡改哈希链审计
    policy_injection_strict: bool = True          # 注入处置收紧为 block（False 时默认 flag 放行并审计）
    policy_secrets_action: str = "block"          # secrets 处置
    policy_pii_action: str = "redact"             # pii 处置
    policy_blocklist_action: str = "block"        # blocklist 处置

    # ---- 网关自身运行时自保护 ----
    ssrf_protection_enabled: bool = True          # 出站请求禁回环/私网/云元数据
    ssrf_allow_hosts: str = ""                    # 允许的出站主机白名单（逗号分隔，如 127.0.0.1,ollama）
    admin_auditor_key: str = "gw-admin-auditor-key"  # 审计员只读角色（仅 GET）

    # ---- 动态授权模板（方案一/二/三）----
    policy_profile_basic_max_amount: float = 0.0      # basic：基本放行，不限金额
    policy_profile_standard_max_amount: float = 500.0   # standard：写操作超 500 元人工确认
    policy_profile_fintech_fingerprint_count: int = 1 # fintech：死循环指纹阈值 1 次

    # ---- 审计哈希链外部锚定（空=不启用）----
    audit_chain_anchor_url: str = ""

    # ---- 管理员密钥文件（首次启动自动生成随机密钥；开发模式跳过）----
    admin_key_file: str = "admin_key.txt"
    admin_auditor_key_file: str = "admin_auditor_key.txt"

    # ---- 工具描述钉死（防 Deadbugz 调用计数门控投毒）----
    desc_pin_enabled: bool = True

    # ---- 涉密控制（后台可切换；env 仅作为首次默认值）----
    classified_mode: bool = False                 # 涉密模式：禁外联 + 密级准入
    classified_default_level: str = "internal"    # 未声明密级时按此级别处理
    classified_block_external: bool = True        # 涉密模式下只允许内网/本地上游
    classified_cache_floor: str = "secret"        # 达到该密级起禁用响应/语义缓存
    classified_dual_control: bool = True          # 涉密模式下任何写操作/高危工具都需双人复核
    approval_ttl_minutes: int = 120               # 复核工单有效期（每次批准自动续期）

    # ---- 审计链 HMAC 密钥（空=沿用无密钥哈希链）----
    audit_mac_key: str = ""
    # ---- 落盘加密：要求 SQLCipher，未装驱动则拒绝启动（默认关）----
    require_encrypted_db: bool = False

    # ---- 市场兼容层（v1.1）：OpenAI Responses / Anthropic Messages ----
    protocol_compat_enabled: bool = True          # 开启 /v1/responses 与 /v1/messages
    strict_model_resolution: bool = True          # 未知模型返回 404，而不是静默路由到任意通道
    quota_enforced: bool = True                   # 强制租户 token 配额（quota_limit）
    response_state_ttl: int = 3600                # previous_response_id 会话状态保留秒数
    response_state_max_messages: int = 40         # 单次会话最多保留的消息条数

    # ---- 流式治理 ----
    stream_include_usage: bool = True             # 向上游注入 stream_options.include_usage
    stream_usage_estimate: bool = True            # 上游不回传 usage 时按文本估算兜底计费
    stream_fallback_enabled: bool = True          # 首 token 前失败自动切换下一通道

    # ---- OTel GenAI ----
    otel_genai_enabled: bool = True               # 生成 GenAI 标准 span（进程内缓冲）

    # ---- v1.2 安全增强：MCP OAuth 2.0 机器令牌 ----
    oauth_enabled: bool = True
    oauth_token_ttl: int = 3600                   # 短期访问令牌有效期（秒）

    # ---- v1.2 智能成本护栏 ----
    max_cost_guard_enabled: bool = True           # 请求级 max_cost 预算护栏
    max_cost_default_output_tokens: int = 1024    # 未给 max_tokens 时用于估算的输出上限

    # ---- v1.2 主动健康探测（默认关，避免对上游产生额外调用成本）----
    health_probe_enabled: bool = False
    health_probe_interval: int = 60               # 秒
    health_probe_timeout: float = 8.0
    health_probe_prompt: str = "ping"

    # ---- v1.2 TLS（由 gateway.server 读取）----
    tls_enabled: bool = False
    tls_cert_dir: str = "certs"
    tls_cert_file: str = "gateway.crt"
    tls_key_file: str = "gateway.key"

    # ---- v1.3 AI 原生能力：Agent 执行环 / 工具推荐 / 反馈学习 ----
    target_profile: str = "smb"                   # 目标群体模式：solo/micro/smb/classified/platform/campus
    agent_loop_enabled: bool = True               # 内置 Agent 执行环（模型规划 → 工具调用 → 结果回填）
    agent_loop_max_steps: int = 4                 # 单次 Agent 运行默认最大步数（上限 8）
    tool_recommend_enabled: bool = True           # 语义工具推荐
    feedback_enabled: bool = True                 # 用户反馈 → 通道精度参数在线微调


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
