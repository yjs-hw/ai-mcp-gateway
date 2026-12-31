"""ORM 数据模型：租户、应用、模型通道、审计日志、账单记录。"""
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from gateway.database import Base


def _uuid() -> str:
    return uuid.uuid4().hex


class Tenant(Base):
    """租户：网关资源隔离与计费的顶层主体。"""

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    # api_key 以 AES-GCM 密文落库（v2 信封格式）；api_key_hash 为不可逆查找索引
    api_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    api_key_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    secret: Mapped[str] = mapped_column(String(512), default=_uuid)
    quota_limit: Mapped[int] = mapped_column(Integer, default=1_000_000)  # token 配额
    quota_used: Mapped[int] = mapped_column(Integer, default=0)
    rate_limit: Mapped[int] = mapped_column(Integer, default=600)  # 请求/分钟
    signature_required: Mapped[bool] = mapped_column(Boolean, default=False)
    desensitize_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    apps: Mapped[list["App"]] = relationship(
        back_populates="tenant", cascade="all, delete-orphan"
    )


class App(Base):
    """应用：租户下的业务接入单元，可独立限流与授权。"""

    __tablename__ = "apps"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    name: Mapped[str] = mapped_column(String(64))
    app_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    app_key_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    permissions: Mapped[str] = mapped_column(String(255), default="chat,embeddings,images,tools")
    rate_limit: Mapped[int] = mapped_column(Integer, default=120)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    tenant: Mapped[Tenant] = relationship(back_populates="apps")


class ModelChannel(Base):
    """模型通道：一个具体厂商 + 模型的可调用上游实例。"""

    __tablename__ = "model_channels"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64))
    provider: Mapped[str] = mapped_column(String(32), index=True)  # deepseek/qwen/ernie/openai
    model: Mapped[str] = mapped_column(String(64), index=True)
    # 模型别名（逗号分隔）：让业务侧继续用 gpt-4o / claude-3-5-sonnet 等习惯名，
    # 网关映射到实际通道模型；也是 /v1/models 能力发现的一部分。
    aliases: Mapped[str] = mapped_column(String(255), default="")
    capabilities: Mapped[str] = mapped_column(String(128), default="chat")
    base_url: Mapped[str] = mapped_column(String(255))
    api_key: Mapped[str] = mapped_column(String(512))
    weight: Mapped[int] = mapped_column(Integer, default=1)

    # 计费单价（元 / 1K tokens）
    cost_input: Mapped[float] = mapped_column(Float, default=0.0)
    cost_output: Mapped[float] = mapped_column(Float, default=0.0)

    # 精度评分（0-100，用于最优精度调度）
    precision_score: Mapped[float] = mapped_column(Float, default=80.0)

    # 运行时观测（由健康检测更新）
    latency_ms: Mapped[float] = mapped_column(Float, default=1000.0)
    error_rate: Mapped[float] = mapped_column(Float, default=0.0)
    success_count: Mapped[int] = mapped_column(Integer, default=0)
    fail_count: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)

    # 语义缓存命中率观测（0-1，由语义缓存模块更新，参与五维调度打分）
    cache_hit_rate: Mapped[float] = mapped_column(Float, default=0.0)

    # 涉密控制：该通道最多可承载的数据密级（public/internal/secret/confidential）
    max_level: Mapped[str] = mapped_column(String(16), default="public")
    # v1.4：演示/模拟通道标记。真实工作台与 MCP 列表默认隐藏，避免把模拟响应当真实数据。
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)

    # 智能健康探测：后台/手动探针最近一次结果（被动 EMA 观测之外的主动信号）
    last_probe_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    last_probe_ok: Mapped[bool] = mapped_column(Boolean, nullable=True)

    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class ToolRegistry(Base):
    """工具注册表：登记 Agent 可调用的工具及其元信息。"""

    __tablename__ = "tool_registry"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    server: Mapped[str] = mapped_column(String(128), default="local")  # 所属 MCP Server
    # 官方 MCP 工具描述可能超过 255 字符（fetch 约 307、filesystem read_text_file 约 736），
    # 必须完整保存原文才能既展示完整工具说明又让 def_hash 基线稳定。
    description: Mapped[str] = mapped_column(Text, default="")
    input_schema: Mapped[str] = mapped_column(Text, default="{}")  # JSON：参数 Schema
    risk_level: Mapped[str] = mapped_column(String(8), default="low")  # low/medium/high
    # /mcp tools/call 未显式传 action 时使用的默认动作（内置工具由种子/策略写入）
    default_action: Mapped[str] = mapped_column(String(32), default="")
    cost_per_call: Mapped[float] = mapped_column(Float, default=0.0)  # 元/次
    # 涉密控制：该工具最多可处理的数据密级（public/internal/secret/confidential）
    max_level: Mapped[str] = mapped_column(String(16), default="public")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    # 描述钉死（desc_pinning）：注册时对 (name,description,input_schema) 做 SHA-256 基线，
    # 调用前复核；基线被改动即阻断转发，防 Deadbugz 调用计数门控投毒。
    def_hash: Mapped[str] = mapped_column(String(64), nullable=True)
    # 外部 MCP 工具的远端原名：多副本/重启恢复路由时不能靠猜本地名反推
    remote_name: Mapped[str] = mapped_column(String(128), nullable=True)
    # 是否返回 task handle（异步工具）：True 时调用方拿到 taskId，按任务生命周期计费/治理
    returns_task_handle: Mapped[bool] = mapped_column(Boolean, default=False)
    # v1.4：演示/示例工具标记（query_stock/create_order 等本地桩）。个人工作台默认隐藏。
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    policies: Mapped[list["ToolPolicy"]] = relationship(
        back_populates="tool", cascade="all, delete-orphan"
    )


class ToolPolicy(Base):
    """工具级授权策略：对工具、动作、参数范围、金额阈值、频率进行约束。"""

    __tablename__ = "tool_policies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tool_id: Mapped[str] = mapped_column(ForeignKey("tool_registry.id"), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), nullable=True)  # None=全局默认
    allowed_actions: Mapped[str] = mapped_column(String(255), default="query")
    param_rules: Mapped[str] = mapped_column(Text, default="{}")  # JSON：字段范围约束
    amount_threshold: Mapped[float] = mapped_column(Float, default=0.0)  # 超限需人工确认
    # v1.5：即使无金额参数，写/删除/发送类工具也可由策略强制人工确认（如 write_text_file）
    require_confirmation: Mapped[bool] = mapped_column(Boolean, default=False)
    rate_limit: Mapped[int] = mapped_column(Integer, default=60)  # 次/分钟
    # 动态授权模板：basic=基础研发基本放行 / standard=标准业务(写操作限额人工确认)
    # fintech=极高安全(只读+fail-closed+指纹阈值收紧为1)
    policy_profile: Mapped[str] = mapped_column(String(16), default="basic")
    # 三层授权：硬底线(系统内置不可覆盖) + 模板基线(policy_profile) + 自定义覆盖(custom_rules)
    # custom_rules: JSON 数组，单条 {rule_id, tool_name, action, field, op, value, effect, priority, created_by, version}
    custom_rules: Mapped[str] = mapped_column(Text, default="[]")
    # tighten_only=自定义只能收紧；allow_relax_with_confirm=放宽需管理员二次确认
    strictness_mode: Mapped[str] = mapped_column(String(32), default="tighten_only")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    tool: Mapped[ToolRegistry] = relationship(back_populates="policies")


class AuditLog(Base):
    """全量调用审计日志。"""

    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    request_id: Mapped[str] = mapped_column(String(32), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), index=True, nullable=True)
    app_id: Mapped[str] = mapped_column(String(32), nullable=True)
    channel_id: Mapped[str] = mapped_column(String(32), nullable=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=True)
    model: Mapped[str] = mapped_column(String(64), nullable=True)

    path: Mapped[str] = mapped_column(String(128))
    method: Mapped[str] = mapped_column(String(8))
    client_ip: Mapped[str] = mapped_column(String(64), nullable=True)
    status_code: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)

    tokens_input: Mapped[int] = mapped_column(Integer, default=0)
    tokens_output: Mapped[int] = mapped_column(Integer, default=0)
    cost: Mapped[float] = mapped_column(Float, default=0.0)

    operator: Mapped[str] = mapped_column(String(64), default="")  # 操作人（登录账号/密钥身份）
    is_cache_hit: Mapped[bool] = mapped_column(Boolean, default=False)
    ttft_ms: Mapped[float] = mapped_column(Float, nullable=True)  # 流式首字延迟
    error_message: Mapped[str] = mapped_column(Text, nullable=True)

    # 工具调用相关（工具调用审计）
    # 与 tool_registry.name 对齐：外部 MCP 工具名可达 128 字符，旧库 64 会导致 PostgreSQL 审计写入失败
    tool_name: Mapped[str] = mapped_column(String(128), nullable=True)
    tool_action: Mapped[str] = mapped_column(String(32), nullable=True)
    decision: Mapped[str] = mapped_column(String(16), nullable=True)  # allow/deny/human_confirm

    # 双向策略执行链审计（决策事件与防篡改哈希链，不存原始敏感内容）
    decision_event: Mapped[str] = mapped_column(Text, nullable=True)
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=True)

    # 任务生命周期关联（A2A Task 扩展）：把单次工具调用挂到上层任务上
    task_id: Mapped[str] = mapped_column(String(64), nullable=True, index=True)
    parent_task_id: Mapped[str] = mapped_column(String(64), nullable=True)
    result_type: Mapped[str] = mapped_column(String(16), nullable=True)  # complete | input_required

    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class AdminUser(Base):
    """自定义管理员账号：master 可在后台添加多个，不同人用不同 Key 登录。"""

    __tablename__ = "admin_users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    admin_key: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    admin_key_hash: Mapped[str] = mapped_column(String(64), default="", index=True)
    role: Mapped[str] = mapped_column(String(16), default="admin")  # owner / admin / auditor / tenant_admin
    tenant_id: Mapped[str] = mapped_column(String(32), nullable=True, index=True)  # 租户管理员绑定租户
    # 企业级登录：可选密码（scrypt）。设置了密码即可用账号密码登录，否则仍用 Key。
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    totp_secret: Mapped[str] = mapped_column(String(64), default="")
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_login_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AgentRegistry(Base):
    """Agent 注册表：接入网关的业务 Agent 元信息、心跳与预算。"""

    __tablename__ = "agent_registry"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    agent_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # 业务 id
    name: Mapped[str] = mapped_column(String(128))
    capabilities: Mapped[str] = mapped_column(Text, default="[]")  # JSON 数组字符串
    callback_url: Mapped[str] = mapped_column(String(255), default="")
    auth_credential: Mapped[str] = mapped_column(String(512), default="")  # encrypt_token 加密存
    auth_hash: Mapped[str] = mapped_column(String(64), default="", index=True)  # 不可逆查找索引
    heartbeat_interval: Mapped[int] = mapped_column(Integer, default=60)  # 秒
    budget_limit: Mapped[float] = mapped_column(Float, default=0.0)  # 元
    budget_used: Mapped[float] = mapped_column(Float, default=0.0)  # 元
    risk_level: Mapped[str] = mapped_column(String(8), default="low")  # low/medium/high
    # 涉密控制：该智能体获准处理的最高数据密级
    clearance: Mapped[str] = mapped_column(String(16), default="internal")
    tenant_id: Mapped[str] = mapped_column(String(32), ForeignKey("tenants.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="offline")  # online/offline/paused
    last_heartbeat_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    today_calls: Mapped[int] = mapped_column(Integer, default=0)
    # 绑定的已有工具名（JSON 数组字符串）
    bound_tools: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class PolicySnapshot(Base):
    """Copilot 策略变更回滚快照：apply 前把受影响 ToolPolicy 旧值整体落库。"""

    __tablename__ = "policy_snapshots"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    rollback_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    instruction: Mapped[str] = mapped_column(Text, default="")
    # JSON：[{tool_id, tool_name, old:{policy_profile,allowed_actions,amount_threshold,rate_limit}}]
    snapshot: Mapped[str] = mapped_column(Text, default="[]")
    action: Mapped[str] = mapped_column(String(16), default="apply")  # apply/rollback
    applied_tools: Mapped[str] = mapped_column(Text, default="[]")  # JSON 数组
    operator: Mapped[str] = mapped_column(String(64), default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class ProfileSnapshot(Base):
    """六模式切换/回滚快照：记录前后运行时默认值、操作人、来源变更。

    只覆盖模式会改的运行时默认值；不保存/不修改 ToolPolicy、租户自定义规则
    与模型通道。回滚本身也会追加一条快照，因此可以再次回滚。
    """

    __tablename__ = "profile_snapshots"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    rollback_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    action: Mapped[str] = mapped_column(String(16), default="apply")  # apply / rollback
    from_profile: Mapped[str] = mapped_column(String(32), default="")
    to_profile: Mapped[str] = mapped_column(String(32), default="")
    before_settings: Mapped[str] = mapped_column(Text, default="{}")
    after_settings: Mapped[str] = mapped_column(Text, default="{}")
    classified_before: Mapped[bool] = mapped_column(Boolean, nullable=True)
    classified_after: Mapped[bool] = mapped_column(Boolean, nullable=True)
    source_rollback_id: Mapped[str] = mapped_column(String(64), default="")
    operator: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class TaskRecord(Base):
    """A2A 任务：从单次工具调用治理上移到任务生命周期治理。"""

    __tablename__ = "task_records"

    task_id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(32), nullable=True)
    app_id: Mapped[str] = mapped_column(String(64), nullable=True)
    target_agent_id: Mapped[str] = mapped_column(String(64))  # 被分派的 AgentRegistry.agent_id
    created_by: Mapped[str] = mapped_column(String(64), nullable=True)
    skill: Mapped[str] = mapped_column(String(128))  # 按能力/绑定工具名选择 Agent
    title: Mapped[str] = mapped_column(String(255), default="")
    state: Mapped[str] = mapped_column(String(16), default="submitted", index=True)
    parent_task_id: Mapped[str] = mapped_column(String(32), nullable=True, index=True)
    # complete=任务已完成；input_required=等待外部补输入；其他为空
    result_type: Mapped[str] = mapped_column(String(16), nullable=True)
    wait_reason: Mapped[str] = mapped_column(String(255), nullable=True)  # 中断原因
    inflight: Mapped[int] = mapped_column(Integer, default=0)  # 该任务尚未终结的子调用数
    result_summary: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)


class TaskEvent(Base):
    """任务状态迁移事件流水（审计 timeline）。"""

    __tablename__ = "task_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    task_id: Mapped[str] = mapped_column(String(32), index=True)
    from_state: Mapped[str] = mapped_column(String(16))
    to_state: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text, nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class SystemSetting(Base):
    """系统级运行时开关（键值对，落库持久化）。

    用于"涉密模式"这类需要管理员在后台切换、且重启后仍生效的全局配置，
    与 .env 的只读配置区分开（env 仅作为首次默认值）。
    """

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class AuditChainEntry(Base):
    """审计哈希链落库：每个请求的每个决策事件一行，供事后校验。"""

    __tablename__ = "audit_chain_entries"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)
    stage: Mapped[str] = mapped_column(String(16), default="")
    payload_hash: Mapped[str] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    link_hash: Mapped[str] = mapped_column(String(64))
    mac: Mapped[str] = mapped_column(String(64), default="")  # HMAC 防伪造
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class ApprovalTicket(Base):
    """高危操作双人复核工单：需两名不同管理员批准后才可放行。"""

    __tablename__ = "approval_tickets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    # 与 tool_registry.name 对齐：避免长外部 MCP 工具名在 PostgreSQL 上无法创建复核工单
    tool_name: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(32), default="")
    # 工单归属租户：确认时必须与当前调用租户一致，防止跨租户借用复核工单
    tenant_id: Mapped[str] = mapped_column(String(32), default="", index=True)
    params_hash: Mapped[str] = mapped_column(String(64), default="")
    request_id: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending/approved/rejected
    required: Mapped[int] = mapped_column(Integer, default=2)
    approvals: Mapped[str] = mapped_column(Text, default="[]")  # JSON: [{approver, key_hash, at}]
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    decided_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    used_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)  # 一次性消费时间


class UserSession(Base):
    """后台登录会话：Cookie 里只放随机 token，库里存哈希。"""

    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[str] = mapped_column(String(32), default="")
    name: Mapped[str] = mapped_column(String(64), default="")
    role: Mapped[str] = mapped_column(String(16), default="admin")
    client_ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)

class McpServer(Base):
    """外部 MCP Server 注册表：网关作为客户端挂载其工具。"""

    __tablename__ = "mcp_servers"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    # http=远程 Streamable HTTP MCP；stdio=本机子进程（command/args/env/cwd）
    transport: Mapped[str] = mapped_column(String(16), default="http")
    url: Mapped[str] = mapped_column(String(255), default="")
    auth_token: Mapped[str] = mapped_column(String(512), default="")
    command: Mapped[str] = mapped_column(String(512), default="")
    args_json: Mapped[str] = mapped_column(Text, default="[]")
    # env 可能包含第三方服务密钥：非空时以 encrypt_token 密文落库
    env_json: Mapped[str] = mapped_column(Text, default="")
    cwd: Mapped[str] = mapped_column(String(512), default="")
    prefix: Mapped[str] = mapped_column(String(32), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    tools_json: Mapped[str] = mapped_column(Text, default="[]")
    last_sync_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Feedback(Base):
    """用户对一次请求的反馈：用于“反馈 → 路由自学习”闭环（v1.3）。"""

    __tablename__ = "feedbacks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    tenant_id: Mapped[str] = mapped_column(String(32), nullable=True, index=True)
    channel_id: Mapped[str] = mapped_column(String(32), nullable=True, index=True)
    rating: Mapped[int] = mapped_column(Integer, default=0)
    comment: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
