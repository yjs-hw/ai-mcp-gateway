"""首次启动初始化：创建默认租户、真实模型通道槽位与真实内置工具。

v1.4 起默认不再注入 query_stock / create_order / search_docs 等模拟工具：
内置工具都执行真实动作（四则运算、系统时间、公开 RSS 新闻、本地工作区文件）。
旧库中已存在的演示工具由 database._lightweight_migrations 标记 is_demo=1，
个人工作台与 /mcp tools/list 默认隐藏；管理员仍可在控制台查看。
"""
import json
import uuid

from sqlalchemy.orm import Session

from gateway.database import SessionLocal
from gateway.models import App, ModelChannel, Tenant, ToolPolicy, ToolRegistry
from gateway.security.crypto import decrypt_token, encrypt_token, token_hash


def _seed_tools(db: Session) -> None:
    """首次建库时写入真实内置工具与默认策略。"""
    if db.query(ToolRegistry).count() > 0:
        return
    for spec in DEFAULT_TOOL_SPECS:
        tool = ToolRegistry(
            name=spec["name"],
            server="local",
            description=spec["description"],
            risk_level=spec["risk_level"],
            default_action=str(spec["policy"].get("allowed_actions", "query")).split(",")[0].strip(),
            cost_per_call=spec.get("cost_per_call", 0.0),
            is_demo=False,
            input_schema=json.dumps(spec["schema"], ensure_ascii=False),
        )
        db.add(tool)
        db.flush()
        policy = dict(spec["policy"])
        policy.setdefault("param_rules", json.dumps({}, ensure_ascii=False))
        db.add(ToolPolicy(tool_id=tool.id, tenant_id=None, **policy))


def seed_default() -> None:
    db: Session = SessionLocal()
    try:
        if db.query(Tenant).count() == 0:
            default_api_key = "demo-" + uuid.uuid4().hex[:24]
            tenant = Tenant(
                name="默认租户",
                api_key=encrypt_token(default_api_key),
                api_key_hash=token_hash(default_api_key),
                secret=encrypt_token(uuid.uuid4().hex),
                rate_limit=600,
            )
            db.add(tenant)
            db.flush()
            default_app_key = "app-" + uuid.uuid4().hex[:20]
            db.add_all([
                App(
                    tenant_id=tenant.id,
                    name="默认应用",
                    app_key=encrypt_token(default_app_key),
                    app_key_hash=token_hash(default_app_key),
                    rate_limit=120,
                ),
                # AI Copilot 内部身份：极简权限与严格预算约束，复用轻量模型 Key
                App(
                    tenant_id=tenant.id,
                    name="System_Copilot",
                    app_key=encrypt_token("app-copilot-internal"),
                    app_key_hash=token_hash("app-copilot-internal"),
                    permissions="chat",
                    rate_limit=30,
                ),
            ])
        _seed_tools(db)

        # 真实模型通道槽位（api_key 为占位，需在管理后台填入真实密钥后启用）
        if db.query(ModelChannel).count() == 0:
            samples = [
                ModelChannel(
                    name="DeepSeek对话",
                    provider="deepseek",
                    model="deepseek-chat",
                    capabilities="chat",
                    base_url="https://api.deepseek.com",
                    api_key="REPLACE_WITH_REAL_KEY",
                    is_demo=True,
                    enabled=False,
                    weight=10,
                    cost_input=0.001,
                    cost_output=0.002,
                    precision_score=86.0,
                    latency_ms=1200.0,
                ),
                ModelChannel(
                    name="通义千问",
                    provider="qwen",
                    model="qwen-plus",
                    capabilities="chat",
                    base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
                    api_key="REPLACE_WITH_REAL_KEY",
                    is_demo=True,
                    enabled=False,
                    weight=8,
                    cost_input=0.0008,
                    cost_output=0.002,
                    precision_score=85.0,
                    latency_ms=1100.0,
                ),
                ModelChannel(
                    name="文心一言",
                    provider="ernie",
                    model="ernie-4.0-8k",
                    capabilities="chat",
                    base_url="https://qianfan.baidubce.com/v2",
                    api_key="REPLACE_WITH_REAL_KEY",
                    is_demo=True,
                    enabled=False,
                    weight=6,
                    cost_input=0.012,
                    cost_output=0.012,
                    precision_score=88.0,
                    latency_ms=1500.0,
                ),
            ]
            db.add_all(samples)

        # 历史库/并发种子兜底：任何仍为占位 Key 的通道都不得参与真实路由。
        for ch in db.query(ModelChannel).all():
            try:
                raw_key = str(decrypt_token(ch.api_key or "") or "")
            except Exception:  # noqa: BLE001
                continue
            if "REPLACE_WITH_REAL_KEY" in raw_key.upper():
                ch.enabled = False
                ch.is_demo = True

        # v1.4：不再自动创建「演示 Agent」。真实个人工作台不需要演示数据；
        # 旧库里的历史演示 Agent 保留，管理员可在「智能体」页自行删除/停用。
        db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 真实内置工具（v1.4）
# ---------------------------------------------------------------------------
DEFAULT_TOOL_SPECS: list[dict] = [
    {
        "name": "calculator",
        "description": "四则运算计算器（真实计算，不是模拟）",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "required": ["expression"],
            "properties": {"expression": {"type": "string", "description": "例如 (123+456)*2"}},
        },
        "policy": {"allowed_actions": "calc", "rate_limit": 120},
    },
    {
        "name": "current_time",
        "description": "读取本机当前日期、时间与时区",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {"type": "object", "properties": {}},
        "policy": {"allowed_actions": "now", "rate_limit": 120},
    },
    {
        "name": "search_news",
        "description": "通过公开 RSS 实时检索新闻（中新网、人民网），按关键词过滤",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "properties": {
                "keyword": {"type": "string", "description": "关键词；留空则返回最新新闻"},
                "limit": {"type": "integer", "description": "最多返回条数，默认 20，最大 50"},
            },
        },
        "policy": {"allowed_actions": "search", "rate_limit": 30},
    },
    {
        "name": "list_files",
        "description": "列出个人工作区（workspace/）中的真实文件与目录",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "相对工作区的路径，默认 ."}},
        },
        "policy": {"allowed_actions": "list", "rate_limit": 120},
    },
    {
        "name": "read_text_file",
        "description": "读取个人工作区内文本文件的真实内容",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "相对工作区的文件路径"},
                "max_chars": {"type": "integer", "description": "最多返回字符数，默认 20000"},
            },
        },
        "policy": {"allowed_actions": "read", "rate_limit": 120},
    },
    {
        "name": "write_text_file",
        "description": "在个人工作区内写入或追加文本文件（会修改真实文件，仅限工作区）",
        "risk_level": "medium",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "required": ["path", "content"],
            "properties": {
                "path": {"type": "string", "description": "相对工作区的文件路径"},
                "content": {"type": "string", "description": "要写入的文本内容"},
                "append": {"type": "boolean", "description": "true=追加，false/省略=覆盖"},
            },
        },
        "policy": {"allowed_actions": "write,append", "rate_limit": 30, "require_confirmation": True},
    },
    {
        "name": "search_files",
        "description": "在个人工作区文本文件中搜索关键词，返回真实命中行",
        "risk_level": "low",
        "cost_per_call": 0.0,
        "schema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string", "description": "要搜索的文本"},
                "path": {"type": "string", "description": "限定目录，默认整个工作区"},
                "limit": {"type": "integer", "description": "最多返回命中数，默认 20"},
            },
        },
        "policy": {"allowed_actions": "search", "rate_limit": 60},
    },
]


def ensure_default_tools_in_session(db: Session) -> list[str]:
    """在调用方会话中补齐缺失的真实内置工具（含策略与默认动作）。"""
    added: list[str] = []
    for spec in DEFAULT_TOOL_SPECS:
        exists = (
            db.query(ToolRegistry)
            .filter(ToolRegistry.name == spec["name"])
            .first()
        )
        if exists is not None:
            continue
        tool = ToolRegistry(
            name=spec["name"], server="local",
            description=spec["description"], risk_level=spec["risk_level"],
            default_action=str(spec["policy"].get("allowed_actions", "query")).split(",")[0].strip(),
            cost_per_call=spec.get("cost_per_call", 0.0),
            is_demo=False,
            input_schema=json.dumps(spec["schema"], ensure_ascii=False),
        )
        db.add(tool)
        db.flush()
        policy = dict(spec["policy"])
        policy.setdefault("param_rules", json.dumps({}, ensure_ascii=False))
        db.add(ToolPolicy(tool_id=tool.id, tenant_id=None, **policy))
        added.append(spec["name"])
    return added


def ensure_default_tools() -> list[str]:
    """启动自愈：补齐缺失的真实内置工具（含策略），已有同名工具一律不动。"""
    db: Session = SessionLocal()
    try:
        added = ensure_default_tools_in_session(db)
        db.commit()
        return added
    finally:
        db.close()
