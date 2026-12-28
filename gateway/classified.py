"""涉密控制服务：模式开关、密级准入判定与资源盘点。

设计要点：
- 开关落库（system_settings），后台可随时切换，重启仍生效；env 只做首次默认。
- 开启后默认"禁外联"：只允许内网/本地上游通道，防止数据被发到公网模型。
- 请求可用请求头 `X-Data-Class` 或载荷字段 `data_level` 声明数据密级，
  未声明时按 `classified_default_level`（默认 internal）处理，fail-closed。
- 资源（通道/工具）各有 `max_level`，低于声明密级即拒绝，并写审计。
"""
from __future__ import annotations

from typing import Iterable, Optional

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.errors import GatewayError
from gateway.models import AgentRegistry, ModelChannel, SystemSetting, ToolRegistry
from gateway.security import classification as cls

MODE_KEY = "classified_mode"
LEVEL_KEY = "classified_default_level"
EPOCH_KEY = "classified_cache_epoch"

# 便捷透出：调用方（pipeline / admin）只需 import gateway.classified
LEVELS = cls.LEVELS


def label(level: str | None) -> str:
    return cls.label(level)


def level_options() -> list[dict]:
    return cls.level_options()


def _get(db: Session, key: str) -> Optional[str]:
    row = db.get(SystemSetting, key)
    return row.value if row else None


def _set(db: Session, key: str, value: str) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        db.add(SystemSetting(key=key, value=value))
    else:
        row.value = value
    db.commit()


def is_enabled(db: Session) -> bool:
    raw = _get(db, MODE_KEY)
    if raw is None:
        return bool(settings.classified_mode)
    return raw == "1"


def set_enabled(db: Session, enabled: bool) -> None:
    _set(db, MODE_KEY, "1" if enabled else "0")
    bump_cache_epoch(db)


def cache_epoch(db: Session) -> str:
    """缓存命名空间代次：模式/密级变化时递增，旧缓存自然失效。"""
    return _get(db, EPOCH_KEY) or "0"


def bump_cache_epoch(db: Session) -> str:
    try:
        value = str(int(_get(db, EPOCH_KEY) or "0") + 1)
    except ValueError:
        value = "1"
    _set(db, EPOCH_KEY, value)
    try:
        from gateway.governance.semantic_cache import semantic_cache

        semantic_cache.clear()
    except Exception:  # noqa: BLE001
        pass
    return value


def default_level(db: Session) -> str:
    raw = _get(db, LEVEL_KEY)
    return cls.normalize(raw, cls.normalize(settings.classified_default_level, cls.DEFAULT_LEVEL))


def set_default_level(db: Session, level: str) -> str:
    value = cls.normalize(level, "")
    if not value:
        return default_level(db)
    _set(db, LEVEL_KEY, value)
    return value


def declared_level(request, payload: dict) -> str:
    """取本次请求的数据密级：请求头优先，其次载荷字段，最后取默认值。"""
    raw = None
    try:
        raw = request.headers.get("X-Data-Class")
    except Exception:  # noqa: BLE001 - 兼容无 headers 的调用
        raw = None
    if not raw and isinstance(payload, dict):
        raw = payload.get("data_level")
    return cls.normalize(raw, cls.DEFAULT_LEVEL)


def strip_payload_level(payload: dict) -> None:
    """密级是网关侧元数据，不能随请求发给上游模型。"""
    if isinstance(payload, dict):
        payload.pop("data_level", None)


def filter_channels(
    channels: Iterable[ModelChannel], level: str, block_external: bool = True
) -> tuple[list[ModelChannel], list[dict]]:
    """按密级与内网要求筛通道；返回 (可用通道, 被拒原因列表)。"""
    allowed: list[ModelChannel] = []
    blocked: list[dict] = []
    for ch in channels:
        if block_external and not cls.is_internal_url(getattr(ch, "base_url", "")):
            blocked.append({
                "channel": ch.name,
                "reason": "外网上游（涉密模式禁外联）",
                "base_url": getattr(ch, "base_url", ""),
            })
            continue
        max_level = cls.normalize(getattr(ch, "max_level", "public"), "public")
        if not cls.at_least(max_level, level):
            blocked.append({
                "channel": ch.name,
                "reason": f"可承载密级不足（{cls.label(max_level)} < {cls.label(level)}）",
                "base_url": getattr(ch, "base_url", ""),
            })
            continue
        allowed.append(ch)
    return allowed, blocked


def check_tool(tool: ToolRegistry, level: str) -> tuple[bool, str]:
    """校验工具是否被授权处理该密级的数据。"""
    max_level = cls.normalize(getattr(tool, "max_level", "public"), "public")
    if cls.at_least(max_level, level):
        return True, ""
    return False, (
        f"工具 {tool.name} 的可处理密级为 {cls.label(max_level)}，"
        f"低于本次数据的 {cls.label(level)}"
    )


def resolve_agent(db: Session, headers, payload: dict) -> AgentRegistry | None:
    """识别调用方智能体（可选）：X-Agent-Id（或载荷 agent_id）+ 可选 X-Agent-Key。"""
    from gateway.security.crypto import decrypt_token

    agent_id = None
    try:
        agent_id = headers.get("X-Agent-Id") if headers is not None else None
    except Exception:  # noqa: BLE001
        agent_id = None
    if not agent_id and isinstance(payload, dict):
        agent_id = payload.get("agent_id")
    if not agent_id:
        # 只带 X-Agent-Key 时，用凭证反查智能体（涉密准入也认这种身份）
        try:
            agent_key = headers.get("X-Agent-Key") if headers is not None else None
        except Exception:  # noqa: BLE001
            agent_key = None
        if agent_key:
            from gateway.security.auth import authenticate_agent

            _tenant, _agent = authenticate_agent(db, agent_key)
            if _agent is not None:
                return _agent
        return None
    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == str(agent_id)).first()
    if agent is None:
        raise GatewayError(f"智能体未注册：{agent_id}", 401, "unknown_agent")
    key = None
    try:
        key = headers.get("X-Agent-Key") if headers is not None else None
    except Exception:  # noqa: BLE001
        key = None
    if key:
        stored = decrypt_token(agent.auth_credential or "")
        if stored != key:
            raise GatewayError("智能体凭证无效", 401, "bad_agent_key")
    return agent


def check_agent(agent: AgentRegistry, level: str) -> tuple[bool, str]:
    clearance = cls.normalize(getattr(agent, "clearance", "internal"), "internal")
    if cls.at_least(clearance, level):
        return True, ""
    return False, (
        f"智能体 {agent.name} 的授权密级为 {cls.label(clearance)}，"
        f"低于本次数据的 {cls.label(level)}"
    )


def cache_allowed(level: str) -> bool:
    """高密级数据不落缓存，避免缓存成为密级串道。"""
    return not cls.at_least(cls.normalize(settings.classified_cache_floor, "secret"), level)


def summary(db: Session) -> dict:
    """后台「涉密控制」页所需的全量视图。"""
    channels = db.query(ModelChannel).all()
    tools = db.query(ToolRegistry).all()
    mode = is_enabled(db)
    channel_rows = [
        {
            "id": c.id,
            "name": c.name,
            "provider": c.provider,
            "base_url": c.base_url,
            "max_level": cls.normalize(c.max_level, "public"),
            "internal": cls.is_internal_url(c.base_url),
            "usable": cls.is_internal_url(c.base_url) or not settings.classified_block_external,
        }
        for c in channels
    ]
    tool_rows = [
        {
            "id": t.id,
            "name": t.name,
            "risk_level": t.risk_level,
            "max_level": cls.normalize(t.max_level, "public"),
        }
        for t in tools
    ]
    agent_rows = [
        {
            "agent_id": a.agent_id,
            "name": a.name,
            "status": a.status,
            "clearance": cls.normalize(a.clearance, "internal"),
        }
        for a in db.query(AgentRegistry).all()
    ]
    internal_channels = [c for c in channel_rows if c["internal"]]
    warnings: list[str] = []
    if mode and not internal_channels:
        warnings.append("涉密模式已开启，但没有内网模型通道：对话请求会被拒绝（403）。")
    if mode:
        for c in channel_rows:
            if not c["internal"]:
                warnings.append(f"通道「{c['name']}」是外网地址，涉密模式下不会被选中。")
    for a in agent_rows:
        if a["clearance"] == "public":
            warnings.append(f"智能体「{a['name']}」授权密级为公开，涉密数据调用会被拒绝。")
    return {
        "enabled": mode,
        "default_level": default_level(db),
        "block_external": bool(settings.classified_block_external),
        "cache_floor": cls.normalize(settings.classified_cache_floor, "secret"),
        "levels": cls.level_options(),
        "channels": channel_rows,
        "tools": tool_rows,
        "agents": agent_rows,
        "warnings": warnings,
    }
