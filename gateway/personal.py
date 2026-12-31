"""v1.4 个人 MCP Harness API：真实工作区状态、工具与 MCP 连接信息。

这个模块只返回数据库里的真实状态：
- 只暴露「非演示」的已启用工具；
- 只把配置了真实 API Key 的模型通道标为 ready；
- MCP 连接测试由前端直接向 /mcp 发 JSON-RPC（initialize/tools/list），
  不做 fake success，不生成模拟统计。
"""
from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from gateway.timeutil import utcnow
from gateway.database import get_db
from gateway.errors import GatewayError
from gateway.models import AuditLog, ModelChannel, ToolPolicy, ToolRegistry

personal_router = APIRouter(prefix="/v1", tags=["personal-workspace"])


def _policy_for(db: Session, tool: ToolRegistry, tenant_id: str) -> Optional[ToolPolicy]:
    """生效策略：本租户专属优先，其次全局默认（tenant_id=None）；不得取其它租户策略。"""
    if tenant_id:
        row = (
            db.query(ToolPolicy)
            .filter(
                ToolPolicy.tool_id == tool.id,
                ToolPolicy.tenant_id == tenant_id,
                ToolPolicy.enabled.is_(True),
            )
            .first()
        )
        if row is not None:
            return row
    return (
        db.query(ToolPolicy)
        .filter(
            ToolPolicy.tool_id == tool.id,
            ToolPolicy.tenant_id.is_(None),
            ToolPolicy.enabled.is_(True),
        )
        .first()
    )


def _allowed_actions(db: Session, tool: ToolRegistry, tenant_id: str) -> list[str]:
    policy = _policy_for(db, tool, tenant_id)
    if policy is None:
        return ["query"]
    return [a.strip() for a in (policy.allowed_actions or "query").split(",") if a.strip()]


def _tool_view(db: Session, tool: ToolRegistry, tenant_id: str) -> dict:
    try:
        schema = json.loads(tool.input_schema or "{}")
        if not isinstance(schema, dict):
            schema = {}
    except Exception:  # noqa: BLE001
        schema = {}
    return {
        "name": tool.name,
        "description": tool.description or "",
        "risk_level": tool.risk_level or "low",
        "server": tool.server or "local",
        "cost_per_call": float(tool.cost_per_call or 0.0),
        "actions": _allowed_actions(db, tool, tenant_id),
        "input_schema": schema,
        "needs_confirmation": (tool.risk_level or "").lower() == "high"
        or bool(_policy_for(db, tool, tenant_id) and _policy_for(db, tool, tenant_id).amount_threshold)
        or bool(_policy_for(db, tool, tenant_id) and getattr(_policy_for(db, tool, tenant_id), "require_confirmation", False)),
        "enabled": bool(tool.enabled),
    }


def _channel_state(channel: ModelChannel) -> tuple[str, str]:
    """返回 (state, reason)；state=ready|unconfigured|demo。"""
    from gateway.security.crypto import decrypt_token

    if bool(getattr(channel, "is_demo", False)):
        return "demo", "演示/模拟通道（真实工作台不展示）"
    try:
        key = decrypt_token(channel.api_key or "") or ""
    except Exception:  # noqa: BLE001
        key = ""
    key = key.strip()
    if not key or "REPLACE_WITH_REAL_KEY" in key or key.lower().startswith(("your-", "sk-your")):
        return "unconfigured", "未填写真实 API Key"
    return "ready", ""


def _channel_view(channel: ModelChannel) -> dict:
    state, reason = _channel_state(channel)
    return {
        "id": channel.id,
        "name": channel.name,
        "provider": channel.provider,
        "model": channel.model,
        "capabilities": channel.capabilities,
        "aliases": [a.strip() for a in (channel.aliases or "").split(",") if a.strip()],
        "cost_input": float(channel.cost_input or 0.0),
        "cost_output": float(channel.cost_output or 0.0),
        "is_demo": state == "demo",
        "ready": state == "ready",
        "state": state,
        "reason": reason,
    }


def _to_int(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _classified_active(db: Session) -> bool:
    from gateway.config import settings

    try:
        from gateway import classified

        return bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        return bool(settings.classified_mode)


@personal_router.get("/workspace")
def get_workspace(request: Request, db: Session = Depends(get_db)):
    """当前 Key 对应的个人工作台真实状态。"""
    from gateway import __version__
    from gateway.config import settings
    from gateway.mcp.server import PROTOCOL_VERSION, SERVER_INFO, SERVER_INSTRUCTIONS
    from gateway.pipeline import _authenticate_request
    from gateway.profiles import active_profile_code, profile_payload

    tenant, app, agent = _authenticate_request(db, request.headers)

    all_tools = db.query(ToolRegistry).all()
    demo_tools_count = sum(1 for t in all_tools if getattr(t, "is_demo", False) and t.enabled)
    real_tools = [t for t in all_tools if t.enabled and not getattr(t, "is_demo", False)]

    bound: Optional[set[str]] = None
    if agent is not None and getattr(agent, "bound_tools", ""):
        try:
            raw_bound = json.loads(agent.bound_tools or "[]")
            if isinstance(raw_bound, list) and raw_bound:
                bound = {str(x) for x in raw_bound}
        except Exception:  # noqa: BLE001
            pass
    if bound is not None:
        real_tools = [t for t in real_tools if t.name in bound]
    tools = [_tool_view(db, t, tenant.id) for t in real_tools]

    channels = (
        db.query(ModelChannel)
        .filter(ModelChannel.enabled.is_(True))
        .order_by(ModelChannel.name.asc())
        .all()
    )
    models = [_channel_view(c) for c in channels]
    demo_channels_count = sum(1 for m in models if m["state"] == "demo")
    ready_models = [m for m in models if m["ready"]]
    seen_models: set[str] = set()
    model_options: list[dict] = []
    for m in ready_models:
        if m["model"] in seen_models:
            continue
        seen_models.add(m["model"])
        model_options.append({
            "value": m["model"],
            "label": f"{m['name']} · {m['model']}",
            "provider": m["provider"],
        })

    # 真实 7 日用量（来自 AuditLog，不造假数据）
    cutoff = utcnow() - timedelta(days=7)
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.tenant_id == tenant.id, AuditLog.created_at >= cutoff)
        .all()
    )
    usage = {
        "window_days": 7,
        "requests": len(logs),
        "tokens_input": sum(_to_int(r.tokens_input) for r in logs),
        "tokens_output": sum(_to_int(r.tokens_output) for r in logs),
        "cost": round(sum(float(r.cost or 0) for r in logs), 6),
        "tool_calls": sum(1 for r in logs if r.tool_name),
        "cache_hits": sum(1 for r in logs if r.is_cache_hit),
        "agent_runs": sum(1 for r in logs if r.path == "/v1/agents/run"),
    }

    warnings: list[str] = []
    if not model_options:
        warnings.append(
            "当前没有可用的真实模型通道：已隐藏占位/演示通道。请到管理后台 → 模型通道填写真实 API Key，"
            "然后点『刷新状态』；系统不会用模拟响应冒充真实回答。"
        )
    if demo_channels_count:
        warnings.append(f"已隐藏 {demo_channels_count} 个演示/模拟模型通道（不会用于真实工作台）。")
    if demo_tools_count:
        warnings.append(f"已隐藏 {demo_tools_count} 个演示/示例工具；工作台只展示真实工具。")
    if not tools:
        warnings.append(
            "当前账号没有可见的真实工具。请检查智能体绑定工具，或接入真实 MCP Server / 启用真实内置工具。"
        )

    base = str(request.base_url).rstrip("/")
    bridge_path = Path(__file__).resolve().parent / "mcp_bridge.py"
    scope = "智能体" if agent is not None else "租户"
    profile_code = active_profile_code(db)
    pp = profile_payload(profile_code, db)
    return {
        "version": __version__,
        "gateway_url": base,
        "identity": {
            "kind": "agent" if agent is not None else "tenant",
            "tenant": tenant.name,
            "app": app.name if app is not None else None,
            "agent": agent.name if agent is not None else None,
            "display": f"{scope} · {agent.name if agent is not None else tenant.name}",
        },
        "profile": {
            "code": profile_code,
            "name": pp["name"],
            "icon": pp["icon"],
            "tagline": pp["tagline"],
        },
        "privacy": {
            # 都是后端真实配置，不是逐请求外发证明；逐请求明细见请求 trace（未记录则留空）
            "desensitize_enabled": bool(settings.desensitize_enabled),
            "prompt_inject_enabled": bool(settings.prompt_inject_enabled),
            "cache_enabled": bool(settings.cache_enabled),
            "semantic_cache_enabled": bool(settings.semantic_cache_enabled),
            "classified_mode": bool(_classified_active(db)),
            "otel_genai_enabled": bool(settings.otel_genai_enabled),
        },
        "mcp": {
            "url": base + "/mcp",
            "transport": "streamable-http (POST JSON-RPC 2.0)",
            "protocol": PROTOCOL_VERSION,
            "server_info": SERVER_INFO,
            "instructions": SERVER_INSTRUCTIONS,
            "auth": "Authorization: Bearer <你的网关 Key>",
            "bridge": {
                "available": bridge_path.exists(),
                "python": Path(sys.executable).name,
                "script": bridge_path.name,
            },
        },
        "models": models,
        "model_options": model_options,
        "tools": tools,
        "ready": {
            "model": bool(model_options),
            "tools": bool(tools),
            "mcp": True,
        },
        "warnings": warnings,
        "hidden": {
            "demo_channels": demo_channels_count,
            "demo_tools": demo_tools_count,
        },
        "usage": usage,
    }


@personal_router.get("/tools")
def list_visible_tools(request: Request, db: Session = Depends(get_db)):
    """给个人工作台/程序调用的真实工具列表（隐藏 is_demo 工具）。"""
    from gateway.pipeline import _authenticate_request

    tenant, app, agent = _authenticate_request(db, request.headers)
    rows = (
        db.query(ToolRegistry)
        .filter(ToolRegistry.enabled.is_(True), ToolRegistry.is_demo.is_(False))
        .order_by(ToolRegistry.name.asc())
        .all()
    )
    bound: Optional[set[str]] = None
    if agent is not None and getattr(agent, "bound_tools", ""):
        try:
            raw_bound = json.loads(agent.bound_tools or "[]")
            if isinstance(raw_bound, list) and raw_bound:
                bound = {str(x) for x in raw_bound}
        except Exception:  # noqa: BLE001
            pass
    if bound is not None:
        rows = [t for t in rows if t.name in bound]
    return {"tools": [_tool_view(db, t, tenant.id) for t in rows]}


@personal_router.get("/requests/{request_id}/trace")
def get_request_trace(request_id: str, request: Request, db: Session = Depends(get_db)):
    """当前身份可查看的真实请求处理记录（来自 AuditLog，绝不补造阶段）。

    说明：一条请求若经过多步 Agent 环，每一步模型调用都有自己的 request_id；
    本接口按传入 request_id 原样返回已有审计事件。前端展示的 Agent steps 来自
    `/v1/agents/run` 的响应；跨步聚合 trace 属后续工作。
    """
    from gateway.pipeline import _authenticate_request

    tenant, app, agent = _authenticate_request(db, request.headers)
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.request_id == request_id, AuditLog.tenant_id == tenant.id)
        .order_by(AuditLog.created_at.asc())
        .all()
    )
    if not rows:
        raise GatewayError("未找到该请求的真实审计记录", 404, "trace_not_found")
    events = []
    for r in rows:
        decision_event = None
        if r.decision_event:
            try:
                decision_event = json.loads(r.decision_event)
            except Exception:  # noqa: BLE001
                decision_event = None
        events.append({
            "time": r.created_at.isoformat() if r.created_at else None,
            "path": r.path,
            "method": r.method,
            "status_code": r.status_code,
            "latency_ms": r.latency_ms,
            "provider": r.provider,
            "model": r.model,
            "channel_id": r.channel_id,
            "tokens_input": r.tokens_input,
            "tokens_output": r.tokens_output,
            "cost": r.cost,
            "cache_hit": bool(r.is_cache_hit),
            "tool": r.tool_name,
            "action": r.tool_action,
            "decision": r.decision,
            "chain_hash": r.chain_hash,
            "request_id": r.request_id,
            "error": (r.error_message or "")[:400],
            "decision_event": decision_event,
        })
    return {
        "request_id": request_id,
        "tenant": tenant.name,
        "events": events,
        "count": len(events),
        "note": "来自真实 AuditLog；未记录字段不表示未发生，仅表示未落审计。",
    }
