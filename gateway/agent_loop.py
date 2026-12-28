"""网关内置 Agent 执行环（v1.3 AI 原生能力）。

传统 API 网关只做「一次请求 → 一次响应」；本模块把网关升级为
「模型规划 → 工具治理执行 → 结果回填 → 最终回答」的 Agent 运行时：

1. 用户只给任务与自然语言，网关按需从工具注册表做语义推荐（可选）；
2. 模型返回 tool_calls 时，逐个走既有工具治理链路（鉴权、工具级授权、
   金额阈值/频率限制、人工确认、审计哈希链、预算与成本归集）；
3. 工具结果以 tool 消息回填，模型继续推理，直到给出最终回答或达到
   max_steps；每步的模型调用都复用 ``pipeline.handle`` 的完整治理链路；
4. 汇总多步 usage / cost / 模型与工具轨迹，返回可审计的运行结果。

安全边界：
- 工具调用不能绕过 ``handle_tool``，因此不会绕过授权/审批/审计；
- 高风险操作返回 requires_confirmation（含 confirm_token），由人工确认；
- 待确认工具不会自动执行；签名租户的逐步重签名暂不支持（明确报错）；
- max_steps 上限 8，避免模型死循环导致成本雪崩。
"""
from __future__ import annotations

import json
import time
import uuid
from types import SimpleNamespace
from typing import Any, Optional

from sqlalchemy.orm import Session
from starlette.datastructures import Headers

from gateway.config import settings
from gateway.errors import GatewayError
from gateway.models import ToolPolicy, ToolRegistry

MAX_STEPS_HARD = 8


def _sub_request(request, path: str = "/v1/agents/run"):
    """构造内部子请求：复用原请求的鉴权/会话/密级头，去掉幂等键。"""
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in ("content-length", "idempotency-key", "host")
    }
    try:
        client_host = request.client.host if request.client else ""
    except Exception:  # noqa: BLE001
        client_host = ""
    return SimpleNamespace(
        headers=Headers(headers),
        url=SimpleNamespace(path=path),
        method="POST",
        client=SimpleNamespace(host=client_host),
        state=SimpleNamespace(),
    )


def _parse_tool_names(raw) -> list[str]:
    out: list[str] = []
    for item in raw or []:
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, dict):
            if item.get("type") == "function" and isinstance(item.get("function"), dict):
                name = item["function"].get("name")
            else:
                name = item.get("name")
            if name:
                out.append(str(name))
    seen: set[str] = set()
    return [n for n in out if not (n in seen or seen.add(n))]


def _tool_actions(db: Session, tool: ToolRegistry, tenant_id: str) -> list[str]:
    rows = (
        db.query(ToolPolicy)
        .filter(ToolPolicy.tool_id == tool.id)
        .all()
    )
    tenant_rows = [p for p in rows if p.tenant_id == tenant_id]
    policy = tenant_rows[0] if tenant_rows else (rows[0] if rows else None)
    if policy is None:
        return ["query"]
    return [a.strip() for a in (policy.allowed_actions or "query").split(",") if a.strip()]


def _tool_def(tool: ToolRegistry, actions: list[str]) -> dict:
    try:
        schema = json.loads(tool.input_schema or "{}")
        if not isinstance(schema, dict):
            schema = {}
    except Exception:  # noqa: BLE001
        schema = {}
    props = dict(schema.get("properties") or {})
    if "action" not in props:
        props["action"] = {
            "type": "string",
            "description": "动作类型；可选：" + "/".join(actions) + "（省略时默认 query）",
        }
    schema = dict(schema)
    schema["type"] = "object"
    schema["properties"] = props
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": schema,
        },
    }


def _sum_usage(total: dict, data: dict) -> None:
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return
    total["input_tokens"] += int(usage.get("prompt_tokens") or 0)
    total["output_tokens"] += int(usage.get("completion_tokens") or 0)


async def run_agent(
    request,
    db: Session,
    raw_body: str,
    payload: dict,
) -> dict:
    """执行一次 Agent 运行；返回可审计的结构化结果。"""
    from gateway.mcp.recommend import recommend_for_payload
    from gateway.pipeline import _authenticate_request, handle, handle_tool

    if not settings.agent_loop_enabled:
        raise GatewayError("Agent 执行环未开启", 404, "agent_loop_disabled")
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise GatewayError("Agent 运行需要 messages 列表", 400, "bad_payload")

    try:
        max_steps = int(payload.get("max_steps") or settings.agent_loop_max_steps or 4)
    except (TypeError, ValueError):
        max_steps = 4
    max_steps = max(1, min(max_steps, MAX_STEPS_HARD))

    # 先做一次轻量鉴权，确定租户/应用/Agent 与可用工具范围
    tenant, app, agent = _authenticate_request(db, request.headers)
    if app is not None and "chat" not in (app.permissions or "").split(","):
        raise GatewayError("应用无权调用 Agent 执行环（缺少 chat 权限）", 403, "permission_denied")
    if tenant.signature_required or settings.signature_required:
        raise GatewayError(
            "签名租户暂不支持多步 Agent 执行环（签名与逐步请求体不匹配），请直接使用 /v1/chat/completions",
            400, "signature_loop_unsupported",
        )

    enabled_tools = (
        db.query(ToolRegistry).filter(
            ToolRegistry.enabled.is_(True), ToolRegistry.is_demo.is_(False)
        ).all()
    )
    by_name = {t.name: t for t in enabled_tools}
    allowed_names: Optional[set[str]] = None
    if agent is not None and getattr(agent, "bound_tools", ""):
        try:
            bound = json.loads(agent.bound_tools or "[]")
            if isinstance(bound, list) and bound:
                allowed_names = {str(x) for x in bound}
        except Exception:  # noqa: BLE001
            pass

    explicit_tool_names = _parse_tool_names(payload.get("tools"))
    auto_tools = payload.get("auto_tools", True) is not False
    selected_names: list[str]
    recommendation: list[dict] = []
    if explicit_tool_names:
        selected_names = [n for n in explicit_tool_names if n in by_name]
        if allowed_names is not None:
            selected_names = [n for n in selected_names if n in allowed_names]
    elif auto_tools and settings.tool_recommend_enabled:
        rec_allowed = allowed_names if allowed_names is not None else None
        recommendation = recommend_for_payload(
            db, payload, limit=int(payload.get("tool_limit") or 5), allowed=rec_allowed
        )
        # 仅在相关性明显时自动装载：至少 0.08，且不低于最高分的 55%，
        # 避免弱相关工具（如「创建订单」）干扰模型选择。
        top_score = recommendation[0]["score"] if recommendation else 0.0
        cutoff = max(0.08, top_score * 0.55)
        selected_names = [r["name"] for r in recommendation if r["score"] >= cutoff][:5]
    else:
        selected_names = []

    tool_defs: list[dict] = []
    selected_tools: list[ToolRegistry] = []
    for name in selected_names:
        tool = by_name.get(name)
        if tool is None:
            continue
        actions = _tool_actions(db, tool, tenant.id)
        tool_defs.append(_tool_def(tool, actions))
        selected_tools.append(tool)

    base_payload: dict[str, Any] = {
        k: v for k, v in payload.items()
        if k not in (
            "messages", "tools", "max_steps", "auto_tools", "tool_limit",
            "confirm_tokens", "tool_choice",
        )
    }
    base_payload.setdefault("model", "auto")
    confirm_tokens = payload.get("confirm_tokens") if isinstance(payload.get("confirm_tokens"), dict) else {}

    fake_req = _sub_request(request)
    loop_messages = [dict(m) if isinstance(m, dict) else m for m in messages]
    steps: list[dict] = []
    usage_total = {"input_tokens": 0, "output_tokens": 0}
    cost_total = 0.0
    last_request_id = ""
    started = time.perf_counter()

    for step in range(1, max_steps + 1):
        chat_payload = dict(base_payload)
        chat_payload["messages"] = loop_messages
        if tool_defs:
            chat_payload["tools"] = tool_defs
            chat_payload["tool_choice"] = "auto"
        raw = json.dumps(chat_payload, ensure_ascii=False)
        fake_req.state = SimpleNamespace()
        data = await handle(fake_req, db, raw, chat_payload, "chat")
        meta = getattr(fake_req.state, "gw_meta", {}) or {}
        last_request_id = meta.get("request_id") or last_request_id or uuid.uuid4().hex
        _sum_usage(usage_total, data)
        step_cost = float(meta.get("cost") or 0.0)
        cost_total += step_cost
        choices = data.get("choices") or []
        choice = choices[0] if choices else {}
        msg = choice.get("message") or {}
        steps.append({
            "step": step,
            "type": "model",
            "provider": meta.get("provider"),
            "model": meta.get("model") or data.get("model"),
            "cache": meta.get("cache"),
            "tokens_input": int((data.get("usage") or {}).get("prompt_tokens") or 0),
            "tokens_output": int((data.get("usage") or {}).get("completion_tokens") or 0),
            "cost": round(step_cost, 6),
        })

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            final_text = msg.get("content") or ""
            return {
                "id": "run_" + uuid.uuid4().hex[:24],
                "object": "agent.run",
                "status": "completed",
                "output_text": final_text,
                "final_message": {"role": "assistant", "content": final_text},
                "steps": steps,
                "tools_selected": [t.name for t in selected_tools],
                "tool_recommendation": recommendation,
                "usage": {
                    "input_tokens": usage_total["input_tokens"],
                    "output_tokens": usage_total["output_tokens"],
                    "total_tokens": usage_total["input_tokens"] + usage_total["output_tokens"],
                },
                "cost": round(cost_total, 6),
                "request_id": last_request_id,
                "latency_ms": round((time.perf_counter() - started) * 1000, 2),
            }

        loop_messages.append({
            "role": "assistant",
            "content": msg.get("content"),
            "tool_calls": tool_calls,
        })

        for tc in tool_calls:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") or {}
            name = str(fn.get("name") or "")
            args: Any = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:  # noqa: BLE001
                    args = {"_raw": args}
            if not isinstance(args, dict):
                args = {"value": args}
            action = str(args.pop("action", None) or "query")
            tool_payload = {"tool": name, "action": action, "params": args}
            confirm_token = confirm_tokens.get(name)
            if isinstance(confirm_token, dict):
                token = str(confirm_token.get("token") or "")
                if confirm_token.get("approval_id"):
                    tool_payload["approval_id"] = confirm_token["approval_id"]
            else:
                token = str(confirm_token or "")
            if token:
                tool_payload["confirm_token"] = token
            try:
                tool_result = await handle_tool(
                    fake_req, db,
                    json.dumps(tool_payload, ensure_ascii=False), tool_payload,
                    auto_confirm=bool(token),
                )
            except GatewayError as exc:
                if exc.code in (
                    "unauthorized", "permission_denied", "quota_exceeded",
                    "agent_budget_exceeded", "rate_limited",
                ):
                    raise
                tool_result = {
                    "status": "error", "error": exc.message, "code": exc.code,
                }
            if isinstance(tool_result, dict) and tool_result.get("status") == "human_confirmation_required":
                steps.append({
                    "step": step, "type": "tool", "tool": name,
                    "action": action, "status": "human_confirmation_required",
                    "server": (by_name.get(name).server if by_name.get(name) else None),
                })
                pending = dict(tool_result)
                # 让调用方可在人工确认后携带这些信息重新进入 Agent 环
                pending["params"] = args
                pending["tool_call_id"] = str(tc.get("id") or "")
                pending["tools_selected"] = [t.name for t in selected_tools]
                pending["resume_messages"] = json.loads(json.dumps(loop_messages, ensure_ascii=False))
                return {
                    "id": "run_" + uuid.uuid4().hex[:24],
                    "object": "agent.run",
                    "status": "requires_confirmation",
                    "output_text": "",
                    "steps": steps,
                    "tools_selected": [t.name for t in selected_tools],
                    "tool_recommendation": recommendation,
                    "pending": pending,
                    "usage": {
                        "input_tokens": usage_total["input_tokens"],
                        "output_tokens": usage_total["output_tokens"],
                        "total_tokens": usage_total["input_tokens"] + usage_total["output_tokens"],
                    },
                    "cost": round(cost_total, 6),
                    "request_id": last_request_id,
                    "latency_ms": round((time.perf_counter() - started) * 1000, 2),
                }
            payload_result = tool_result.get("result") if isinstance(tool_result, dict) and "result" in tool_result else tool_result
            content = json.dumps(payload_result, ensure_ascii=False, default=str)
            if len(content) > 12000:
                content = content[:12000] + "\n…(truncated)"
            loop_messages.append({
                "role": "tool",
                "tool_call_id": str(tc.get("id") or ""),
                "content": content,
            })
            steps.append({
                "step": step, "type": "tool", "tool": name, "action": action,
                "status": "ok",
                "server": (by_name.get(name).server if by_name.get(name) else None),
                "result_status": (tool_result or {}).get("status") if isinstance(tool_result, dict) else "ok",
                "monitor_level": (tool_result or {}).get("monitor_level") if isinstance(tool_result, dict) else None,
            })

    # 达到步数上限：返回最后一条 assistant 文本与轨迹，避免无限循环
    last_content = ""
    for item in reversed(loop_messages):
        if isinstance(item, dict) and item.get("role") == "assistant" and item.get("content"):
            last_content = str(item.get("content"))
            break
    return {
        "id": "run_" + uuid.uuid4().hex[:24],
        "object": "agent.run",
        "status": "max_steps",
        "output_text": last_content,
        "steps": steps,
        "tools_selected": [t.name for t in selected_tools],
        "tool_recommendation": recommendation,
        "usage": {
            "input_tokens": usage_total["input_tokens"],
            "output_tokens": usage_total["output_tokens"],
            "total_tokens": usage_total["input_tokens"] + usage_total["output_tokens"],
        },
        "cost": round(cost_total, 6),
        "request_id": last_request_id,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        "message": "已达到 max_steps 上限；可提高 max_steps 或检查工具是否返回错误。",
    }
