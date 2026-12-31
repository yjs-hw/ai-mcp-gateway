"""MCP Server 侧：把网关的工具以标准 MCP（JSON-RPC 2.0）暴露给客户端。

支持：
- initialize            能力协商（tools）
- tools/list            列出已注册且启用的工具
- tools/call            走网关既有治理链路（鉴权/策略/预算/审计/密级）
- notifications/*       直接 202

传输：HTTP POST + application/json（Streamable HTTP 的 JSON 模式）。
"""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from gateway import __version__
from gateway.errors import GatewayError
from gateway.db_offload import run_db
from gateway.models import Tenant, ToolRegistry

PROTOCOL_VERSION = "2025-06-18"
# 新增 2026-07-28（无状态会话）协议版本；客户端显式请求时按该版本协商返回。
STATELESS_PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_PROTOCOL_VERSIONS = {
    "2024-11-05", "2025-03-26", "2025-06-18", STATELESS_PROTOCOL_VERSION,
}
SERVER_INFO = {"name": "ai-gateway", "version": __version__}
SERVER_INSTRUCTIONS = (
    "AI Gateway MCP endpoint. All tools are governed by tenant auth, "
    "tool-level policy, budget, audit hash-chain and human confirmation. "
    "High-risk calls may return isError=true with a confirm_token; resend the "
    "same request with confirm_token after operator approval."
)


def _ok(rid: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _err(rid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _tool_schema(tool: ToolRegistry) -> dict:
    try:
        schema = json.loads(tool.input_schema or "{}")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
    except Exception:  # noqa: BLE001
        schema = {"type": "object", "properties": {}}
    schema.setdefault("type", "object")
    props = schema.get("properties")
    props = dict(props) if isinstance(props, dict) else {}
    # 网关扩展字段：标准 MCP 客户端无需理解 action，也可按工具默认动作调用。
    props.setdefault("action", {
        "type": "string",
        "description": "网关扩展（可选）：工具动作；省略时使用该工具默认动作。",
    })
    props.setdefault("confirm_token", {
        "type": "string",
        "description": "网关扩展（可选）：高风险操作确认令牌；随 arguments 或 params 传回。",
    })
    schema["properties"] = props
    risk = (tool.risk_level or "low").lower()
    # MCP 2025-06-18 工具注解：让客户端在调用前就能区分只读/破坏性操作
    annotations = {
        "title": tool.name,
        "readOnlyHint": risk == "low",
        "destructiveHint": risk == "high",
        "idempotentHint": risk == "low",
        "openWorldHint": (tool.server or "local") not in ("local", ""),
    }
    item = {
        "name": tool.name,
        "description": tool.description or "",
        "inputSchema": schema,
        "annotations": annotations,
    }
    try:
        output_schema = json.loads(getattr(tool, "output_schema", "") or "{}")
        if isinstance(output_schema, dict) and output_schema:
            item["outputSchema"] = output_schema
    except Exception:  # noqa: BLE001
        pass
    return item


def _api_key_of(request: Request) -> str:
    """兼容 X-API-Key / X-Agent-Key 与 Authorization: Bearer。"""
    key = request.headers.get("X-API-Key", "") or request.headers.get("X-Agent-Key", "")
    if key:
        return key
    auth = request.headers.get("Authorization", "") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _agent_bound_tools(agent) -> Optional[set[str]]:
    """Agent 显式绑定的工具白名单；None 表示非 Agent 身份或未声明绑定（向后兼容）。"""
    if agent is None:
        return None
    try:
        raw = json.loads(getattr(agent, "bound_tools", "") or "[]")
    except Exception:  # noqa: BLE001
        return set()
    if not isinstance(raw, list) or not raw:
        return None
    return {str(x) for x in raw}


async def _authenticate_mcp(request: Request, db: Session):
    """租户 Key、智能体凭证或 OAuth 短期 JWT 均可访问 /mcp。

    返回 (tenant, app, claims, agent)。claims 非空表示 JWT 授权，需要按 scope 校验；
    agent 非空表示智能体凭证，需要额外执行 bound_tools 工具范围约束。
    """
    from gateway.security.auth import authenticate, authenticate_agent

    key = _api_key_of(request)
    # OAuth 短期 JWT：三段式（HS256 JWT 只在本网关签发）
    if key and key.count(".") == 2:
        from gateway.security import oauth

        try:
            claims = await oauth.verify_access_token(key)
        except oauth.OAuthError as exc:
            raise GatewayError(exc.message, exc.status, exc.code) from exc
        tenant = await run_db(db, db.get, Tenant, str(claims.get("sub") or ""))
        if tenant is None or not tenant.enabled:
            raise GatewayError("令牌对应租户不存在或已停用", 401, "invalid_token")
        return tenant, None, claims, None
    try:
        tenant, app = await run_db(
            db, authenticate, db, key, request.headers.get("X-App-Key")
        )
        return tenant, app, None, None
    except GatewayError:
        tenant, agent = await run_db(db, authenticate_agent, db, key)
        if tenant is not None and agent is not None:
            return tenant, None, None, agent
        raise


def _scope_ok(claims: Optional[dict], required: str) -> bool:
    if not claims:
        return True  # API Key / Agent 凭证拥有完整租户权限
    scopes = set(str(claims.get("scope") or "").split())
    return required in scopes


async def handle_mcp(request: Request, db: Session) -> Optional[dict]:
    """返回 JSON-RPC 响应；通知类请求返回 None（调用方回 202）。"""
    version = request.headers.get("MCP-Protocol-Version", "")
    if version and version not in SUPPORTED_PROTOCOL_VERSIONS:
        return _err(
            None, -32600,
            f"Unsupported MCP-Protocol-Version: {version}",
        )
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return _err(None, -32700, "Parse error")

    if isinstance(body, list):  # 批量请求
        out = []
        for item in body:
            resp = await _dispatch(item, request, db)
            if resp is not None:
                out.append(resp)
        return out or None  # type: ignore[return-value]

    return await _dispatch(body, request, db)


async def _dispatch(body: dict, request: Request, db: Session) -> Optional[dict]:
    if not isinstance(body, dict):
        return _err(None, -32600, "Invalid Request")
    rid = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") or {}
    if not isinstance(params, dict):
        return _err(rid, -32602, "Invalid params")

    if method in ("notifications/initialized", "initialized"):
        return None

    if method == "initialize":
        requested = str(params.get("protocolVersion") or "")
        # 协议协商：客户端请求的版本在支持列表内则原样回应，否则回服务端默认版本。
        negotiated = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return _ok(rid, {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"listChanged": False},
                "prompts": {"listChanged": False},
            },
            "serverInfo": SERVER_INFO,
            "instructions": SERVER_INSTRUCTIONS,
        })

    if method == "ping":
        return _ok(rid, {})

    # 其余方法需要租户/应用 Key、Agent 凭证或 OAuth 短期 JWT
    try:
        _tenant, _app, _claims, _agent = await _authenticate_mcp(request, db)
    except GatewayError as exc:
        return _err(rid, -32001, exc.message)

    def _allow(required: str) -> bool:
        if _claims is None:
            return True
        scopes = set(str(_claims.get("scope") or "").split())
        return required in scopes or ("mcp:tools" in scopes and required == "mcp:read")

    if method == "tools/list":
        if not _allow("mcp:read"):
            return _err(rid, -32003, "insufficient_scope: 需要 mcp:read 或 mcp:tools")
        def _list_tools():
            return (
                db.query(ToolRegistry)
                .filter(ToolRegistry.enabled.is_(True), ToolRegistry.is_demo.is_(False))
                .all()
            )

        tools = await run_db(db, _list_tools)
        bound = _agent_bound_tools(_agent)
        if bound is not None:
            tools = [t for t in tools if t.name in bound]
        return _ok(rid, {"tools": [_tool_schema(t) for t in tools]})

    if method in ("resources/list", "resources/templates/list"):
        if not _allow("mcp:read"):
            return _err(rid, -32003, "insufficient_scope: 需要 mcp:read")
        key = "resourceTemplates" if method.endswith("templates/list") else "resources"
        return _ok(rid, {key: []})

    if method == "prompts/list":
        if not _allow("mcp:read"):
            return _err(rid, -32003, "insufficient_scope: 需要 mcp:read")
        return _ok(rid, {"prompts": []})

    if method == "tools/call":
        if not _allow("mcp:tools"):
            return _err(rid, -32003, "insufficient_scope: 需要 mcp:tools")
        name = str(params.get("name") or "")
        raw_arguments = params.get("arguments")
        if raw_arguments is None:
            arguments = {}
        elif isinstance(raw_arguments, dict):
            arguments = dict(raw_arguments)
        else:
            return _err(rid, -32602, "arguments 必须是对象")
        if not name:
            return _err(rid, -32602, "Missing tool name")
        action = str(arguments.pop("action", None) or "")
        if not action:
            tool_row = await run_db(
                db,
                lambda: db.query(ToolRegistry)
                .filter(ToolRegistry.name == name, ToolRegistry.enabled.is_(True))
                .first(),
            )
            action = (
                str(getattr(tool_row, "default_action", "") or "")
                or {
                    "calculator": "calc",
                    "current_time": "now",
                    "write_text_file": "write",
                }.get(name)
                or "query"
            )
        confirm_token = params.get("confirm_token") or arguments.pop(
            "confirm_token", None
        )
        args = arguments
        try:
            from gateway.pipeline import handle_tool

            payload = {"tool": name, "action": action, "params": args}
            if confirm_token:
                payload["confirm_token"] = str(confirm_token)
            result = await handle_tool(
                request, db, json.dumps(payload, ensure_ascii=False), payload,
                auto_confirm=bool(confirm_token),
            )
        except GatewayError as exc:
            return _err(rid, -32000, exc.message)
        except Exception:  # noqa: BLE001 - 不向远端回显内部异常细节
            return _err(rid, -32603, "Internal error")
        if isinstance(result, dict) and result.get("status") == "human_confirmation_required":
            return _ok(rid, {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "isError": True,
            })
        text = json.dumps(result, ensure_ascii=False, default=str)
        out: dict = {"content": [{"type": "text", "text": text}], "isError": False}
        # MCP 2025-06-18 structural output：dict/list 结果同时给结构化内容
        if isinstance(result, dict):
            payload = result.get("result")
            if isinstance(payload, (dict, list)):
                out["structuredContent"] = payload
        return _ok(rid, out)

    return _err(rid, -32601, f"Method not found: {method}")
