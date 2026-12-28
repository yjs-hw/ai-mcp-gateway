"""MCP 客户端侧：注册外部 MCP Server、发现工具、转发调用。

- 外部工具以 `前缀+原名` 注册进 ToolRegistry（server 字段记 `mcp:<server_id>`）
- 执行时由 executor 通过本模块的 `route_of()` 转发 JSON-RPC tools/call
- 外部工具同样受网关策略/预算/审计/密级约束（执行前已判定）
"""
from __future__ import annotations

import json
import uuid
from typing import Optional

import httpx
from sqlalchemy.orm import Session

from gateway.errors import GatewayError
from gateway.models import McpServer, ToolPolicy, ToolRegistry

# name -> (url, token, remote_name, server_id)
_ROUTES: dict[str, tuple[str, str, str, str]] = {}


def route_of(name: str) -> Optional[tuple[str, str, str, str]]:
    return _ROUTES.get(name)


def _headers(token: str) -> dict:
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


async def _rpc(url: str, token: str, payload: dict, timeout: float = 10.0) -> dict:
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        resp = await client.post(url, json=payload, headers=_headers(token))
    if resp.status_code >= 400:
        raise GatewayError(f"外部 MCP 返回 HTTP {resp.status_code}", 502, "mcp_upstream_error")
    try:
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        raise GatewayError(f"外部 MCP 响应不是 JSON：{exc}", 502, "mcp_bad_response") from exc
    if isinstance(data, list):
        data = data[0] if data else {}
    if "error" in data:
        raise GatewayError(
            f"外部 MCP 错误：{data['error'].get('message', '')}", 502, "mcp_upstream_error"
        )
    return data.get("result") or {}


async def fetch_tools(url: str, token: str = "") -> list[dict]:
    result = await _rpc(url, token, {
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
    })
    tools = result.get("tools") or []
    return [t for t in tools if isinstance(t, dict) and t.get("name")]


async def call_remote(url: str, token: str, name: str, arguments: dict) -> dict:
    result = await _rpc(url, token, {
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    })
    if isinstance(result, dict) and "structuredContent" in result:
        return result["structuredContent"]
    content = result.get("content") if isinstance(result, dict) else None
    if isinstance(content, list) and content:
        first = content[0]
        if isinstance(first, dict) and first.get("type") == "text":
            text = first.get("text", "")
            try:
                return json.loads(text)
            except Exception:  # noqa: BLE001
                return {"text": text}
    return result if isinstance(result, dict) else {"result": result}


def _drop_routes(server_id: str) -> None:
    for key in [k for k, v in _ROUTES.items() if v[3] == server_id]:
        _ROUTES.pop(key, None)


async def sync_server(db: Session, server: McpServer) -> dict:
    """拉取 tools/list，注册为本地工具（前缀命名），并刷新路由表。"""
    from gateway.security.crypto import decrypt_token

    token = decrypt_token(server.auth_token or "")
    tools = await fetch_tools(server.url, token)
    prefix = (server.prefix or "").strip()
    registered: list[str] = []

    _drop_routes(server.id)
    db.query(ToolRegistry).filter(ToolRegistry.server == f"mcp:{server.id}").delete()
    for tool in tools:
        remote_name = str(tool["name"])
        local_name = f"{prefix}{remote_name}" if prefix else remote_name
        if db.query(ToolRegistry).filter(ToolRegistry.name == local_name).first():
            local_name = f"{server.id[:6]}_{local_name}"
        schema = tool.get("inputSchema") or {"type": "object", "properties": {}}
        row = ToolRegistry(
            id=uuid.uuid4().hex,
            name=local_name,
            server=f"mcp:{server.id}",
            description=str(tool.get("description") or ""),
            input_schema=json.dumps(schema, ensure_ascii=False),
            risk_level="medium",
        )
        db.add(row)
        db.flush()
        db.add(ToolPolicy(tool_id=row.id, tenant_id=None, allowed_actions="query", rate_limit=60))
        _ROUTES[local_name] = (server.url, token, remote_name, server.id)
        registered.append(local_name)

    server.tools_json = json.dumps(tools, ensure_ascii=False)
    db.commit()
    return {"server": server.name, "tools": registered, "count": len(registered)}


def load_routes(db: Session) -> int:
    """启动时从库恢复外部工具路由（避免每次重启都重新 sync）。"""
    from gateway.security.crypto import decrypt_token

    _ROUTES.clear()
    count = 0
    for server in db.query(McpServer).filter(McpServer.enabled.is_(True)).all():
        try:
            token = decrypt_token(server.auth_token or "")
        except Exception:  # noqa: BLE001
            token = ""
        try:
            tools = json.loads(server.tools_json or "[]")
        except Exception:  # noqa: BLE001
            tools = []
        prefix = (server.prefix or "").strip()
        for tool in tools:
            remote_name = str(tool.get("name") or "")
            if not remote_name:
                continue
            local_name = f"{prefix}{remote_name}" if prefix else remote_name
            _ROUTES[local_name] = (server.url, token, remote_name, server.id)
            count += 1
    return count
