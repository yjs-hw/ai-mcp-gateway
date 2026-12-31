"""L0 离线回归：gateway.mcp.server MCP JSON-RPC 端点处理逻辑。

通过轻量假 Request 直接驱动 handle_mcp / _dispatch（不启动 HTTP 服务），
数据库使用 tmp_path 下的真实 SQLite 文件；租户鉴权、OAuth 与工具执行通过
monkeypatch 注入，不访问外网、不执行真实工具、不读写仓库数据库。
"""
import asyncio
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway import __version__
from gateway.database import Base
from gateway.errors import GatewayError
from gateway.mcp import server as mcp_server
from gateway.mcp.registry import tool_registry
from gateway.models import Tenant
from gateway.security import auth as auth_mod
from gateway.security import oauth


class _Headers(dict):
    """大小写不敏感的 HTTP 头映射，模拟 Starlette Headers 的 get 语义。"""

    def __init__(self, values=None):
        super().__init__({str(k).lower(): v for k, v in (values or {}).items()})

    def get(self, key, default=None):
        return super().get(str(key).lower(), default)


class _FakeRequest:
    def __init__(self, body=None, headers=None, json_error=False):
        self._body = body
        self._json_error = json_error
        self.headers = _Headers(headers)

    async def json(self):
        if self._json_error:
            raise ValueError("invalid JSON body")
        return self._body


@pytest.fixture
def db(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'mcp-server.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def fake_auth(monkeypatch):
    calls = []

    def fake_authenticate(db, api_key, app_key=None):
        calls.append(("tenant", api_key, app_key))
        return SimpleNamespace(id="tenant-fake", name="fake", enabled=True), None

    def fake_agent(db, agent_key):
        calls.append(("agent", agent_key))
        return None, None

    monkeypatch.setattr(auth_mod, "authenticate", fake_authenticate)
    monkeypatch.setattr(auth_mod, "authenticate_agent", fake_agent)
    return calls


def _call(db, body, headers=None, json_error=False):
    request = _FakeRequest(body, headers, json_error=json_error)
    return asyncio.run(mcp_server.handle_mcp(request, db))


def _seed_tools(db):
    tool_registry.register(
        db,
        "echo_tool",
        description="回显文本",
        input_schema={"properties": {"text": {"type": "string"}}},
    )
    tool_registry.register(
        db,
        "delete_tool",
        server="remote",
        description="删除资源",
        input_schema={"properties": {}},
        risk_level="high",
    )
    disabled = tool_registry.register(db, "disabled_tool")
    disabled.enabled = False
    demo = tool_registry.register(db, "demo_tool", description="weather demo")
    demo.is_demo = True
    db.commit()


def _add_tenant(db, name, api_key, enabled=True):
    tenant = Tenant(name=name, api_key=api_key, secret="", enabled=enabled)
    db.add(tenant)
    db.commit()
    return tenant


def _stub_tool(**overrides):
    values = {
        "name": "echo_tool",
        "description": "回显文本",
        "input_schema": '{"properties": {"text": {"type": "string"}}}',
        "risk_level": "low",
        "server": "local",
        "output_schema": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


# ----------------------------------------------------------------------
# 协议层：版本、解析、握手、批量
# ----------------------------------------------------------------------
def test_rejects_unsupported_protocol_version_and_parse_errors(db):
    unsupported = _call(
        db,
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"MCP-Protocol-Version": "1999-01-01"},
    )
    assert unsupported["id"] is None
    assert unsupported["error"]["code"] == -32600
    assert "Unsupported MCP-Protocol-Version: 1999-01-01" in unsupported["error"]["message"]

    supported = _call(
        db,
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"MCP-Protocol-Version": "2025-06-18"},
    )
    assert supported == {"jsonrpc": "2.0", "id": 2, "result": {}}

    assert _call(db, None, json_error=True) == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": -32700, "message": "Parse error"},
    }


def test_initialize_ping_and_notifications_need_no_authentication(db):
    init = _call(
        db,
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
    )
    result = init["result"]
    assert init["id"] == 1
    assert result["protocolVersion"] == "2024-11-05"
    assert result["serverInfo"] == {"name": "ai-gateway", "version": __version__}
    assert result["capabilities"] == {
        "tools": {"listChanged": False},
        "resources": {"listChanged": False},
        "prompts": {"listChanged": False},
    }
    assert result["instructions"] == mcp_server.SERVER_INSTRUCTIONS

    assert _call(db, {"jsonrpc": "2.0", "id": 2, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 2,
        "result": {},
    }
    assert _call(db, {"method": "notifications/initialized"}) is None
    assert _call(db, {"method": "initialized"}) is None


def test_batch_requests_and_invalid_request_shapes(db):
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        "not-a-dict",
    ]

    out = _call(db, batch)

    assert isinstance(out, list)
    assert [item["id"] for item in out] == [1, 2, None]
    assert out[2]["error"] == {"code": -32600, "message": "Invalid Request"}
    assert _call(db, [{"jsonrpc": "2.0", "method": "notifications/initialized"}]) is None

    single = _call(db, "not-a-dict")
    assert single == {
        "jsonrpc": "2.0",
        "id": None,
        "error": {"code": -32600, "message": "Invalid Request"},
    }


# ----------------------------------------------------------------------
# 工具 Schema、鉴权与 scope
# ----------------------------------------------------------------------
def test_tool_schema_shape_annotations_and_output_schema():
    valid = mcp_server._tool_schema(_stub_tool())
    assert valid["name"] == "echo_tool"
    assert valid["description"] == "回显文本"
    assert valid["inputSchema"]["type"] == "object"
    assert valid["inputSchema"]["properties"]["text"] == {"type": "string"}
    assert set(valid["inputSchema"]["properties"]) == {"text", "action", "confirm_token"}
    assert valid["annotations"] == {
        "title": "echo_tool",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    assert "outputSchema" not in valid

    high = mcp_server._tool_schema(
        _stub_tool(input_schema="not-json", risk_level="high", server="remote")
    )
    assert high["inputSchema"]["type"] == "object"
    assert set(high["inputSchema"]["properties"]) == {"action", "confirm_token"}
    assert high["annotations"] == {
        "title": "echo_tool",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": True,
    }

    non_dict = mcp_server._tool_schema(
        _stub_tool(input_schema="[]", risk_level=None, server="")
    )
    assert non_dict["inputSchema"]["type"] == "object"
    assert set(non_dict["inputSchema"]["properties"]) == {"action", "confirm_token"}
    assert non_dict["annotations"]["readOnlyHint"] is True
    assert non_dict["annotations"]["openWorldHint"] is False

    output = {"type": "object", "properties": {"value": {"type": "integer"}}}
    with_output = mcp_server._tool_schema(_stub_tool(output_schema=json.dumps(output)))
    assert with_output["outputSchema"] == output
    assert "outputSchema" not in mcp_server._tool_schema(_stub_tool(output_schema="{}"))
    assert "outputSchema" not in mcp_server._tool_schema(_stub_tool(output_schema="not-json"))


def test_api_key_extraction_supports_x_api_key_and_bearer():
    assert mcp_server._api_key_of(
        _FakeRequest(headers={"X-API-Key": "key-1", "Authorization": "Bearer key-2"})
    ) == "key-1"
    assert mcp_server._api_key_of(
        _FakeRequest(headers={"Authorization": "Bearer  key-2 "})
    ) == "key-2"
    assert mcp_server._api_key_of(
        _FakeRequest(headers={"Authorization": "bearer key-3"})
    ) == "key-3"
    assert mcp_server._api_key_of(
        _FakeRequest(headers={"Authorization": "Basic abc"})
    ) == ""
    assert mcp_server._api_key_of(_FakeRequest()) == ""


def test_tools_list_authenticates_and_hides_disabled_and_demo(db, fake_auth):
    _seed_tools(db)

    resp = _call(
        db,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"X-API-Key": "sk-tenant", "X-App-Key": "app-key"},
    )

    assert resp["id"] == 1
    tools = resp["result"]["tools"]
    assert [t["name"] for t in tools] == ["echo_tool", "delete_tool"]
    assert fake_auth == [("tenant", "sk-tenant", "app-key")]
    echo, delete = tools
    assert echo["inputSchema"]["type"] == "object"
    assert echo["inputSchema"]["properties"]["text"] == {"type": "string"}
    assert set(echo["inputSchema"]["properties"]) == {"text", "action", "confirm_token"}
    assert echo["annotations"] == {
        "title": "echo_tool",
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    assert delete["annotations"] == {
        "title": "delete_tool",
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": True,
    }
    assert "outputSchema" not in echo


def test_jwt_claims_scope_and_tenant_validation(db, monkeypatch):
    _seed_tools(db)
    tenant = _add_tenant(db, "jwt-tenant", "unused-jwt-key")
    disabled = _add_tenant(db, "jwt-disabled", "unused-jwt-key-2", enabled=False)
    claims = {
        "read.tok.sig": {"sub": tenant.id, "scope": "mcp:read"},
        "tools.tok.sig": {"sub": tenant.id, "scope": "mcp:tools"},
        "noscope.tok.sig": {"sub": tenant.id, "scope": ""},
        "missing.tok.sig": {"sub": "no-such-tenant", "scope": "mcp:read"},
        "disabled.tok.sig": {"sub": disabled.id, "scope": "mcp:read"},
    }

    async def fake_verify(token):
        if token == "bad.tok.sig":
            raise oauth.OAuthError("invalid_token", "token expired", 401)
        return claims[token]

    monkeypatch.setattr(oauth, "verify_access_token", fake_verify)

    def list_tools(token):
        return _call(
            db,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"Authorization": f"Bearer {token}"},
        )

    read_tools = list_tools("read.tok.sig")
    assert [t["name"] for t in read_tools["result"]["tools"]] == ["echo_tool", "delete_tool"]
    tools_scope = list_tools("tools.tok.sig")
    assert [t["name"] for t in tools_scope["result"]["tools"]] == [
        "echo_tool",
        "delete_tool",
    ]

    noscope = list_tools("noscope.tok.sig")
    assert noscope["error"]["code"] == -32003
    assert "insufficient_scope" in noscope["error"]["message"]
    assert list_tools("missing.tok.sig")["error"] == {
        "code": -32001,
        "message": "令牌对应租户不存在或已停用",
    }
    assert list_tools("disabled.tok.sig")["error"] == {
        "code": -32001,
        "message": "令牌对应租户不存在或已停用",
    }
    assert list_tools("bad.tok.sig")["error"] == {
        "code": -32001,
        "message": "token expired",
    }


def test_jwt_scope_enforced_for_resources_prompts_and_tools_call(db, monkeypatch):
    tenant = _add_tenant(db, "scope-tenant", "unused-scope-key")
    claims = {
        "read.scope.sig": {"sub": tenant.id, "scope": "mcp:read"},
        "tools.scope.sig": {"sub": tenant.id, "scope": "mcp:tools"},
        "none.scope.sig": {"sub": tenant.id, "scope": ""},
    }

    async def fake_verify(token):
        return claims[token]

    monkeypatch.setattr(oauth, "verify_access_token", fake_verify)

    def call(token, method, params=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        return _call(db, body, {"Authorization": f"Bearer {token}"})

    read = "read.scope.sig"
    assert call(read, "resources/list")["result"] == {"resources": []}
    assert call(read, "resources/templates/list")["result"] == {"resourceTemplates": []}
    assert call(read, "prompts/list")["result"] == {"prompts": []}
    denied = call(read, "tools/call", {"name": "echo_tool", "arguments": {}})
    assert denied["error"]["code"] == -32003
    assert "insufficient_scope" in denied["error"]["message"]

    tools_token = "tools.scope.sig"
    assert call(tools_token, "prompts/list")["result"] == {"prompts": []}
    assert call(tools_token, "resources/list")["result"] == {"resources": []}

    none_token = "none.scope.sig"
    for method in ("resources/list", "resources/templates/list", "prompts/list"):
        resp = call(none_token, method)
        assert resp["error"]["code"] == -32003
        assert "insufficient_scope" in resp["error"]["message"]


def test_agent_credential_fallback_and_final_unauthorized(db, monkeypatch):
    _seed_tools(db)
    calls = []

    def fake_authenticate(db_arg, api_key, app_key=None):
        calls.append(("tenant", api_key))
        raise GatewayError("API 密钥无效或租户已停用", 401, "unauthorized")

    def fake_agent(db_arg, agent_key):
        calls.append(("agent", agent_key))
        if agent_key == "agent-good-key":
            return SimpleNamespace(id="agent-tenant"), SimpleNamespace(agent_id="agent-1")
        return None, None

    monkeypatch.setattr(auth_mod, "authenticate", fake_authenticate)
    monkeypatch.setattr(auth_mod, "authenticate_agent", fake_agent)

    ok = _call(
        db,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"X-API-Key": "agent-good-key"},
    )
    assert [t["name"] for t in ok["result"]["tools"]] == ["echo_tool", "delete_tool"]
    assert calls == [("tenant", "agent-good-key"), ("agent", "agent-good-key")]

    bad = _call(
        db,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"X-API-Key": "unknown-key"},
    )
    assert bad == {
        "jsonrpc": "2.0",
        "id": 2,
        "error": {"code": -32001, "message": "API 密钥无效或租户已停用"},
    }
    assert calls[-2:] == [("tenant", "unknown-key"), ("agent", "unknown-key")]


# ----------------------------------------------------------------------
# resources / prompts / tools/call
# ----------------------------------------------------------------------
def test_resources_prompts_and_unknown_method(db, fake_auth):
    headers = {"X-API-Key": "sk-tenant"}

    assert _call(db, {"jsonrpc": "2.0", "id": 1, "method": "resources/list"}, headers)["result"] == {
        "resources": []
    }
    assert _call(
        db, {"jsonrpc": "2.0", "id": 2, "method": "resources/templates/list"}, headers
    )["result"] == {"resourceTemplates": []}
    assert _call(db, {"jsonrpc": "2.0", "id": 3, "method": "prompts/list"}, headers)["result"] == {
        "prompts": []
    }
    unknown = _call(db, {"jsonrpc": "2.0", "id": 4, "method": "does/not/exist"}, headers)
    assert unknown == {
        "jsonrpc": "2.0",
        "id": 4,
        "error": {"code": -32601, "message": "Method not found: does/not/exist"},
    }


def test_tools_call_authorization_missing_name_and_method_errors(db, fake_auth, monkeypatch):
    import gateway.pipeline as pipeline

    calls = []

    async def fake_handle_tool(request, db_arg, raw_body, payload, auto_confirm=False):
        calls.append((raw_body, payload, auto_confirm))
        if payload["tool"] == "gateway_error":
            raise GatewayError("策略拒绝", 403, "policy_denied")
        if payload["tool"] == "runtime_error":
            raise RuntimeError("boom")
        return {"status": "human_confirmation_required"}

    monkeypatch.setattr(pipeline, "handle_tool", fake_handle_tool)
    headers = {"X-API-Key": "sk-tenant"}

    missing_name = _call(
        db,
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"arguments": {}}},
        headers,
    )
    assert missing_name == {
        "jsonrpc": "2.0",
        "id": 1,
        "error": {"code": -32602, "message": "Missing tool name"},
    }
    assert calls == []

    denied = _call(
        db,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "gateway_error"}},
        headers,
    )
    assert denied == {
        "jsonrpc": "2.0",
        "id": 2,
        "error": {"code": -32000, "message": "策略拒绝"},
    }
    assert calls[-1][1] == {"tool": "gateway_error", "action": "query", "params": {}}
    assert calls[-1][2] is False

    internal = _call(
        db,
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "runtime_error"}},
        headers,
    )
    assert internal == {
        "jsonrpc": "2.0",
        "id": 3,
        "error": {"code": -32603, "message": "Internal error"},
    }


def test_tools_call_forwards_arguments_confirm_token_and_structured_content(
    db, fake_auth, monkeypatch
):
    import gateway.pipeline as pipeline

    calls = []
    results = [
        {"result": {"ok": True}, "status": "success"},
        {"status": "human_confirmation_required", "confirm_token": "tok-1"},
        {"result": [1, 2], "status": "ok"},
        {"status": "ok"},
    ]

    async def fake_handle_tool(request, db_arg, raw_body, payload, auto_confirm=False):
        calls.append({"body": json.loads(raw_body), "payload": payload, "auto_confirm": auto_confirm})
        return results.pop(0)

    monkeypatch.setattr(pipeline, "handle_tool", fake_handle_tool)
    headers = {"X-API-Key": "sk-tenant"}

    first = _call(
        db,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo_tool", "arguments": {"text": "hi"}},
        },
        headers,
    )
    assert first["id"] == 1
    assert first["result"]["isError"] is False
    assert first["result"]["structuredContent"] == {"ok": True}
    assert json.loads(first["result"]["content"][0]["text"]) == {
        "result": {"ok": True},
        "status": "success",
    }
    assert calls[0]["payload"] == {"tool": "echo_tool", "action": "query", "params": {"text": "hi"}}
    assert calls[0]["body"] == calls[0]["payload"]
    assert calls[0]["auto_confirm"] is False

    confirmation = _call(
        db,
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "echo_tool",
                "arguments": {"text": "hi"},
                "confirm_token": "tok-1",
            },
        },
        headers,
    )
    assert confirmation["id"] == 2
    assert confirmation["result"]["isError"] is True
    assert "human_confirmation_required" in confirmation["result"]["content"][0]["text"]
    assert "structuredContent" not in confirmation["result"]
    assert calls[1]["payload"] == {
        "tool": "echo_tool",
        "action": "query",
        "params": {"text": "hi"},
        "confirm_token": "tok-1",
    }
    assert calls[1]["auto_confirm"] is True

    list_result = _call(
        db,
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "echo_tool",
                "arguments": {"action": "write", "confirm_token": "tok-2", "text": "x"},
            },
        },
        headers,
    )
    assert list_result["result"]["isError"] is False
    assert list_result["result"]["structuredContent"] == [1, 2]
    assert calls[2]["payload"] == {
        "tool": "echo_tool",
        "action": "write",
        "params": {"text": "x"},
        "confirm_token": "tok-2",
    }
    assert calls[2]["auto_confirm"] is True

    plain = _call(
        db,
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "echo_tool"}},
        headers,
    )
    assert plain["result"] == {
        "content": [{"type": "text", "text": '{"status": "ok"}'}],
        "isError": False,
    }
    assert calls[3]["payload"] == {"tool": "echo_tool", "action": "query", "params": {}}
