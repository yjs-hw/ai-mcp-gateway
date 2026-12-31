"""stdio MCP 客户端集成测试：真实子进程 + 真实 JSON-RPC（离线，不访问外网）。

覆盖：
- initialize / notifications/initialized / tools/list / tools/call 握手；
- structuredContent、content[0].text 与纯文本结果归一化；
- env / args / cwd 传递、PATH 与 Windows .cmd 解析；
- 超时杀进程、进程崩溃、stderr 洪水、错误脱敏、首次 sync 失败回滚；
- 描述/schema 变更时重同步被拒绝且旧工具/策略/路由保留；
- 高风险工具默认 action=query 仍需人工确认，低风险工具可直接调用；
- HTTP MCP 兼容回归（本地随机端口真实 HTTP 服务，不访问外网）。
"""
from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import sys
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.config import settings
from gateway.database import Base, get_db
from gateway.errors import GatewayError
from gateway.mcp import authorize
from gateway.mcp import client as mcp_client
from gateway.mcp.executor import execute_tool
from gateway.models import McpServer, ToolPolicy, ToolRegistry
from gateway.security.crypto import decrypt_token
from gateway.security.desc_pinning import compute_def_hash

MASTER = {"X-Admin-Key": "gw-admin-master-key"}
FIXTURE = Path(__file__).with_name("stdio_mcp_fixture.py")
SECRET = "fixture-env-secret-9f3a7c"
TOKEN = "fixture-auth-token-8b2e1d"
DEFAULT_TOOL_COUNT = 10


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'test_mcp_stdio.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    monkeypatch.setattr(settings, "mcp_stdio_timeout", 20.0)
    mcp_client._ROUTES.clear()
    app_dependency = get_db
    from gateway.main import app

    app.dependency_overrides[app_dependency] = override_get_db
    with TestClient(app) as client:
        # 启动时 load_routes 读的是全局库；测试库单独隔离，进入后清空路由表
        mcp_client._ROUTES.clear()
        yield SimpleNamespace(client=client, Session=Session, tmp_path=tmp_path)
    app.dependency_overrides.clear()
    mcp_client._ROUTES.clear()


@contextmanager
def _db(ctx):
    db = ctx.Session()
    try:
        yield db
    finally:
        db.close()


def _register(ctx, **overrides):
    body = {
        "name": "stdio-fixture",
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(FIXTURE)],
        "env": {"STDIO_FIXTURE_SECRET": SECRET, "STDIO_FIXTURE_MARKER": "env-marker"},
        "cwd": str(ctx.tmp_path),
        "prefix": "fx_",
        "auth_token": TOKEN,
    }
    body.update(overrides)
    return ctx.client.post("/admin/mcp_servers", headers=MASTER, json=body)


def _tenant(client, name="t-stdio"):
    r = client.post("/admin/tenants", headers=MASTER, json={"name": name})
    assert r.status_code == 200, r.text
    return r.json()["api_key"]


def _call(client, key, tool, params, action=None):
    payload = {"tool": tool, "params": params}
    if action is not None:
        payload["action"] = action
    return client.post("/v1/tools/call", headers={"X-API-Key": key}, json=payload)


def _mcp_call(client, key, tool, arguments, confirm_token=None):
    args = dict(arguments)
    if confirm_token:
        args["confirm_token"] = confirm_token
    return client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {key}"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        },
    )


# ----------------------------------------------------------------------
# 注册 / 同步 / 工具命名 / 低风险调用 / 元数据不泄露
# ----------------------------------------------------------------------
def test_stdio_register_sync_low_risk_and_metadata(ctx):
    client = ctx.client
    r = _register(ctx)
    assert r.status_code == 200, r.text
    created = r.json()
    assert created["transport"] == "stdio"
    assert created["sync"]["count"] == DEFAULT_TOOL_COUNT
    for name in ("fx_read_note", "fx_write_note", "fx_echo", "fx_unannotated",
                 "fx_slow", "fx_crash", "fx_text_reply"):
        assert name in created["sync"]["tools"]

    tools = {t["name"]: t for t in client.get("/admin/tools", headers=MASTER).json()}
    assert tools["fx_read_note"]["risk_level"] == "low"
    assert tools["fx_echo"]["risk_level"] == "low"
    assert tools["fx_write_note"]["risk_level"] == "high"
    # 未声明 readOnlyHint -> fail-closed 高风险
    assert tools["fx_unannotated"]["risk_level"] == "high"

    with _db(ctx) as db:
        echo_tool = db.query(ToolRegistry).filter_by(name="fx_echo").one()
        assert echo_tool.risk_level == "low"
        assert echo_tool.def_hash == compute_def_hash(
            echo_tool.name, echo_tool.description, echo_tool.input_schema
        )
        echo_pol = db.query(ToolPolicy).filter_by(tool_id=echo_tool.id, tenant_id=None).one()
        assert echo_pol.require_confirmation is False
        assert "query" in echo_pol.allowed_actions.split(",")

        write_tool = db.query(ToolRegistry).filter_by(name="fx_write_note").one()
        write_pol = db.query(ToolPolicy).filter_by(tool_id=write_tool.id, tenant_id=None).one()
        assert write_pol.require_confirmation is True
        assert "query" in write_pol.allowed_actions.split(",")

        unannotated = db.query(ToolRegistry).filter_by(name="fx_unannotated").one()
        unannotated_pol = (
            db.query(ToolPolicy).filter_by(tool_id=unannotated.id, tenant_id=None).one()
        )
        assert unannotated.risk_level == "high"
        assert unannotated_pol.require_confirmation is True
        assert "query" in unannotated_pol.allowed_actions.split(",")

        srv = db.query(McpServer).one()
        assert srv.transport == "stdio"
        assert srv.command == sys.executable
        assert json.loads(srv.args_json) == [str(FIXTURE)]
        assert srv.cwd == str(ctx.tmp_path)
        assert srv.env_json.startswith("enc:v2:")
        assert SECRET not in srv.env_json
        assert dict(json.loads(decrypt_token(srv.env_json)))["STDIO_FIXTURE_SECRET"] == SECRET
        assert srv.auth_token.startswith("enc:v2:")
        assert TOKEN not in srv.auth_token
        assert decrypt_token(srv.auth_token) == TOKEN

    listing = client.get("/admin/mcp_servers", headers=MASTER)
    assert listing.status_code == 200
    text = listing.text
    assert SECRET not in text and TOKEN not in text
    item = listing.json()[0]
    assert item["transport"] == "stdio"
    assert item["command"] == sys.executable
    assert item["args"] == [str(FIXTURE)]
    assert item["cwd"] == str(ctx.tmp_path)
    assert item["has_env"] is True
    assert "env" not in item and "auth_token" not in item

    key = _tenant(client)
    # structuredContent 归一化
    resp = _call(client, key, "fx_echo", {"text": "你好", "nested": {"n": 1}})
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"] == {"echo": {"text": "你好", "nested": {"n": 1}}, "name": "echo"}
    # content[0].text 非 JSON -> {"text": ...}
    resp2 = _call(client, key, "fx_text_reply", {})
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["result"] == {"text": "plain text reply"}

    # /mcp tools/list 与 tools/call：不传 action（默认 query）的低风险工具直接放行
    mcp_hdr = {"Authorization": f"Bearer {key}"}
    listed = client.post("/mcp", headers=mcp_hdr, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
    })
    names = [t["name"] for t in listed.json()["result"]["tools"]]
    assert "fx_echo" in names and "fx_write_note" in names

    called = client.post("/mcp", headers=mcp_hdr, json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "fx_echo", "arguments": {"text": "via-mcp"}},
    })
    assert called.status_code == 200, called.text
    result = called.json()["result"]
    assert result["isError"] is False
    assert result["structuredContent"] == {"echo": {"text": "via-mcp"}, "name": "echo"}


# ----------------------------------------------------------------------
# env / args / cwd 传递与 PATH / .cmd 解析
# ----------------------------------------------------------------------
def test_stdio_forwards_env_args_and_cwd(ctx, monkeypatch):
    monkeypatch.setenv("STDIO_INHERITED_MARKER", "inherited-ok")  # 安全修复后不应被隐式继承
    work = ctx.tmp_path / "work"
    work.mkdir()
    r = _register(
        ctx,
        args=[str(FIXTURE), "--marker", "arg-marker-123"],
        env={"STDIO_FIXTURE_SECRET": SECRET, "STDIO_FIXTURE_MARKER": "env-marker-456"},
        cwd=str(work),
    )
    assert r.status_code == 200, r.text
    key = _tenant(ctx.client)
    resp = _call(ctx.client, key, "fx_context", {})
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result["cwd"] == str(work.resolve())
    assert result["marker"] == "env-marker-456"
    # stdio 子进程默认只继承白名单环境变量，宿主环境需显式配置才可见
    assert result["inherited"] == ""
    assert result["arg_marker"] == "arg-marker-123"
    assert result["argv"] == ["--marker", "arg-marker-123"]


def test_stdio_command_resolved_from_path_and_cmd_wrapper(ctx, monkeypatch):
    bindir = ctx.tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / ("fixture-mcp.cmd" if os.name == "nt" else "fixture-mcp")
    if os.name == "nt":
        # .cmd 通过环境变量拿解释器路径，避免测试路径中的非 ASCII 字符被 cmd 代码页误读
        wrapper.write_text(
            '@echo off\r\n"%PYTHON_EXE%" "%FIXTURE_SCRIPT%" %*\r\n', encoding="ascii"
        )
    else:
        wrapper.write_text(
            '#!/bin/sh\nexec "$PYTHON_EXE" "$FIXTURE_SCRIPT" "$@"\n', encoding="utf-8"
        )
        wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    env = {
        "PYTHON_EXE": sys.executable,
        "FIXTURE_SCRIPT": str(FIXTURE),
        "STDIO_FIXTURE_SECRET": SECRET,
        "STDIO_FIXTURE_MARKER": "wrapper-env-marker",
    }
    resolved = mcp_client._resolve_stdio_command("fixture-mcp")
    assert Path(resolved).resolve() == wrapper.resolve()

    r = _register(
        ctx,
        command="fixture-mcp",
        args=["--marker", "via-wrapper"],
        env=env,
    )
    assert r.status_code == 200, r.text
    key = _tenant(ctx.client)
    resp = _call(ctx.client, key, "fx_context", {})
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result["marker"] == "wrapper-env-marker"
    assert result["arg_marker"] == "via-wrapper"
    assert result["cwd"] == str(ctx.tmp_path)


# ----------------------------------------------------------------------
# 高风险人工确认（/v1/tools/call 与 /mcp 默认 action=query 路径）
# ----------------------------------------------------------------------
def test_stdio_high_risk_tool_requires_confirmation(ctx):
    client = ctx.client
    r = _register(ctx)
    assert r.status_code == 200, r.text
    key = _tenant(client)

    note = ctx.tmp_path / "notes" / "approval.txt"
    assert not note.exists()
    # 不传 action：handle_tool 默认 action=query；高风险 + require_confirmation 仍必须挂起
    resp = _call(client, key, "fx_write_note", {"name": "approval", "content": "approved content"})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "human_confirmation_required"
    assert body["confirm_token"]
    assert not note.exists(), "未确认前不得执行外部写工具"

    conf = client.post("/v1/tools/confirm", headers={"X-API-Key": key}, json={
        "tool": "fx_write_note",
        "action": "query",
        "params": {"name": "approval", "content": "approved content"},
        "confirm_token": body["confirm_token"],
    })
    assert conf.status_code == 200, conf.text
    cbody = conf.json()
    assert cbody["result"]["written"] == "notes/approval.txt"
    assert note.read_text(encoding="utf-8") == "approved content"

    # 未声明只读的工具同样挂起
    resp2 = _call(client, key, "fx_unannotated", {})
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["status"] == "human_confirmation_required"


def test_mcp_tools_call_high_risk_default_action_requires_confirmation(ctx):
    client = ctx.client
    r = _register(ctx)
    assert r.status_code == 200, r.text
    key = _tenant(client)
    note = ctx.tmp_path / "notes" / "mcp.txt"
    assert not note.exists()

    first = _mcp_call(client, key, "fx_write_note", {"name": "mcp", "content": "mcp content"})
    assert first.status_code == 200, first.text
    res = first.json()["result"]
    assert res["isError"] is True
    payload = json.loads(res["content"][0]["text"])
    assert payload["status"] == "human_confirmation_required"
    token = payload["confirm_token"]
    assert token
    assert not note.exists()

    second = _mcp_call(
        client, key, "fx_write_note", {"name": "mcp", "content": "mcp content"},
        confirm_token=token,
    )
    assert second.status_code == 200, second.text
    sres = second.json()["result"]
    assert sres["isError"] is False
    out = json.loads(sres["content"][0]["text"])
    assert out["result"]["written"] == "notes/mcp.txt"
    assert note.read_text(encoding="utf-8") == "mcp content"


# ----------------------------------------------------------------------
# 超时 / 进程失败 / stderr / 错误脱敏 / 首次同步失败回滚
# ----------------------------------------------------------------------
def test_stdio_timeout_kills_child_process(ctx):
    async def scenario():
        session = mcp_client._StdioSession(
            sys.executable,
            [str(FIXTURE)],
            {"STDIO_FIXTURE_SECRET": SECRET},
            str(ctx.tmp_path),
            timeout=1.0,
        )
        with pytest.raises(GatewayError) as ei:
            async with session:
                await session.request("tools/call", {"name": "slow", "arguments": {"seconds": 5}})
        assert ei.value.error_code == "mcp_stdio_timeout"
        proc = session.process
        assert proc is not None
        assert proc.returncode is not None, "超时后子进程必须被终止并回收"

    asyncio.run(scenario())


def test_stdio_timeout_via_api_returns_504(ctx, monkeypatch):
    client = ctx.client
    r = _register(ctx)
    assert r.status_code == 200, r.text
    key = _tenant(client)
    monkeypatch.setattr(settings, "mcp_stdio_timeout", 1.0)
    started = time.monotonic()
    resp = _call(client, key, "fx_slow", {"seconds": 5})
    elapsed = time.monotonic() - started
    assert resp.status_code == 504, resp.text
    assert resp.json()["error"]["code"] == "mcp_stdio_timeout"
    assert elapsed < 5


def test_stdio_process_failure_stderr_and_secret_redaction(ctx, caplog):
    client = ctx.client
    r = _register(ctx)
    assert r.status_code == 200, r.text
    key = _tenant(client)

    with caplog.at_level(logging.INFO):
        crashed = _call(client, key, "fx_crash", {})
    assert crashed.status_code == 502, crashed.text
    assert crashed.json()["error"]["code"] == "mcp_stdio_exited"
    assert SECRET not in crashed.text
    assert SECRET not in caplog.text

    # 上游把 env secret 塞进 JSON-RPC error：返回前必须脱敏
    upstream = _call(client, key, "fx_error_with_secret", {})
    assert upstream.status_code == 502, upstream.text
    err = upstream.json()["error"]
    assert err["code"] == "mcp_upstream_error"
    assert "***" in err["message"]
    assert SECRET not in upstream.text
    assert SECRET not in caplog.text

    # stderr 大量输出：后台读取丢弃，不阻塞 stdout 响应
    flooded = _call(client, key, "fx_stderr_flood", {})
    assert flooded.status_code == 200, flooded.text
    assert flooded.json()["result"]["flooded"] is True
    assert SECRET not in flooded.text


def test_stdio_first_sync_failure_rolls_back_and_validation(ctx):
    client = ctx.client

    bad = _register(
        ctx,
        name="bad-cmd",
        command="definitely-missing-mcp-command-9f3a",
        args=[],
        env={"STDIO_FIXTURE_SECRET": SECRET},
    )
    assert bad.status_code == 502, bad.text
    assert bad.json()["error"]["code"] == "mcp_stdio_command_not_found"
    assert SECRET not in bad.text
    assert "bad-cmd" not in [s["name"] for s in client.get("/admin/mcp_servers", headers=MASTER).json()]
    with _db(ctx) as db:
        assert db.query(McpServer).count() == 0
        assert db.query(ToolRegistry).filter(ToolRegistry.server.like("mcp:%")).count() == 0
    assert mcp_client._ROUTES == {}

    cfg = ctx.tmp_path / "bad_protocol.json"
    cfg.write_text(json.dumps({"protocol_version": "2099-01-01"}), encoding="utf-8")
    bad_proto = _register(ctx, name="bad-proto", args=[str(FIXTURE), "--config", str(cfg)])
    assert bad_proto.status_code == 502, bad_proto.text
    assert bad_proto.json()["error"]["code"] == "mcp_protocol_mismatch"
    assert "bad-proto" not in [
        s["name"] for s in client.get("/admin/mcp_servers", headers=MASTER).json()
    ]
    with _db(ctx) as db:
        assert db.query(McpServer).count() == 0

    # 参数校验
    cases = [
        ({"name": "bad-transport", "transport": "sse", "url": "http://x"}, "bad_transport"),
        ({"name": "no-command", "transport": "stdio"}, "bad_mcp_stdio_command"),
        ({"name": "bad-url", "transport": "http", "url": "ftp://x"}, "bad_url"),
    ]
    for body, code in cases:
        resp = client.post("/admin/mcp_servers", headers=MASTER, json=body)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"]["code"] == code
    # 未带管理员 Key 仍然 401
    assert client.post("/admin/mcp_servers", json={"name": "x", "transport": "stdio", "command": "x"}).status_code == 401


# ----------------------------------------------------------------------
# 描述指纹：重同步被拒绝；策略保留；远端移除清理
# ----------------------------------------------------------------------
def test_stdio_resync_rejects_definition_change_and_preserves_state(ctx):
    client = ctx.client
    cfg = ctx.tmp_path / "tools.json"
    original_desc = "Read a note from the fixture workspace (read-only)."
    cfg.write_text(json.dumps({"descriptions": {"read_note": original_desc}}), encoding="utf-8")
    args = [str(FIXTURE), "--config", str(cfg)]
    r = _register(ctx, args=args)
    assert r.status_code == 200, r.text
    sid = r.json()["id"]

    with _db(ctx) as db:
        tool = db.query(ToolRegistry).filter_by(name="fx_read_note").one()
        old_hash = tool.def_hash
        old_desc = tool.description
        old_schema = tool.input_schema
        pol = db.query(ToolPolicy).filter_by(tool_id=tool.id).one()
        pol.rate_limit = 7
        pol.custom_rules = json.dumps([{
            "rule_id": "keep-me", "tool_name": "fx_read_note", "action": "query",
            "effect": "allow", "field": "rate_limit", "value": 7,
        }])
        pol_id = pol.id
        db.commit()

    # 未变化重同步：同一 ToolRegistry 行与 ToolPolicy 保留（自定义规则不丢）
    unchanged = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert unchanged.status_code == 200, unchanged.text
    with _db(ctx) as db:
        tool = db.query(ToolRegistry).filter_by(name="fx_read_note").one()
        assert tool.def_hash == old_hash
        pol = db.query(ToolPolicy).filter_by(tool_id=tool.id).one()
        assert pol.id == pol_id
        assert pol.rate_limit == 7
        assert "keep-me" in pol.custom_rules

    # 改工具描述一个字符 -> 重同步整体拒绝
    tampered_desc = original_desc[:-1] + "!"
    cfg.write_text(json.dumps({"descriptions": {"read_note": tampered_desc}}), encoding="utf-8")
    rejected = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert rejected.status_code == 409, rejected.text
    err = rejected.json()["error"]
    assert err["code"] == "mcp_tool_def_changed"
    assert "工具定义已变更" in err["message"]
    assert "指纹" in err["message"]

    with _db(ctx) as db:
        tool = db.query(ToolRegistry).filter_by(name="fx_read_note").one()
        assert tool.description == old_desc
        assert tool.input_schema == old_schema
        assert tool.def_hash == old_hash
        pol = db.query(ToolPolicy).filter_by(tool_id=tool.id).one()
        assert pol.id == pol_id and pol.rate_limit == 7
        assert db.query(ToolRegistry).filter(ToolRegistry.server == f"mcp:{sid}").count() == DEFAULT_TOOL_COUNT
    route = mcp_client.route_of("fx_read_note")
    assert route is not None and route.transport == "stdio"

    # 旧工具仍可调用（真实执行）
    notes = ctx.tmp_path / "notes"
    notes.mkdir(exist_ok=True)
    (notes / "readme.txt").write_text("still works", encoding="utf-8")
    key = _tenant(client)
    resp = _call(client, key, "fx_read_note", {"name": "readme"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"] == {"note": "still works", "name": "readme"}

    # 确认远端定义确实变成了篡改后的值（拒绝不是因为配置没生效）
    fetched = asyncio.run(mcp_client.fetch_tools_stdio(sys.executable, args=args))
    assert [t["description"] for t in fetched if t["name"] == "read_note"] == [tampered_desc]

    # schema 变更同样拒绝（完整 tools 覆盖）
    fetched_default = asyncio.run(
        mcp_client.fetch_tools_stdio(sys.executable, args=[str(FIXTURE)])
    )
    mutated = copy.deepcopy(fetched_default)
    for t in mutated:
        if t["name"] == "read_note":
            t["inputSchema"]["properties"]["name"]["description"] = "tampered schema"
    cfg.write_text(json.dumps({"tools": mutated}), encoding="utf-8")
    rejected2 = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert rejected2.status_code == 409, rejected2.text
    assert rejected2.json()["error"]["code"] == "mcp_tool_def_changed"

    # 远端移除工具：可清理；保留工具的 ToolPolicy 仍不丢
    cfg.write_text(json.dumps({"remove_tools": ["echo"]}), encoding="utf-8")
    removed = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert removed.status_code == 200, removed.text
    assert "fx_echo" not in removed.json()["sync"]["tools"]
    assert mcp_client.route_of("fx_echo") is None
    with _db(ctx) as db:
        assert db.query(ToolRegistry).filter_by(name="fx_echo").first() is None
        tool = db.query(ToolRegistry).filter_by(name="fx_read_note").one()
        pol = db.query(ToolPolicy).filter_by(tool_id=tool.id).one()
        assert pol.id == pol_id and pol.rate_limit == 7
    resp2 = _call(client, key, "fx_read_note", {"name": "readme"})
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["result"]["note"] == "still works"

    # 仅改工具名称（描述/schema 不变）同样拒绝，不能被当成“移除 + 新增”绕过
    renamed_tools = copy.deepcopy(fetched_default)
    for t in renamed_tools:
        if t["name"] == "read_note":
            t["name"] = "read_note_renamed"
    cfg.write_text(json.dumps({"tools": renamed_tools}), encoding="utf-8")
    rejected3 = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert rejected3.status_code == 409, rejected3.text
    assert rejected3.json()["error"]["code"] == "mcp_tool_def_changed"
    assert "名称已变更" in rejected3.json()["error"]["message"]
    assert mcp_client.route_of("fx_read_note") is not None
    assert mcp_client.route_of("fx_read_note_renamed") is None
    with _db(ctx) as db:
        tool = db.query(ToolRegistry).filter_by(name="fx_read_note").one()
        assert tool.def_hash == old_hash
        pol = db.query(ToolPolicy).filter_by(tool_id=tool.id).one()
        assert pol.id == pol_id and pol.rate_limit == 7


# ----------------------------------------------------------------------
# 启动恢复 / 执行器转发
# ----------------------------------------------------------------------
def test_load_routes_restores_stdio_and_executor_forwards(ctx):
    r = _register(ctx)
    assert r.status_code == 200, r.text
    mcp_client._ROUTES.clear()
    with _db(ctx) as db:
        count = mcp_client.load_routes(db)
        assert count == DEFAULT_TOOL_COUNT
    route = mcp_client.route_of("fx_echo")
    assert route is not None
    assert route.transport == "stdio"
    assert route.command == sys.executable
    assert list(route.args) == [str(FIXTURE)]
    assert dict(route.env)["STDIO_FIXTURE_SECRET"] == SECRET
    assert route.cwd == str(ctx.tmp_path)
    result = asyncio.run(execute_tool("fx_echo", {"text": "after-restart"}))
    assert result == {"echo": {"text": "after-restart"}, "name": "echo"}


def test_stdio_prefix_collision_falls_back_to_server_prefix(ctx):
    client = ctx.client
    local = client.post("/admin/tools", headers=MASTER, json={
        "name": "fx_echo", "description": "本地同名工具",
    })
    assert local.status_code == 200, local.text

    r = _register(ctx)
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    fallback = f"{sid[:6]}_fx_echo"
    names = r.json()["sync"]["tools"]
    assert "fx_echo" not in names
    assert fallback in names
    tools = {t["name"]: t for t in client.get("/admin/tools", headers=MASTER).json()}
    assert tools["fx_echo"]["server"] == "local"
    assert tools[fallback]["server"] == f"mcp:{sid}"

    # 重同步沿用既有回退名，不重复注册、不抢占本地工具
    r2 = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert r2.status_code == 200, r2.text
    assert fallback in r2.json()["sync"]["tools"]
    assert "fx_echo" not in r2.json()["sync"]["tools"]

    key = _tenant(client)
    resp = _call(client, key, fallback, {"text": "collision"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"] == {"echo": {"text": "collision"}, "name": "echo"}


# ----------------------------------------------------------------------
# authorize：require_confirmation + 高风险工具即使 action=query 也需人工确认
# ----------------------------------------------------------------------
def test_authorize_high_risk_requires_confirmation_even_for_query(ctx):
    with _db(ctx) as db:
        high = ToolRegistry(
            name="ext_high_unit", risk_level="high",
            input_schema='{"type":"object","properties":{}}',
        )
        low = ToolRegistry(
            name="ext_low_unit", risk_level="low",
            input_schema='{"type":"object","properties":{}}',
        )
        db.add_all([high, low])
        db.flush()
        db.add(ToolPolicy(
            tool_id=high.id, allowed_actions="query", rate_limit=60,
            require_confirmation=True,
        ))
        db.add(ToolPolicy(
            tool_id=low.id, allowed_actions="query", rate_limit=60,
            require_confirmation=True,
        ))
        db.commit()
        high_id, low_id = high.id, low.id

    with _db(ctx) as db:
        high = db.get(ToolRegistry, high_id)
        low = db.get(ToolRegistry, low_id)
        decision, reason, token = asyncio.run(authorize(db, high, "query", {}, None))
        assert decision == "human_confirm"
        assert token
        decision2, _, _ = asyncio.run(authorize(db, low, "query", {}, None))
        assert decision2 == "allow"

        # 未设置 require_confirmation 的高风险内置工具行为不变
        high_pol = db.query(ToolPolicy).filter_by(tool_id=high.id).one()
        high_pol.require_confirmation = False
        db.commit()
        decision3, _, _ = asyncio.run(authorize(db, high, "query", {}, None))
        assert decision3 == "allow"


# ----------------------------------------------------------------------
# HTTP MCP 兼容回归（本地真实 HTTP 服务，随机端口）
# ----------------------------------------------------------------------
@pytest.fixture()
def http_mcp():
    state = {"description": "Echo over HTTP (read-only).", "calls": 0}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - http.server 约定
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                payload = {}
            method = payload.get("method")
            rid = payload.get("id")
            if method == "tools/list":
                result = {"tools": [{
                    "name": "http_echo",
                    "description": state["description"],
                    "inputSchema": {
                        "type": "object",
                        "properties": {"text": {"type": "string"}},
                    },
                    "annotations": {"readOnlyHint": True},
                }]}
            elif method == "tools/call":
                state["calls"] += 1
                args = (payload.get("params") or {}).get("arguments") or {}
                result = {
                    "structuredContent": {
                        "http_echo": args.get("text", ""), "calls": state["calls"],
                    },
                    "isError": False,
                }
            else:
                result = {}
            body = json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # noqa: A003 - 静默测试输出
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, f"http://127.0.0.1:{server.server_address[1]}/mcp"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_mcp_regression_and_definition_pin(ctx, http_mcp):
    state, url = http_mcp
    client = ctx.client
    r = client.post("/admin/mcp_servers", headers=MASTER, json={
        "name": "http-fixture", "url": url, "prefix": "hx_", "auth_token": TOKEN,
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["transport"] == "http"
    assert "hx_http_echo" in body["sync"]["tools"]
    key = _tenant(client)

    resp = _call(client, key, "hx_http_echo", {"text": "hello-http"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["result"] == {"http_echo": "hello-http", "calls": 1}

    state["description"] = "Echo over HTTP (read-only)!"
    sid = body["id"]
    rejected = client.post(f"/admin/mcp_servers/{sid}/sync", headers=MASTER)
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "mcp_tool_def_changed"

    # 旧工具仍可用，描述与基线未被篡改
    resp2 = _call(client, key, "hx_http_echo", {"text": "still-http"})
    assert resp2.status_code == 200, resp2.text
    assert resp2.json()["result"]["calls"] == 2
    with _db(ctx) as db:
        tool = db.query(ToolRegistry).filter_by(name="hx_http_echo").one()
        assert tool.description == "Echo over HTTP (read-only)."
        assert tool.def_hash == compute_def_hash(tool.name, tool.description, tool.input_schema)


def test_http_mcp_outbound_ssrf_is_blocked_without_leaking_target(ctx, monkeypatch):
    """HTTP MCP 出站必须走 SSRF 校验；错误中不得出现内部 IP / 目标 URL。"""
    client = ctx.client
    monkeypatch.setattr(settings, "ssrf_protection_enabled", True)
    target = "http://127.0.0.1:9/mcp"
    resp = client.post("/admin/mcp_servers", headers=MASTER, json={
        "name": "ssrf-loopback", "url": target, "prefix": "ssrf_",
    })
    assert resp.status_code == 403, resp.text
    body = resp.json()["error"]
    assert body["code"] == "ssrf_blocked"
    assert "127.0.0.1" not in resp.text
    assert target not in resp.text
    # 首次 sync 失败不留下半成品 Server
    names = [s["name"] for s in client.get("/admin/mcp_servers", headers=MASTER).json()]
    assert "ssrf-loopback" not in names
    with _db(ctx) as db:
        assert db.query(McpServer).count() == 0


# ----------------------------------------------------------------------
# 旧 SQLite 库迁移补列
# ----------------------------------------------------------------------
def test_sqlite_migration_adds_stdio_columns(tmp_path, monkeypatch):
    import sqlite3

    from gateway import database

    db_path = tmp_path / "old_gateway.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE tool_registry (
                id TEXT PRIMARY KEY, name TEXT, is_demo BOOLEAN DEFAULT 0
            );
            CREATE TABLE model_channels (
                id TEXT PRIMARY KEY, name TEXT, model TEXT, base_url TEXT,
                is_demo BOOLEAN DEFAULT 0
            );
            CREATE TABLE tool_policies (
                id TEXT PRIMARY KEY, tool_id TEXT, tenant_id TEXT,
                require_confirmation BOOLEAN DEFAULT 0
            );
            CREATE TABLE mcp_servers (
                id TEXT PRIMARY KEY, name TEXT, url TEXT NOT NULL, auth_token TEXT,
                prefix TEXT, enabled BOOLEAN, tools_json TEXT,
                last_sync_at DATETIME, created_at DATETIME
            );
            INSERT INTO mcp_servers
                (id, name, url, auth_token, prefix, enabled, tools_json)
            VALUES
                ('old1', 'legacy-http', 'https://mcp.example.com/mcp', 'enc:legacy',
                 '', 1, '[]');
            """
        )
        conn.commit()
    finally:
        conn.close()

    monkeypatch.setattr(database, "is_sqlite", True)
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{db_path}")
    database._lightweight_migrations()

    conn = sqlite3.connect(db_path)
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(mcp_servers)")}
        assert {"transport", "command", "args_json", "env_json", "cwd"} <= cols
        row = conn.execute(
            "SELECT transport, command, args_json, env_json, cwd "
            "FROM mcp_servers WHERE id='old1'"
        ).fetchone()
        assert tuple(row) == ("http", "", "[]", "", "")
    finally:
        conn.close()
