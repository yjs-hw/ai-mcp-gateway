"""v1.4 个人 MCP Harness：真实工作区、真实工具、stdio 桥测试。"""
import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.config import settings
from gateway.database import Base, get_db
from gateway.main import app
from gateway.mcp.executor import execute_tool, preview_tool_change
from gateway.models import (
    ModelChannel,
    Tenant,
    ToolPolicy,
    ToolRegistry,
)
from gateway.security.crypto import encrypt_token


# ----------------------------------------------------------------------
# stdio 桥的 mock HTTP 对端（只用来验证桥的转发，不参与产品数据展示）
# ----------------------------------------------------------------------
bridge_mock = FastAPI()


@bridge_mock.post("/mcp")
async def bridge_mock_mcp(request: Request):
    msg = await request.json()
    method = msg.get("method")
    rid = msg.get("id")
    if method == "notifications/initialized":
        return Response(status_code=202)
    if method == "initialize":
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2025-06-18",
            "serverInfo": {"name": "bridge-test", "version": "1.0"},
            "capabilities": {"tools": {}},
        }})
    if method == "tools/list":
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {
            "tools": [{"name": "echo", "description": "echo"}],
        }})
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "nope"}})


def _start_bridge_mock():
    server = uvicorn.Server(uvicorn.Config(bridge_mock, host="127.0.0.1", port=8815, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        try:
            httpx.get("http://127.0.0.1:8815/docs", timeout=1)
            return server
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    return server


@pytest.fixture(scope="module")
def client():
    server = _start_bridge_mock()
    engine = create_engine("sqlite:///./test_personal_v14.db", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    tenant = Tenant(name="我的个人空间", api_key=encrypt_token("gwtest-v14"), secret=encrypt_token("sec"),
                    rate_limit=1000, desensitize_enabled=False)
    channel_ok = ModelChannel(
        name="我的真实模型", provider="openai", model="real-model",
        capabilities="chat", base_url="http://127.0.0.1:9/v1",
        api_key=encrypt_token("sk-real-test-key"), cost_input=0.001, cost_output=0.002,
    )
    channel_demo = ModelChannel(
        name="演示通道", provider="openai", model="mock-chat",
        capabilities="chat", base_url="http://127.0.0.1:9000/v1",
        api_key=encrypt_token("k"), is_demo=True,
    )
    channel_placeholder = ModelChannel(
        name="待配置通道", provider="deepseek", model="deepseek-chat",
        capabilities="chat", base_url="https://api.deepseek.com",
        api_key=encrypt_token("REPLACE_WITH_REAL_KEY"),
    )
    calc = ToolRegistry(
        name="calculator", description="真实计算器", risk_level="low", is_demo=False,
        input_schema=json.dumps({"type": "object", "properties": {"expression": {"type": "string"}}}),
    )
    writer = ToolRegistry(
        name="write_text_file", description="写文件", risk_level="medium", is_demo=False,
        input_schema=json.dumps({"type": "object", "properties": {
            "path": {"type": "string"}, "content": {"type": "string"}}}),
    )
    demo = ToolRegistry(
        name="query_stock", description="旧演示股票", risk_level="low", is_demo=True,
        input_schema=json.dumps({"type": "object", "properties": {"code": {"type": "string"}}}),
    )
    db = Session()
    db.add_all([tenant, channel_ok, channel_demo, channel_placeholder, calc, writer, demo])
    db.flush()
    db.add_all([
        ToolPolicy(tool_id=calc.id, allowed_actions="calc", rate_limit=120),
        ToolPolicy(tool_id=writer.id, allowed_actions="write,append", rate_limit=30,
                   require_confirmation=True),
        ToolPolicy(tool_id=demo.id, allowed_actions="query", rate_limit=60),
    ])
    tenant_id = tenant.id
    db.commit()
    db.close()

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        c.tenant_id = tenant_id
        yield c
    app.dependency_overrides.clear()
    server.should_exit = True


H = {"Authorization": "Bearer gwtest-v14", "Content-Type": "application/json"}


def test_workspace_shows_only_real_state(client):
    r = client.get("/v1/workspace", headers=H)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["identity"]["tenant"] == "我的个人空间"
    assert d["mcp"]["url"].endswith("/mcp")
    assert d["mcp"]["bridge"]["available"] is True
    assert d["mcp"]["bridge"]["script"].endswith("mcp_bridge.py")
    names = [t["name"] for t in d["tools"]]
    assert "calculator" in names and "write_text_file" in names
    assert "query_stock" not in names
    assert d["hidden"]["demo_tools"] == 1
    assert d["hidden"]["demo_channels"] == 1
    assert [m["value"] for m in d["model_options"]] == ["real-model"]
    states = {m["model"]: m["state"] for m in d["models"]}
    assert states["real-model"] == "ready"
    assert states["mock-chat"] == "demo"
    assert states["deepseek-chat"] == "unconfigured"
    assert d["ready"]["model"] is True
    assert any("演示" in w for w in d["warnings"])


def test_tools_endpoint_hides_demo_and_mcp_list_too(client):
    r = client.get("/v1/tools", headers=H)
    assert r.status_code == 200
    names = [t["name"] for t in r.json()["tools"]]
    assert "calculator" in names and "query_stock" not in names

    init = client.post("/mcp", headers=H, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"},
    })
    assert init.status_code == 200
    r = client.post("/mcp", headers=H, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert r.status_code == 200
    assert "calculator" in [t["name"] for t in r.json()["result"]["tools"]]
    assert "query_stock" not in [t["name"] for t in r.json()["result"]["tools"]]


def test_real_local_tools_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "personal_workspace_dir", str(tmp_path / "ws"))
    w = asyncio.run(execute_tool("write_text_file", {"path": "notes/todo.md", "content": "第一行 任务A\n第二行 任务B\n"}))
    assert w["bytes_written"] > 0
    assert (tmp_path / "ws" / "notes" / "todo.md").read_text(encoding="utf-8").startswith("第一行")
    lst = asyncio.run(execute_tool("list_files", {}))
    assert any(e["path"] == "notes" for e in lst["entries"])
    rd = asyncio.run(execute_tool("read_text_file", {"path": "notes/todo.md"}))
    assert "任务A" in rd["content"]
    se = asyncio.run(execute_tool("search_files", {"query": "任务B"}))
    assert se["count"] == 1 and se["matches"][0]["line"] == 2
    bad = asyncio.run(execute_tool("read_text_file", {"path": "../../etc/passwd"}))
    assert "越界" in bad["error"]
    now = asyncio.run(execute_tool("current_time", {}))
    assert "iso" in now and "timezone" in now


def test_bridge_is_real_stdio_proxy():
    bridge = Path(__file__).resolve().parents[1] / "gateway" / "mcp_bridge.py"
    lines = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ]) + "\n"
    env = dict(os.environ)
    env.update({"GW_MCP_URL": "http://127.0.0.1:8815/mcp", "GW_MCP_API_KEY": "test-key"})
    proc = subprocess.run(
        [sys.executable, str(bridge)],
        input=lines, text=True, capture_output=True, timeout=40, env=env,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert proc.returncode == 0, proc.stderr
    out = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert [x["id"] for x in out] == [1, 2]
    assert out[0]["result"]["serverInfo"]["name"] == "bridge-test"
    assert out[1]["result"]["tools"][0]["name"] == "echo"


def test_write_approval_preview_is_real_diff(tmp_path, monkeypatch):
    """审批卡预览来自真实文件 diff；不支持预览的工具返回 None。"""
    monkeypatch.setattr(settings, "personal_workspace_dir", str(tmp_path / "ws"))
    asyncio.run(execute_tool("write_text_file", {"path": "a.txt", "content": "hello\nworld\n"}))
    pv = asyncio.run(preview_tool_change(
        "write_text_file", "write", {"path": "a.txt", "content": "hello\nAI gateway\n"}
    ))
    assert pv and pv["available"] is True
    assert "-world" in pv["diff"] and "+AI gateway" in pv["diff"]
    assert asyncio.run(preview_tool_change("calculator", "calc", {"expression": "1+1"})) is None


def test_write_tool_confirmation_returns_real_diff_and_executes(client, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "personal_workspace_dir", str(tmp_path / "ws"))
    tid = str(client.tenant_id)
    asyncio.run(execute_tool(
        "write_text_file", {"path": "note.txt", "content": "old line\n"}, tenant_id=tid
    ))
    r = client.post("/v1/tools/call", headers=H, json={
        "tool": "write_text_file", "action": "write",
        "params": {"path": "note.txt", "content": "new line\n"},
    })
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["status"] == "human_confirmation_required"
    assert d["preview"]["available"] is True
    assert "-old line" in d["preview"]["diff"] and "+new line" in d["preview"]["diff"]
    token = d["confirm_token"]
    r2 = client.post("/v1/tools/confirm", headers=H, json={
        "tool": "write_text_file", "action": "write",
        "params": {"path": "note.txt", "content": "new line\n"},
        "confirm_token": token,
    })
    assert r2.status_code == 200, r2.text
    assert (tmp_path / "ws" / "tenants" / tid / "note.txt").read_text(encoding="utf-8") == "new line\n"
