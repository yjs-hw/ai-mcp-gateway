"""MCP Server 端点：initialize / tools/list / tools/call 与治理链路。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_mcp.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def rpc(client, method, params=None, headers=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body, headers=headers or {})


def test_initialize_and_protocol(ctx):
    client = ctx
    r = rpc(client, "initialize", {"protocolVersion": "2025-06-18"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["result"]["protocolVersion"] == "2025-06-18"
    assert "tools" in d["result"]["capabilities"]
    assert d["result"]["serverInfo"]["name"] == "ai-gateway"


def test_tools_list_requires_key(ctx):
    client = ctx
    assert rpc(client, "tools/list").json()["error"]["code"] == -32001

    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-mcp"}).json()
    tool = client.post("/admin/tools", headers=MASTER, json={"name": "echo", "description": "回显"}).json()
    assert tool["name"] == "echo"
    r = rpc(client, "tools/list", headers={"X-API-Key": tenant["api_key"]})
    names = [t["name"] for t in r.json()["result"]["tools"]]
    assert "echo" in names


def test_tools_call_goes_through_policy(ctx):
    client = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-call"}).json()
    client.post("/admin/tools", headers=MASTER, json={"name": "echo"})
    hdr = {"X-API-Key": tenant["api_key"]}

    r = rpc(client, "tools/call", {"name": "echo", "arguments": {}}, hdr)
    body = r.json()
    assert "result" in body, body
    assert body["result"]["isError"] is False

    # 动作不允许 → 治理链路返回错误
    r2 = rpc(client, "tools/call", {"name": "echo", "arguments": {"action": "delete"}}, hdr)
    assert r2.json()["error"]["code"] == -32000
    assert "动作不允许" in r2.json()["error"]["message"]


def test_notification_returns_202(ctx):
    client = ctx
    r = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r.status_code == 202
