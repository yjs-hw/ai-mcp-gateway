"""MCP 客户端侧：外部 Server 注册、工具发现、转发调用。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.mcp import client as mcp_client

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    db_url = f"sqlite:///{tmp_path}/test_mcp_client.db"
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

    async def fake_fetch(url, token=""):
        # 明确声明只读：v1.6 起未声明 readOnlyHint 的外部工具按高风险要求人工确认
        return [{
            "name": "translate",
            "description": "翻译",
            "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": True},
        }]

    async def fake_call(url, token, name, arguments):
        return {"translated": arguments.get("text", ""), "by": name}

    monkeypatch.setattr(mcp_client, "fetch_tools", fake_fetch)
    monkeypatch.setattr(mcp_client, "call_remote", fake_call)

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    mcp_client._ROUTES.clear()


def test_register_sync_and_call(ctx):
    client = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-ext"}).json()

    r = client.post("/admin/mcp_servers", headers=MASTER, json={
        "name": "外部翻译", "url": "https://mcp.example.com/mcp", "prefix": "ext_",
    })
    assert r.status_code == 200, r.text
    assert "ext_translate" in r.json()["sync"]["tools"]

    # 已注册成本地工具，并出现在工具列表
    names = [t["name"] for t in client.get("/admin/tools", headers=MASTER).json()]
    assert "ext_translate" in names

    # 调用 → 转发到外部 server（这里被 monkeypatch 成 fake_call）
    resp = client.post("/v1/tools/call", headers={"X-API-Key": tenant["api_key"]}, json={
        "tool": "ext_translate", "action": "query", "params": {"text": "你好"},
    })
    assert resp.status_code == 200, resp.text
    assert "translated" in resp.text

    # 删除 → 工具一并清理
    sid = r.json()["id"]
    assert client.delete(f"/admin/mcp_servers/{sid}", headers=MASTER).status_code == 200
    names2 = [t["name"] for t in client.get("/admin/tools", headers=MASTER).json()]
    assert "ext_translate" not in names2


def test_mcp_server_requires_admin_key(ctx):
    client = ctx
    r = client.post("/admin/mcp_servers", json={"name": "x", "url": "https://a/b"})
    assert r.status_code == 401
