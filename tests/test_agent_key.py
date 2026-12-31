"""智能体凭证认证：Agent Key 可直接调用，暂停/越权/伪造均被拒。"""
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
    db_url = f"sqlite:///{tmp_path}/test_agent_key.db"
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


def _setup(client):
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-agent"}).json()
    tool = client.post("/admin/tools", headers=MASTER, json={"name": "echo"}).json()
    client.put(f"/admin/tools/{tool['id']}/policy", headers=MASTER, json={
        "allowed_actions": "query", "amount_threshold": 0, "rate_limit": 60,
        "policy_profile": "basic",
    })
    agent = client.post("/admin/agents", headers=MASTER, json={
        "name": "凭证测试Agent", "capabilities": ["tools"], "budget_limit": 5.0,
        "tenant_id": tenant["id"],
    }).json()
    return agent


def test_agent_key_can_call_and_is_counted(ctx):
    client = ctx
    agent = _setup(client)
    headers = {"X-Agent-Key": agent["credential"]}

    r = client.post("/v1/tools/call", headers=headers,
                    json={"tool": "echo", "action": "query", "params": {}})
    assert r.status_code == 200, r.text

    # 越权动作被拒
    r2 = client.post("/v1/tools/call", headers=headers,
                     json={"tool": "echo", "action": "delete", "params": {}})
    assert r2.status_code == 403 and r2.json()["error"]["code"] == "tool_denied"

    # 调用次数与预算记账
    listing = client.get("/admin/agents", headers=MASTER).json()
    row = [a for a in listing if a["agent_id"] == agent["agent_id"]][0]
    assert row["today_calls"] >= 1


def test_paused_and_bad_keys_rejected(ctx):
    client = ctx
    agent = _setup(client)
    h = {"X-Agent-Key": agent["credential"]}

    client.post(f"/admin/agents/{agent['agent_id']}/pause", headers=MASTER)
    r = client.post("/v1/tools/call", headers=h,
                    json={"tool": "echo", "action": "query", "params": {}})
    assert r.status_code == 401 and r.json()["error"]["code"] == "agent_unauthorized"

    client.post(f"/admin/agents/{agent['agent_id']}/resume", headers=MASTER)
    assert client.post("/v1/tools/call", headers=h,
                       json={"tool": "echo", "action": "query", "params": {}}).status_code == 200

    bad = client.post("/v1/tools/call", headers={"X-Agent-Key": "sk-fake"},
                      json={"tool": "echo", "action": "query", "params": {}})
    assert bad.status_code == 401
