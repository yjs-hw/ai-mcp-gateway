"""评测基线：把典型业务场景固定成用例，每次改策略/改判定都跑一遍。

不依赖真实大模型（走工具治理链路），可在 CI 里当回归集：
- 放行 / 拒绝 / 人工确认 / 密级拦截 / 智能体密级 / 未注册工具
"""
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
def env(tmp_path):
    db_url = f"sqlite:///{tmp_path}/eval.db"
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
        tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "eval"}).json()
        for name in ("query_tool", "write_tool", "pay_tool"):
            client.post("/admin/tools", headers=MASTER, json={"name": name, "risk_level": "high"})
        yield client, tenant
    app.dependency_overrides.clear()


def _policy(client, tool, actions, amount=0, profile="basic"):
    tools = client.get("/admin/tools", headers=MASTER).json()
    tid = [t["id"] for t in tools if t["name"] == tool][0]
    client.put(f"/admin/tools/{tid}/policy", headers=MASTER, json={
        "allowed_actions": actions, "amount_threshold": amount,
        "rate_limit": 60, "policy_profile": profile,
    })
    return tid


def call(client, tenant, tool, action="query", params=None, headers=None):
    h = {"X-API-Key": tenant["api_key"]}
    h.update(headers or {})
    return client.post("/v1/tools/call", headers=h,
                       json={"tool": tool, "action": action, "params": params or {}})


def test_baseline_allow_and_deny(env):
    client, tenant = env
    _policy(client, "query_tool", "query")
    r = call(client, tenant, "query_tool")
    assert r.status_code == 200 and "result" in r.json()

    _policy(client, "write_tool", "create")
    r = call(client, tenant, "write_tool", action="delete")
    assert r.status_code == 403 and r.json()["error"]["code"] == "tool_denied"


def test_baseline_human_confirm(env):
    client, tenant = env
    _policy(client, "pay_tool", "create", amount=100)
    r = call(client, tenant, "pay_tool", action="create", params={"amount": 500})
    assert r.status_code == 200
    assert r.json()["status"] == "human_confirmation_required"


def test_baseline_fintech_readonly(env):
    client, tenant = env
    _policy(client, "write_tool", "create", profile="fintech")
    r = call(client, tenant, "write_tool", action="create")
    assert r.status_code == 403 and "fintech" in r.json()["error"]["message"]


def test_baseline_classified_and_agent(env):
    client, tenant = env
    tid = _policy(client, "query_tool", "query")
    client.put(f"/admin/classified/tool/{tid}", headers=MASTER, json={"max_level": "internal"})
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})
    r = call(client, tenant, "query_tool", headers={"X-Data-Class": "secret"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "classification_denied"

    agent = client.post("/admin/agents", headers=MASTER, json={
        "name": "eval-agent", "tenant_id": tenant["id"],
    }).json()
    r = call(client, tenant, "query_tool", headers={
        "X-Data-Class": "internal", "X-Agent-Id": agent["agent_id"],
        "X-Agent-Key": agent["credential"],
    })
    assert r.status_code != 403 or r.json()["error"]["code"] != "agent_clearance_denied"


def test_baseline_unknown_tool(env):
    client, tenant = env
    r = call(client, tenant, "not_exists")
    assert r.status_code == 404 and r.json()["error"]["code"] == "tool_not_registered"
