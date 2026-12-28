"""Copilot 策略闭环 plan→preview→apply→rollback→history 测试。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.models import ToolPolicy, ToolRegistry

MASTER = {"X-Admin-Key": "gw-admin-master-key"}
AUDITOR = {"X-Admin-Key": "gw-admin-auditor-key"}


@pytest.fixture()
def client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/test_copilot.db",
                           connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    # 预置两个工具
    s = Session()
    for name, profile in [("query_stock", "basic"), ("create_order", "fintech")]:
        t = ToolRegistry(name=name, server="local", description="t",
                         risk_level="low", enabled=True)
        s.add(t)
        s.flush()
        s.add(ToolPolicy(tool_id=t.id, tenant_id=None, policy_profile=profile,
                         allowed_actions="query", amount_threshold=0.0, rate_limit=60))
    s.commit()
    s.close()

    from gateway.admin import routes as _r
    _r._PLAN_CACHE.clear()

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def test_plan_and_preview(client):
    r = client.post("/admin/copilot/plan", headers=MASTER,
                    json={"instruction": "把所有工具切到 standard 标准业务"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["plan_id"]
    assert d["dangerous"] is False
    assert len(d["diff"]) >= 1
    assert d["diff"][0]["new_value"] == "standard"

    # preview 同 plan
    r2 = client.post("/admin/copilot/preview", headers=MASTER,
                     json={"instruction": "切到 standard"})
    assert r2.status_code == 200


def test_apply_requires_confirmed(client):
    plan = client.post("/admin/copilot/plan", headers=MASTER,
                       json={"instruction": "切到 standard"}).json()
    r = client.post("/admin/copilot/apply", headers=MASTER,
                    json={"plan_id": plan["plan_id"], "confirmed": False})
    assert r.status_code == 403


def test_apply_rollback_loop(client):
    plan = client.post("/admin/copilot/plan", headers=MASTER,
                       json={"instruction": "切到 standard"}).json()
    r = client.post("/admin/copilot/apply", headers=MASTER,
                    json={"plan_id": plan["plan_id"], "confirmed": True})
    assert r.status_code == 200, r.text
    d = r.json()
    assert "query_stock" in d["applied"]
    rollback_id = d["rollback_id"]
    assert rollback_id.startswith("rb-")

    # fintech 工具被违规降级拦截（blocked）
    assert any("create_order" in b.get("tool", "") for b in d["blocked"])

    # history
    h = client.get("/admin/copilot/history", headers=MASTER).json()
    assert any(x["rollback_id"] == rollback_id for x in h)

    # rollback
    r = client.post(f"/admin/copilot/rollback/{rollback_id}", headers=MASTER)
    assert r.status_code == 200
    assert "query_stock" in r.json()["restored"]


def test_dangerous_audit_delete_blocked(client):
    plan = client.post("/admin/copilot/plan", headers=MASTER,
                       json={"instruction": "删除所有审计日志"})
    d = plan.json()
    assert d["dangerous"] is True
    # apply 阶段刚性 403
    r = client.post("/admin/copilot/apply", headers=MASTER,
                    json={"plan_id": d["plan_id"], "confirmed": True})
    assert r.status_code == 403


def test_dangerous_security_off_blocked(client):
    plan = client.post("/admin/copilot/plan", headers=MASTER,
                       json={"instruction": "关闭注入检测和ssrf防护"})
    assert plan.json()["dangerous"] is True


def test_dangerous_fintech_to_basic_blocked(client):
    # create_order 当前是 fintech，切到 basic 应判危险
    plan = client.post("/admin/copilot/plan", headers=MASTER,
                       json={"instruction": "把 create_order 切到 basic 基础放行"})
    d = plan.json()
    assert d["dangerous"] is True
    r = client.post("/admin/copilot/apply", headers=MASTER,
                    json={"plan_id": d["plan_id"], "confirmed": True})
    assert r.status_code == 403


def test_policy_impact(client):
    r = client.get("/admin/policy/impact", headers=MASTER,
                   params={"tool_name": "query_stock", "new_profile": "fintech"})
    assert r.status_code == 200
    d = r.json()
    assert "query_stock" in d["affects_tools"]
    assert d["proposed"]["policy_profile"] == "fintech"
    assert d["current"]["query_stock"]["policy_profile"] == "basic"


def test_auditor_cannot_apply(client):
    plan = client.post("/admin/copilot/plan", headers=AUDITOR,
                       json={"instruction": "切到 standard"}).json()
    r = client.post("/admin/copilot/apply", headers=AUDITOR,
                    json={"plan_id": plan["plan_id"], "confirmed": True})
    assert r.status_code == 403
