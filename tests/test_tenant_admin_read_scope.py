"""tenant_admin 读范围回归：只能读本租户数据，全局配置/运维视图一律 403。"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.models import (
    AgentRegistry,
    ApprovalTicket,
    AuditLog,
    Feedback,
    TaskRecord,
)
from gateway.timeutil import utcnow

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/tenant_read_scope.db"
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

    app = _app()
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, Session
    app.dependency_overrides.clear()


def _app():
    from gateway.main import app

    return app


def _seed_tenant_data(Session, tenant_a: str, tenant_b: str) -> None:
    db = Session()
    now = utcnow()
    for tid, suffix, calls in ((tenant_a, "a", 2), (tenant_b, "b", 3)):
        for i in range(calls):
            db.add(AuditLog(
                request_id=f"readscope-{suffix}-{i}",
                tenant_id=tid,
                app_id=f"app-{suffix}",
                provider="deepseek" if suffix == "a" else "openai",
                model=f"model-{suffix}",
                path="/v1/chat/completions",
                method="POST",
                status_code=200,
                latency_ms=10.0,
                tokens_input=10,
                tokens_output=5,
                cost=0.1,
                is_cache_hit=False,
                created_at=now,
            ))
    db.add(Feedback(request_id="fb-a", tenant_id=tenant_a, rating=5, comment="A-only-feedback"))
    db.add(Feedback(request_id="fb-b", tenant_id=tenant_b, rating=1, comment="B-only-feedback"))
    db.add(ApprovalTicket(
        tool_name="write_text_file", action="write", tenant_id=tenant_a,
        params_hash="a" * 64, request_id="approval-a", status="pending",
        required=2, approvals="[]",
    ))
    db.add(ApprovalTicket(
        tool_name="write_text_file", action="write", tenant_id=tenant_b,
        params_hash="b" * 64, request_id="approval-b", status="pending",
        required=2, approvals="[]",
    ))
    db.add(AgentRegistry(
        agent_id="agent-readscope-a", name="Agent A", tenant_id=tenant_a,
        auth_credential="enc:a", auth_hash="hash-a", status="online",
    ))
    db.add(AgentRegistry(
        agent_id="agent-readscope-b", name="Agent B", tenant_id=tenant_b,
        auth_credential="enc:b", auth_hash="hash-b", status="online",
    ))
    db.add(TaskRecord(
        task_id="task-readscope-a", tenant_id=tenant_a,
        target_agent_id="agent-readscope-a", skill="calc", title="Task A",
        state="submitted",
    ))
    db.add(TaskRecord(
        task_id="task-readscope-b", tenant_id=tenant_b,
        target_agent_id="agent-readscope-b", skill="calc", title="Task B",
        state="submitted",
    ))
    db.commit()
    db.close()


def _make_tenant_admin(client: TestClient, tenant_id: str, name: str) -> TestClient:
    created = client.post("/admin/users", headers=MASTER, json={
        "name": name, "role": "tenant_admin", "tenant_id": tenant_id,
    })
    assert created.status_code == 200, created.text
    c2 = TestClient(_app())
    login = c2.post("/admin/auth/login", json={"admin_key": created.json()["admin_key"]})
    assert login.status_code == 200, login.text
    return c2


def test_tenant_admin_global_reads_are_forbidden(ctx):
    client, _ = ctx
    ta = client.post("/admin/tenants", headers=MASTER, json={"name": "只读范围A"}).json()
    c2 = _make_tenant_admin(client, ta["id"], "A只读管理员")

    me = c2.get("/admin/auth/me")
    assert me.status_code == 200 and me.json()["role"] == "tenant_admin", me.text

    denied_gets = [
        "/admin/channels",
        "/admin/tools",
        "/admin/mcp_servers",
        "/admin/users",
        "/admin/dashboard",
        "/admin/overview",
        "/admin/classified",
        "/admin/policy/export",
        "/admin/audit/verify",
        "/admin/selfcheck",
        "/admin/security/encryption",
        "/admin/profiles",
        "/admin/profile",
        "/admin/copilot/history",
        "/admin/policy/impact",
        "/admin/mode",
        "/admin/otel/spans",
        "/admin/compat",
        "/admin/onboarding/scenarios",
        "/admin/readiness",
        "/admin/privacy/summary",
        "/admin/isolation/report",
        "/admin/profile/preview?profile=basic",
        "/admin/profile/history",
    ]
    for path in denied_gets:
        resp = c2.get(path)
        assert resp.status_code == 403, (path, resp.status_code, resp.text[:200])
        assert resp.json()["error"]["code"] == "rbac_forbidden", (path, resp.text[:200])

    # 只读型 POST（全局策略/路由/套餐预览）同样拒绝
    for path, body in (
        ("/admin/route/explain", {"model": "auto"}),
        ("/admin/policy/bundle/plan", {}),
        ("/admin/copilot/plan", {"instruction": "把所有工具切到 standard"}),
        ("/admin/policy/impact", None),
        ("/admin/profile/recommend", {}),
    ):
        if body is None:
            continue
        resp = c2.post(path, json=body)
        assert resp.status_code == 403, (path, resp.status_code, resp.text[:200])
        assert resp.json()["error"]["code"] == "rbac_forbidden", (path, resp.text[:200])


def test_tenant_admin_sees_only_own_tenant_data(ctx):
    client, Session = ctx
    ta = client.post("/admin/tenants", headers=MASTER, json={"name": "数据隔离A"}).json()
    tb = client.post("/admin/tenants", headers=MASTER, json={"name": "数据隔离B"}).json()
    _seed_tenant_data(Session, ta["id"], tb["id"])

    # 应用：A/B 各一个
    app_a = client.post("/admin/apps", headers=MASTER, json={
        "tenant_id": ta["id"], "name": "App A", "permissions": "chat,tools",
    })
    app_b = client.post("/admin/apps", headers=MASTER, json={
        "tenant_id": tb["id"], "name": "App B", "permissions": "chat,tools",
    })
    assert app_a.status_code == 200, app_a.text
    assert app_b.status_code == 200, app_b.text

    c2 = _make_tenant_admin(client, ta["id"], "A数据管理员")

    tenants = c2.get("/admin/tenants")
    assert tenants.status_code == 200
    assert {t["id"] for t in tenants.json()} == {ta["id"]}
    assert all(t["api_key"] != ta["api_key"] for t in tenants.json())

    apps = c2.get("/admin/apps")
    assert apps.status_code == 200
    assert {a["tenant_id"] for a in apps.json()} == {ta["id"]}
    assert {a["name"] for a in apps.json()} == {"App A"}
    assert all("…" in a["app_key"] for a in apps.json())

    logs = c2.get("/admin/logs?limit=100")
    assert logs.status_code == 200
    assert {row["tenant_id"] for row in logs.json()} == {ta["id"]}
    assert {row["request_id"] for row in logs.json()} == {
        "readscope-a-0", "readscope-a-1",
    }

    cost = c2.get("/admin/stats/cost?group_by=tenant")
    assert cost.status_code == 200
    assert cost.json()["total"]["calls"] == 2
    assert {item["key"] for item in cost.json()["items"]} == {ta["id"]}

    billing = c2.get("/admin/billing")
    assert billing.status_code == 200
    assert {row["tenant_id"] for row in billing.json()} == {ta["id"]}
    assert {row["model"] for row in billing.json()} == {"model-a"}

    billing_csv = c2.get("/admin/billing/export.csv")
    assert billing_csv.status_code == 200
    assert ta["id"] in billing_csv.text and tb["id"] not in billing_csv.text

    audit_csv = c2.get("/admin/audit/export.csv")
    assert audit_csv.status_code == 200
    assert ",app-a," in audit_csv.text and ",app-b," not in audit_csv.text

    approvals = c2.get("/admin/approvals")
    assert approvals.status_code == 200
    assert {r["tenant_id"] for r in approvals.json()} == {ta["id"]}
    assert {r["request_id"] for r in approvals.json()} == {"approval-a"}

    agents = c2.get("/admin/agents")
    assert agents.status_code == 200
    assert {a["agent_id"] for a in agents.json()} == {"agent-readscope-a"}
    assert all(a["tenant_id"] == ta["id"] for a in agents.json())
    assert all("enc:a" not in str(a) and "enc:b" not in str(a) for a in agents.json())

    fb = c2.get("/admin/feedback/summary")
    assert fb.status_code == 200
    assert fb.json()["count"] == 1
    assert [r["comment"] for r in fb.json()["recent"]] == ["A-only-feedback"]

    value = c2.get("/admin/ai-value?days=7")
    assert value.status_code == 200
    assert value.json()["requests"] == 2
    assert value.json()["feedback_count"] == 1
    assert {m["model"] for m in value.json()["top_models"]} == {"model-a"}

    tasks = c2.get("/admin/tasks")
    assert tasks.status_code == 200
    assert {t["task_id"] for t in tasks.json()} == {"task-readscope-a"}

    own_task = c2.get("/admin/tasks/task-readscope-a")
    assert own_task.status_code == 200
    other_task = c2.get("/admin/tasks/task-readscope-b")
    assert other_task.status_code == 404

    # 同一数据，owner 仍可看到全部租户
    owner_tenants = client.get("/admin/tenants", headers=MASTER)
    assert {t["id"] for t in owner_tenants.json()} >= {ta["id"], tb["id"]}
    owner_tasks = client.get("/admin/tasks", headers=MASTER)
    assert {t["task_id"] for t in owner_tasks.json()} >= {
        "task-readscope-a", "task-readscope-b",
    }
    owner_channels = client.get("/admin/channels", headers=MASTER)
    assert owner_channels.status_code == 200


def test_tenant_admin_missing_tenant_binding_is_denied_not_wide_open():
    from gateway.admin.routes import _tenant_admin_scope
    from gateway.errors import GatewayError

    with pytest.raises(GatewayError) as exc:
        _tenant_admin_scope({"role": "tenant_admin"})
    assert exc.value.status_code == 403
