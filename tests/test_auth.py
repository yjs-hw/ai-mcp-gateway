"""企业级登录：会话、角色、审计实名、双人复核身份。"""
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
AUDITOR = {"X-Admin-Key": "gw-admin-auditor-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_auth.db"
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
        yield client, Session
    app.dependency_overrides.clear()


def test_key_login_and_session(ctx):
    client, _ = ctx
    r = client.post("/admin/auth/login", json={"admin_key": "gw-admin-master-key"})
    assert r.status_code == 200, r.text
    assert r.json()["actor"]["name"] == "master"
    assert r.json()["actor"]["role"] == "owner"
    assert "gw_session" in r.cookies or "gw_session" in client.cookies

    # 仅靠 Cookie（不带 X-Admin-Key）即可读
    me = client.get("/admin/auth/me")
    assert me.status_code == 200
    assert me.json()["name"] == "master"
    assert client.get("/admin/classified").status_code == 200


def test_logout_revokes_session(ctx):
    client, _ = ctx
    client.post("/admin/auth/login", json={"admin_key": "gw-admin-master-key"})
    assert client.get("/admin/auth/me").status_code == 200
    client.post("/admin/auth/logout")
    assert client.get("/admin/auth/me").status_code == 401


def test_password_login_and_audit_operator(ctx):
    client, Session = ctx
    created = client.post("/admin/users", headers=MASTER, json={"name": "张三", "role": "admin"}).json()
    # 先用 Key 换会话，再设置密码
    client.post("/admin/auth/login", json={"admin_key": created["admin_key"]})
    r = client.post("/admin/auth/password", json={"new_password": "Passw0rd!"})
    assert r.status_code == 200, r.text
    client.post("/admin/auth/logout")

    r = client.post("/admin/auth/login", json={"name": "张三", "password": "Passw0rd!"})
    assert r.status_code == 200, r.text
    assert r.json()["actor"]["name"] == "张三"

    # 审计实名
    assert client.put("/admin/classified", json={"enabled": False}).status_code == 200
    from gateway.models import AuditLog
    s = Session()
    row = s.query(AuditLog).filter(AuditLog.path == "/admin/classified").order_by(
        AuditLog.created_at.desc()).first()
    s.close()
    assert row is not None and row.operator == "张三"


def test_auditor_session_is_readonly(ctx):
    client, _ = ctx
    r = client.post("/admin/auth/login", json={"admin_key": "gw-admin-auditor-key"})
    assert r.status_code == 200
    assert r.json()["actor"]["role"] == "auditor"
    assert client.get("/admin/classified").status_code == 200
    assert client.put("/admin/classified", json={"enabled": True}).status_code == 403


def test_wrong_password_rejected(ctx):
    client, _ = ctx
    assert client.post("/admin/auth/login", json={"name": "nobody", "password": "x"}).status_code == 401
    assert client.post("/admin/auth/login", json={"admin_key": "wrong-key"}).status_code == 401


def test_dual_approval_by_session_users(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-auth"}).json()
    tool = client.post("/admin/tools", headers=MASTER, json={"name": "pay", "risk_level": "high"}).json()
    client.put(f"/admin/classified/tool/{tool['id']}", headers=MASTER, json={"max_level": "confidential"})
    client.put(f"/admin/tools/{tool['id']}/policy", headers=MASTER, json={
        "allowed_actions": "create", "amount_threshold": 100,
        "rate_limit": 60, "policy_profile": "standard",
    })
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})

    body = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "internal",
    }, json={"tool": "pay", "action": "create", "params": {"amount": 500}}).json()
    assert body.get("approval_required") is True
    ticket = body["approval_id"]

    # 两个不同账号批准
    u1 = client.post("/admin/users", headers=MASTER, json={"name": "复核A", "role": "admin"}).json()
    u2 = client.post("/admin/users", headers=MASTER, json={"name": "复核B", "role": "admin"}).json()
    c1 = TestClient(app)
    c1.post("/admin/auth/login", json={"admin_key": u1["admin_key"]})
    r1 = c1.post(f"/admin/approvals/{ticket}/approve")
    assert r1.status_code == 200 and r1.json()["status"] == "pending"
    # 同一账号再批 → 409
    assert c1.post(f"/admin/approvals/{ticket}/approve").status_code == 409

    c2 = TestClient(app)
    c2.post("/admin/auth/login", json={"admin_key": u2["admin_key"]})
    r2 = c2.post(f"/admin/approvals/{ticket}/approve")
    assert r2.status_code == 200 and r2.json()["status"] == "approved"
