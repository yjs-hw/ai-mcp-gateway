"""企业级收尾：登录限流、TOTP、租户管理员边界、成本归因。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway import auth_session, totp
from gateway.database import Base, get_db
from gateway.main import app

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_ent.db"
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
    auth_session._fails.clear()


def test_login_rate_limit(ctx):
    client, _ = ctx
    for _ in range(5):
        r = client.post("/admin/auth/login", json={"admin_key": "bad-key"})
        assert r.status_code == 401
    r = client.post("/admin/auth/login", json={"admin_key": "bad-key"})
    assert r.status_code == 429
    assert r.json()["error"]["code"] == "login_locked"


def test_totp_full_flow(ctx):
    client, _ = ctx
    created = client.post("/admin/users", headers=MASTER, json={"name": "李四", "role": "admin"}).json()
    client.post("/admin/auth/login", json={"admin_key": created["admin_key"]})
    client.post("/admin/auth/password", json={"new_password": "Passw0rd!"})

    setup = client.post("/admin/auth/totp/setup")
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    assert setup.json()["uri"].startswith("otpauth://totp/")

    code = totp.code_at(secret)
    r = client.post("/admin/auth/totp/enable", json={"code": code})
    assert r.status_code == 200, r.text

    client.post("/admin/auth/logout")
    # 不带动态码 → 401
    assert client.post("/admin/auth/login", json={"name": "李四", "password": "Passw0rd!"}).status_code == 401
    # 错码 → 401
    assert client.post("/admin/auth/login", json={
        "name": "李四", "password": "Passw0rd!", "totp": "000000"
    }).status_code == 401
    # 正确码 → 200
    r = client.post("/admin/auth/login", json={
        "name": "李四", "password": "Passw0rd!", "totp": totp.code_at(secret)
    })
    assert r.status_code == 200 and r.json()["actor"]["name"] == "李四"


def test_tenant_admin_boundary(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-bound"}).json()
    created = client.post("/admin/users", headers=MASTER, json={
        "name": "租户管理员", "role": "tenant_admin", "tenant_id": tenant["id"]
    }).json()
    client.post("/admin/auth/login", json={"admin_key": created["admin_key"]})
    # 全局资源不能动
    assert client.post("/admin/tenants", json={"name": "t-new"}).status_code == 403
    assert client.post("/admin/users", json={"name": "x"}).status_code == 403
    # 当前 tenant_admin 没有按租户开放的写接口，默认拒绝全部写入
    assert client.put("/admin/classified", json={"enabled": False}).status_code == 403


def test_cost_stats(ctx):
    client, _ = ctx
    r = client.get("/admin/stats/cost?group_by=tool&hours=24", headers=MASTER)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["group_by"] == "tool" and "total" in d and "items" in d
    assert d["total"]["calls"] == 0
