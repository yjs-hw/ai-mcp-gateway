"""多租户最小闭环：租户管理员只看自己租户的日志与成本。"""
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
    db_url = f"sqlite:///{tmp_path}/test_tenant.db"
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


def _seed_logs(Session, tenant_a, tenant_b):
    from gateway.models import AuditLog

    s = Session()
    for tid, n in ((tenant_a, 2), (tenant_b, 3)):
        for i in range(n):
            s.add(AuditLog(request_id=f"r-{tid}-{i}", tenant_id=tid,
                           path="/v1/chat/completions", method="POST",
                           status_code=200, cost=0.1))
    s.commit()
    s.close()


def test_tenant_admin_scoped_logs_and_cost(ctx):
    client, Session = ctx
    ta = client.post("/admin/tenants", headers=MASTER, json={"name": "租户A"}).json()
    tb = client.post("/admin/tenants", headers=MASTER, json={"name": "租户B"}).json()
    _seed_logs(Session, ta["id"], tb["id"])

    # 未绑定 tenant_id 的租户管理员不允许创建
    assert client.post("/admin/users", headers=MASTER, json={
        "name": "坏管理员", "role": "tenant_admin"
    }).status_code == 400

    created = client.post("/admin/users", headers=MASTER, json={
        "name": "A租户管理员", "role": "tenant_admin", "tenant_id": ta["id"],
    }).json()
    assert created["role"] == "tenant_admin"

    # 会话登录后只看自己的数据
    c2 = TestClient(app)
    c2.post("/admin/auth/login", json={"admin_key": created["admin_key"]})
    logs = c2.get("/admin/logs?limit=100")
    assert logs.status_code == 200
    assert {row["tenant_id"] for row in logs.json()} == {ta["id"]}

    cost = c2.get("/admin/stats/cost?group_by=tenant").json()
    assert cost["total"]["calls"] == 2

    # owner 仍然能看到全部租户
    all_logs = client.get("/admin/logs?limit=100", headers=MASTER).json()
    assert {row["tenant_id"] for row in all_logs} == {ta["id"], tb["id"]}
