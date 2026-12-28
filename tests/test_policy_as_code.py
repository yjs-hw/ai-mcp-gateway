"""策略即代码：导出、diff、落库。"""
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
    db_url = f"sqlite:///{tmp_path}/test_pac.db"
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
    client.post("/admin/tools", headers=MASTER, json={"name": "echo"})
    client.post("/admin/channels", headers=MASTER, json={
        "name": "内网模型", "provider": "openai", "model": "m",
        "base_url": "http://127.0.0.1:8000/v1", "api_key": "sk-x",
    })
    client.post("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})


def test_export_plan_apply(ctx):
    client = ctx
    _setup(client)
    bundle = client.get("/admin/policy/export", headers=MASTER).json()
    assert bundle["version"] == 1
    assert any(t["name"] == "echo" for t in bundle["tools"])

    # 改两处：echo 提级 + 通道密级
    for t in bundle["tools"]:
        if t["name"] == "echo":
            t["max_level"] = "confidential"
            t["rate_limit"] = 5
    for c in bundle["channels"]:
        if c["name"] == "内网模型":
            c["max_level"] = "secret"

    plan = client.post("/admin/policy/bundle/plan", headers=MASTER, json=bundle).json()
    assert plan["count"] == 3
    fields = {(c["name"], c["field"]) for c in plan["changes"]}
    assert ("echo", "max_level") in fields
    assert ("内网模型", "max_level") in fields

    r = client.post("/admin/policy/bundle/apply", headers=MASTER, json=bundle)
    assert r.status_code == 200, r.text
    after = client.get("/admin/classified", headers=MASTER).json()
    tool = [t for t in after["tools"] if t["name"] == "echo"][0]
    channel = [c for c in after["channels"] if c["name"] == "内网模型"][0]
    assert tool["max_level"] == "confidential"
    assert channel["max_level"] == "secret"

    # 再 plan 应为 0 差异（幂等）
    plan2 = client.post("/admin/policy/bundle/plan", headers=MASTER, json=bundle).json()
    assert plan2["count"] == 0


def test_policy_requires_admin(ctx):
    client = ctx
    assert client.post("/admin/policy/bundle/plan", json={}).status_code == 401
    assert client.post("/admin/policy/bundle/apply", headers=AUDITOR, json={}).status_code == 403
