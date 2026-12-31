"""双人复核、智能体密级、审计链校验、落盘加密、工具自愈。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.security.audit_chain import link_hash

MASTER = {"X-Admin-Key": "gw-admin-master-key"}
AUDITOR = {"X-Admin-Key": "gw-admin-auditor-key"}


@pytest.fixture()
def ctx(tmp_path):
    db_url = f"sqlite:///{tmp_path}/test_approval.db"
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


def _prepare_tool(client, name="create_order", risk="high", max_level="confidential"):
    tool = client.post("/admin/tools", headers=MASTER, json={
        "name": name, "risk_level": risk,
        "input_schema": {"type": "object", "properties": {"amount": {"type": "number"}}},
    }).json()
    client.put(f"/admin/classified/tool/{tool['id']}", headers=MASTER, json={"max_level": max_level})
    client.put(f"/admin/tools/{tool['id']}/policy", headers=MASTER, json={
        "allowed_actions": "create,cancel", "amount_threshold": 100,
        "rate_limit": 60, "policy_profile": "standard",
    })
    return tool


def test_agent_clearance_enforced(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-agent"}).json()
    agent = client.post("/admin/agents", headers=MASTER, json={
        "name": "密级Agent", "capabilities": ["tools"], "tenant_id": tenant["id"],
    }).json()
    _prepare_tool(client, name="read_doc", risk="low", max_level="confidential")
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})

    # 智能体授权密级 internal，处理 secret 数据 → 403
    r = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "secret",
        "X-Agent-Id": agent["agent_id"], "X-Agent-Key": agent["credential"],
    }, json={"tool": "read_doc", "action": "query", "params": {}})
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "agent_clearance_denied"

    # 提升到 confidential 后不再命中密级拦截（后续可能被策略拦截，但不是 agent_clearance）
    client.put(f"/admin/classified/agent/{agent['agent_id']}", headers=MASTER,
               json={"clearance": "confidential"})
    r2 = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "secret",
        "X-Agent-Id": agent["agent_id"], "X-Agent-Key": agent["credential"],
    }, json={"tool": "read_doc", "action": "query", "params": {}})
    assert not (r2.status_code == 403 and r2.json().get("error", {}).get("code") == "agent_clearance_denied"), r2.text


def test_dual_approval_flow(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-dual"}).json()
    _prepare_tool(client)  # create_order, high risk
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})

    r = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "internal",
    }, json={"tool": "create_order", "action": "create", "params": {"amount": 500}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "human_confirmation_required"
    assert body["approval_required"] is True
    ticket_id = body["approval_id"]
    token = body["confirm_token"]

    # 只有一人批准 → 仍未通过
    r1 = client.post(f"/admin/approvals/{ticket_id}/approve", headers=MASTER)
    assert r1.status_code == 200, r1.text
    assert r1.json()["status"] == "pending"
    # 同一人重复批准 → 409
    assert client.post(f"/admin/approvals/{ticket_id}/approve", headers=MASTER).status_code == 409

    # 第二位管理员
    second = client.post("/admin/users", headers=MASTER, json={"name": "复核员", "role": "admin"}).json()
    second_hdr = {"X-Admin-Key": second["admin_key"]}
    r2 = client.post(f"/admin/approvals/{ticket_id}/approve", headers=second_hdr)
    assert r2.status_code == 200 and r2.json()["status"] == "approved", r2.text

    # 确认执行
    r3 = client.post("/v1/tools/confirm", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "internal",
    }, json={"tool": "create_order", "action": "create", "params": {"amount": 500}, "confirm_token": token, "approval_id": ticket_id})
    assert r3.status_code == 200, r3.text


def test_approval_required_without_ticket(ctx):
    client, _ = ctx
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "t-noap"}).json()
    _prepare_tool(client)
    client.put("/admin/classified", headers=MASTER, json={"enabled": True, "default_level": "internal"})
    body = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "internal",
    }, json={"tool": "create_order", "action": "create", "params": {"amount": 500}}).json()
    r = client.post("/v1/tools/confirm", headers={
        "X-API-Key": tenant["api_key"], "X-Data-Class": "internal",
    }, json={"tool": "create_order", "action": "create", "params": {"amount": 500}, "confirm_token": body["confirm_token"]})
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "approval_required"


def test_audit_chain_verify(ctx):
    client, Session = ctx
    from gateway.models import AuditChainEntry

    p0, p1 = "payload-0", "payload-1"
    l0 = link_hash("genesis", p0)
    l1 = link_hash(l0, p1)
    s = Session()
    s.add(AuditChainEntry(request_id="req-1", seq=0, payload_hash=p0, prev_hash="genesis", link_hash=l0))
    s.add(AuditChainEntry(request_id="req-1", seq=1, payload_hash=p1, prev_hash=l0, link_hash=l1))
    s.commit()
    s.close()

    r = client.get("/admin/audit/verify", headers=MASTER)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and r.json()["checked"] == 2

    # 篡改一条 → 校验失败
    s = Session()
    row = s.query(AuditChainEntry).filter(AuditChainEntry.seq == 1).first()
    row.payload_hash = "tampered"
    s.commit()
    s.close()
    r2 = client.get("/admin/audit/verify", headers=MASTER)
    assert r2.json()["ok"] is False and r2.json()["mismatches"]


def test_db_seal_roundtrip(tmp_path):
    from gateway.security.db_crypt import seal_file, unseal_file

    db = tmp_path / "gw.db"
    db.write_bytes(b"SQLite format 3\x00secret-data" * 10)
    original = db.read_bytes()
    assert seal_file(db, "k-123") is True
    sealed = tmp_path / "gw.db.sealed"
    assert sealed.exists() and not db.exists()
    assert b"secret-data" not in sealed.read_bytes()
    assert unseal_file(sealed, "k-123") is True
    assert db.read_bytes() == original


def test_seed_restores_missing_tools():
    from gateway.seed import DEFAULT_TOOL_SPECS

    names = {s["name"] for s in DEFAULT_TOOL_SPECS}
    # v1.4：默认种子只包含真实工具；旧的本地桩工具不再自动注入
    assert {"calculator", "current_time", "search_news", "list_files",
            "read_text_file", "write_text_file", "search_files"} <= names
    assert not {"query_stock", "create_order", "search_docs"} & names
