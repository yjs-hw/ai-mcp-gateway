"""Admin Agent 注册表 + overview/mode/onboarding 端点测试。"""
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
def client(tmp_path, monkeypatch):
    db_url = f"sqlite:///{tmp_path}/test_admin.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    # 清空 plan 缓存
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


def test_overview_shape(client):
    r = client.get("/admin/overview", headers=MASTER)
    assert r.status_code == 200, r.text
    d = r.json()
    for k in ("running", "privacy_protected", "mode", "storage_engine",
              "today_calls", "budget_used", "budget_limit", "anomaly_count",
              "agents_online", "agents_total", "tools_count", "channels_enabled",
              "security"):
        assert k in d, k
    assert d["running"] is True
    assert d["mode"] in ("portable", "professional")
    assert d["storage_engine"] in ("sqlite", "redis")
    assert set(d["security"].keys()) == {
        "prompt_inject_enabled", "ssrf_protection_enabled",
        "session_budget_enabled", "fingerprint_enabled", "desensitize_enabled",
    }


def test_mode(client):
    r = client.get("/admin/mode", headers=MASTER)
    assert r.status_code == 200
    d = r.json()
    assert "note" in d and d["note"]


def test_agent_lifecycle(client):
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "agent-lifecycle-t"}).json()
    # 注册
    r = client.post("/admin/agents", headers=MASTER, json={
        "name": "测试Agent", "capabilities": ["chat"], "callback_url": "http://127.0.0.1:9/",
        "heartbeat_interval": 30, "budget_limit": 5.0, "risk_level": "low",
        "tenant_id": tenant["id"],
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_id"].startswith("agent-")
    assert body["credential"].startswith("agc-")
    agent_id = body["agent_id"]

    # 列表：凭证掩码
    r = client.get("/admin/agents", headers=MASTER)
    assert r.status_code == 200
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["agent_id"] == agent_id
    assert "agc-" not in rows[0]["credential_masked"]  # 不应暴露明文
    assert rows[0]["status"] == "offline"

    # 心跳：必须携带该 Agent 的凭证（或管理员鉴权）
    r = client.post(f"/admin/agents/{agent_id}/heartbeat", headers={"X-Agent-Key": body["credential"]})
    assert r.status_code == 200
    assert r.json()["status"] == "online"

    # 暂停 / 恢复
    r = client.post(f"/admin/agents/{agent_id}/pause", headers=MASTER)
    assert r.status_code == 200 and r.json()["status"] == "paused"
    r = client.post(f"/admin/agents/{agent_id}/resume", headers=MASTER)
    assert r.status_code == 200 and r.json()["status"] == "online"

    # test_connection（回环，try/except 包裹，不 500）
    r = client.post(f"/admin/agents/{agent_id}/test_connection", headers=MASTER)
    assert r.status_code == 200
    assert "ok" in r.json() and "latency_ms" in r.json()


def test_auditor_cannot_write(client):
    r = client.post("/admin/agents", headers=AUDITOR, json={
        "name": "x", "capabilities": [], "callback_url": "",
        "heartbeat_interval": 60, "budget_limit": 0, "risk_level": "low",
    })
    assert r.status_code == 403
    assert "只读" in r.json()["error"]["message"] or "权限" in r.json()["error"]["message"]


def test_unauthorized_401(client):
    r = client.get("/admin/overview", headers={"X-Admin-Key": "wrong"})
    assert r.status_code == 401
    assert "未登录" in r.json()["error"]["message"]


def test_onboarding_scenarios(client):
    r = client.get("/admin/onboarding/scenarios", headers=MASTER)
    assert r.status_code == 200
    keys = {s["key"] for s in r.json()}
    assert keys == {"gov_query", "cs_ticket", "finance_expense", "ops_orchestrator", "classified_docs"}


def test_onboarding_generate_and_test(client):
    r = client.post("/admin/onboarding/generate", headers=MASTER,
                    json={"scenario": "gov_query", "use_demo_upstream": True})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["agent_id"].startswith("agent-")
    assert d["test_required"] is True
    assert "code_snippet" in d and "X-API-Key" in d["code_snippet"]
    assert d["policy"]["policy_profile"] == "fintech"
    agent_id = d["agent_id"]

    r = client.post("/admin/onboarding/test", headers=MASTER, json={"agent_id": agent_id})
    assert r.status_code == 200
    # v1.4：没有真实模型通道时不再假装“演示调用成功”，而是明确返回失败原因
    body = r.json()
    assert body["ok"] is False
    assert "真实" in body["detail"]


def test_audit_and_billing_csv_export(client):
    """中小企业报账：审计与账单 CSV 导出（含 UTF-8 BOM，Excel 可直接打开）。"""
    from gateway.models import AuditLog

    # 通过依赖覆盖后的会话写一条审计记录
    from gateway.main import app as _app
    override = _app.dependency_overrides.get(get_db)
    assert override is not None
    gen = override()
    s = next(gen)
    try:
        s.add(AuditLog(
            request_id="csvtest-1", tenant_id=1, app_id=None,
            provider="deepseek", model="deepseek-chat", path="/v1/chat/completions",
            method="POST",
            status_code=200, latency_ms=12.3, tokens_input=10, tokens_output=20,
            cost=0.000123, decision="allow",
        ))
        s.commit()
    finally:
        s.close()
        try:
            next(gen)
        except StopIteration:
            pass

    r = client.get("/admin/audit/export.csv", headers=MASTER)
    assert r.status_code == 200, r.text
    assert r.text.startswith("\ufeff")
    assert "时间" in r.text and "deepseek-chat" in r.text and "0.000123" in r.text

    r2 = client.get("/admin/billing/export.csv", headers=MASTER)
    assert r2.status_code == 200
    assert "厂商" in r2.text and "deepseek" in r2.text and "0.000123" in r2.text


def test_v15_readiness_privacy_preview_and_isolation(client):
    """v1.5：五步就绪、隐私摘要、模式预览与隔离体检均来自真实状态。"""
    r = client.get("/admin/readiness", headers=MASTER)
    assert r.status_code == 200, r.text
    d = r.json()
    assert len(d["steps"]) == 5 and d["ready"] is False
    assert [s["key"] for s in d["steps"]] == ["service", "admin", "model", "identity", "chat"]
    assert d["steps"][1]["ok"] is True

    r = client.get("/admin/privacy/summary", headers=MASTER)
    assert r.status_code == 200
    p = r.json()
    assert "retention" in p and "data_flows" in p and "privacy" in p

    r = client.post("/admin/privacy/clear-cache", headers=MASTER)
    assert r.status_code == 200
    assert isinstance(r.json().get("cleared_cache_keys"), int)

    r = client.get("/admin/profile/preview?profile=classified", headers=MASTER)
    assert r.status_code == 200
    pv = r.json()
    assert pv["target"] == "classified" and pv["change_count"] >= 1
    assert any(c["key"] == "classified_mode" and c["after"] is True for c in pv["changes"])

    r = client.get("/admin/isolation/report", headers=MASTER)
    assert r.status_code == 200
    rep = r.json()
    cache_check = next(c for c in rep["checks"] if c["key"] == "cache_scope")
    assert cache_check["status"] == "pass"


def test_v15_personal_access_creates_real_tenant_once(client):
    """管理员一键创建「我的个人空间」：Key 真实可用、密文落库、重复调用幂等。"""
    from gateway.database import get_db
    from gateway.main import app as _app
    from gateway.models import Tenant
    from gateway.security.crypto import token_hash

    r = client.post("/admin/personal/access", headers=MASTER)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["created"] is True
    assert d["tenant_name"] == "我的个人空间"
    assert d["api_key"].startswith("sk-personal-")
    key = d["api_key"]

    # 该 Key 是真实租户 Key：可以直接打开个人工作台接口
    w = client.get("/v1/workspace", headers={"Authorization": f"Bearer {key}"})
    assert w.status_code == 200, w.text
    assert w.json()["identity"]["tenant"] == "我的个人空间"

    # 库里保存的是密文与不可逆哈希，不是刚返回的明文 Key
    gen = _app.dependency_overrides[get_db]()
    s = next(gen)
    try:
        tenant = s.query(Tenant).filter(Tenant.name == "我的个人空间").one()
        assert tenant.api_key.startswith("enc:v2:")
        assert key not in tenant.api_key
        assert tenant.api_key_hash == token_hash(key)
    finally:
        s.close()
        try:
            next(gen)
        except StopIteration:
            pass

    # 幂等：第二次拿回同一个 Key，不重复建租户
    r2 = client.post("/admin/personal/access", headers=MASTER)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["created"] is False
    assert d2["api_key"] == key
    assert d2["tenant_id"] == d["tenant_id"]

    # 未登录 / 只读审计员不能创建或取用 Key
    assert client.post("/admin/personal/access").status_code == 401
    assert client.post("/admin/personal/access", headers=AUDITOR).status_code == 403


def test_v15_profile_history_and_rollback(client):
    """模式切换记录真实前后值、可回滚、回滚可再次回滚，并写审计。"""
    from gateway import classified, profiles
    from gateway.config import settings
    from gateway.database import get_db
    from gateway.main import app as _app
    from gateway.models import AuditLog

    gen = _app.dependency_overrides[get_db]()
    s = next(gen)
    before = profiles.active_profile_code(s)
    try:
        r = client.post("/admin/profile/apply", headers=MASTER,
                        json={"profile": "classified", "confirm": True})
        assert r.status_code == 200, r.text
        applied = r.json()
        assert applied["profile"]["code"] == "classified"
        assert applied["previous"] == before
        assert applied["rollback_id"].startswith("pr-")
        assert settings.classified_mode is True and settings.cache_enabled is False

        s.expire_all()
        assert classified.is_enabled(s) is True

        h = client.get("/admin/profile/history", headers=MASTER)
        assert h.status_code == 200, h.text
        items = h.json()["items"]
        top = items[0]
        assert top["rollback_id"] == applied["rollback_id"]
        assert top["action"] == "apply"
        assert top["from_profile"] == before and top["to_profile"] == "classified"
        assert top["operator"] == "master" and top["time"].endswith("Z")
        assert any(
            c["key"] == "cache_enabled" and c["before"] is True and c["after"] is False
            for c in top["changes"]
        )
        assert client.get("/admin/profile/history").status_code == 401

        rb = client.post(f"/admin/profile/rollback/{applied['rollback_id']}", headers=MASTER)
        assert rb.status_code == 200, rb.text
        rolled = rb.json()
        assert rolled["restored"] is True and rolled["to_profile"] == before
        assert rolled["previous_rollback_id"] == applied["rollback_id"]
        assert rolled["rollback_id"] != applied["rollback_id"]
        assert settings.classified_mode is False and settings.cache_enabled is True

        s.expire_all()
        assert classified.is_enabled(s) is False
        assert profiles.active_profile_code(s) == before
        audits = s.query(AuditLog).filter(
            AuditLog.path.like("/admin/profile/rollback/%")
        ).all()
        assert audits and audits[-1].tool_action == "rollback"

        h2 = client.get("/admin/profile/history", headers=MASTER)
        top2 = h2.json()["items"][0]
        assert top2["action"] == "rollback"
        assert top2["source_rollback_id"] == applied["rollback_id"]
        assert any(
            c["key"] == "cache_enabled" and c["before"] is False and c["after"] is True
            for c in top2["changes"]
        )

        # 回滚本身也有快照：对“回滚记录”再回滚，可撤销上一次回滚
        again = client.post(f"/admin/profile/rollback/{rolled['rollback_id']}", headers=MASTER)
        assert again.status_code == 200, again.text
        assert again.json()["to_profile"] == "classified"
        assert settings.classified_mode is True and settings.cache_enabled is False
        s.expire_all()
        assert profiles.active_profile_code(s) == "classified"
        assert classified.is_enabled(s) is True

        # 未知快照 404；只读审计员不能回滚
        assert client.post("/admin/profile/rollback/pr-does-not-exist",
                           headers=MASTER).status_code == 404
        assert client.post(f"/admin/profile/rollback/{applied['rollback_id']}",
                           headers=AUDITOR).status_code == 403
    finally:
        s.expire_all()
        profiles.apply_profile(s, before, actor="test-cleanup", write_audit=False)
        s.close()
        try:
            next(gen)
        except StopIteration:
            pass
