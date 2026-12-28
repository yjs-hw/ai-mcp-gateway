"""v1.2 安全与智能功能端到端测试：密文迁移、OAuth、成本护栏、路由解释、探针。"""
import threading
import time

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.models import (
    ModelChannel,
    Tenant,
    ToolPolicy,
    ToolRegistry,
)
from gateway.security import crypto

MOCK_PORT = 8794
mock_app = FastAPI()


@mock_app.post("/v1/chat/completions")
async def mock_chat(body: dict):
    if body.get("stream"):
        async def gen():
            yield 'data: {"id":"c","choices":[{"index":0,"delta":{"content":"po"},"finish_reason":null}]}\n\n'
            yield 'data: {"id":"c","choices":[{"index":0,"delta":{"content":"ng"},"finish_reason":null}]}\n\n'
            yield 'data: {"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
            yield 'data: {"id":"c","choices":[],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}\n\n'
            yield "data: [DONE]\n\n"
        return StreamingResponse(gen(), media_type="text/event-stream")
    return {
        "id": "chatcmpl-v12",
        "object": "chat.completion",
        "model": body.get("model", "mock-chat"),
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "pong"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
    }


def _start_mock():
    server = uvicorn.Server(uvicorn.Config(
        mock_app, host="127.0.0.1", port=MOCK_PORT, log_level="error"
    ))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(60):
        try:
            import httpx

            httpx.get(f"http://127.0.0.1:{MOCK_PORT}/docs", timeout=1)
            return server
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    return server


@pytest.fixture(scope="module")
def ctx(tmp_path_factory):
    _start_mock()
    db_path = tmp_path_factory.mktemp("v12") / "gw.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    db = Session()
    tenant = Tenant(
        name="v12-tenant", api_key="v12-key", secret="v12-secret",
        rate_limit=100000, desensitize_enabled=False, quota_limit=1_000_000,
    )
    channel = ModelChannel(
        name="v12-chat", provider="openai", model="mock-chat",
        aliases="v12-alias", capabilities="chat",
        base_url=f"http://127.0.0.1:{MOCK_PORT}/v1", api_key="k",
        cost_input=0.01, cost_output=0.02, precision_score=90,
    )
    cheap = ModelChannel(
        name="v12-cheap", provider="openai", model="mock-cheap",
        capabilities="chat",
        base_url=f"http://127.0.0.1:{MOCK_PORT}/v1", api_key="k",
        cost_input=0.0001, cost_output=0.0002, precision_score=70,
    )
    tool = ToolRegistry(
        name="v12_tool", server="local", description="v12 test tool",
        input_schema='{"type":"object","properties":{"q":{"type":"string"}}}',
        risk_level="low",
    )
    tenant2 = Tenant(
        name="v12-tenant2", api_key="v12-key2", secret="v12-secret2",
        rate_limit=100000, desensitize_enabled=False, quota_limit=1_000_000,
    )
    db.add_all([tenant, channel, cheap, tool, tenant2])
    db.flush()
    db.add(ToolPolicy(tool_id=tool.id, allowed_actions="query", rate_limit=1000))
    db.commit()
    tenant_id = tenant.id
    channel_id = channel.id
    tool_id = tool.id
    db.close()

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield {
            "client": client, "Session": Session, "tenant_id": tenant_id,
            "channel_id": channel_id, "tool_id": tool_id,
        }
    app.dependency_overrides.clear()


HEADERS = {"X-API-Key": "v12-key", "Content-Type": "application/json"}
ADMIN = {"X-Admin-Key": "gw-admin-master-key"}


def test_legacy_tenant_key_lazy_encrypted(ctx):
    client, Session = ctx["client"], ctx["Session"]
    r = client.post(
        "/v1/chat/completions", headers=HEADERS,
        json={"model": "mock-chat", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r.status_code == 200, r.text
    db = Session()
    try:
        t = db.get(Tenant, ctx["tenant_id"])
        assert crypto.is_v2(t.api_key)
        assert crypto.decrypt_token(t.api_key) == "v12-key"
        assert t.api_key_hash == crypto.token_hash("v12-key")
        assert crypto.is_v2(t.secret)
    finally:
        db.close()
    # 迁移后旧 Key 仍可连续使用
    r2 = client.post(
        "/v1/chat/completions", headers=HEADERS,
        json={"model": "mock-chat", "messages": [{"role": "user", "content": "hi again"}]},
    )
    assert r2.status_code == 200, r2.text


def test_oauth_client_credentials_and_mcp_scopes(ctx):
    client = ctx["client"]
    meta = client.get("/.well-known/oauth-protected-resource")
    assert meta.status_code == 200
    assert meta.json()["scopes_supported"] == ["mcp:read", "mcp:tools"]
    assert "/mcp" in meta.json()["resource"]

    bad = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": "v12-key",
              "client_secret": "wrong"},
    )
    assert bad.status_code == 401

    token_resp = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": "v12-key",
              "client_secret": "v12-secret", "scope": "mcp:read mcp:tools"},
    )
    assert token_resp.status_code == 200, token_resp.text
    token = token_resp.json()["access_token"]
    assert token.count(".") == 2
    assert token_resp.json()["token_type"] == "Bearer"

    # 未认证：HTTP 401 + WWW-Authenticate resource_metadata
    unauth = client.post(
        "/mcp", headers={"Content-Type": "application/json"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert unauth.status_code == 401
    assert "resource_metadata" in unauth.headers.get("www-authenticate", "")

    ok = client.post(
        "/mcp",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    )
    assert ok.status_code == 200, ok.text
    assert "tools" in ok.json()["result"]

    # 只读 scope：可以 list，调用工具返回 403 insufficient_scope
    ro = client.post(
        "/oauth/token",
        data={"grant_type": "client_credentials", "client_id": "v12-key",
              "client_secret": "v12-secret", "scope": "mcp:read"},
    ).json()["access_token"]
    ro_list = client.post(
        "/mcp",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {ro}"},
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    )
    assert ro_list.status_code == 200
    ro_call = client.post(
        "/mcp",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {ro}"},
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/call",
              "params": {"name": "v12_tool", "arguments": {"q": "x"}}},
    )
    assert ro_call.status_code == 403
    assert ro_call.json()["error"]["code"] == -32003

    # 撤销后令牌失效
    revoke = client.post("/oauth/revoke", json={"token": token})
    assert revoke.status_code == 200
    revoked = client.post(
        "/mcp",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
    )
    assert revoked.status_code == 401


def test_cost_guard_filters_channels(ctx):
    client = ctx["client"]
    # 预估成本超过 max_cost -> 402，且不调用上游
    r = client.post(
        "/v1/chat/completions", headers=HEADERS,
        json={"model": "mock-chat", "max_tokens": 100, "max_cost": 0.000001,
              "messages": [{"role": "user", "content": "cost guard"}]},
    )
    assert r.status_code == 402, r.text
    assert r.json()["error"]["code"] == "cost_limit_exceeded"

    # max_cost 足够 -> 200 且返回预估值
    r2 = client.post(
        "/v1/chat/completions", headers=HEADERS,
        json={"model": "mock-chat", "max_tokens": 10, "max_cost": 5,
              "messages": [{"role": "user", "content": "cost ok"}]},
    )
    assert r2.status_code == 200, r2.text
    assert float(r2.headers["x-gateway-estimated-cost"]) > 0

    # 通道级过滤：双模型请求只保留可负担的 cheap 通道
    r3 = client.post(
        "/v1/chat/completions",
        headers={**HEADERS, "X-Max-Cost": "0.00001"},
        json={"model": "auto", "max_tokens": 1, "strategy": "smart",
              "messages": [{"role": "user", "content": "cheap"}]},
    )
    assert r3.status_code == 200, r3.text
    assert r3.headers.get("x-gateway-model") == "mock-cheap"


def test_route_explain(ctx):
    client = ctx["client"]
    r = client.post(
        "/admin/route/explain", headers=ADMIN,
        json={"strategy": "smart", "scenario": "balanced",
              "messages": [{"role": "user", "content": "帮我写一段 Python 代码"}]},
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["selected_channel_id"]
    assert data["candidates"]
    assert data["candidates"][0]["selected"] is True
    assert "components" in data["candidates"][0]
    assert data["task_classification"] in ("simple", "complex")


def test_security_endpoints_and_tenant_key_rotation(ctx):
    client, _Session = ctx["client"], ctx["Session"]
    report = client.get("/admin/security/encryption", headers=ADMIN)
    assert report.status_code == 200, report.text
    body = report.json()
    assert body["algorithm"] == "AES-256-GCM"
    assert body["oauth"]["enabled"] is True
    assert any(f["field"] == "api_key" for f in body["fields"])

    no_confirm = client.post("/admin/security/rekey", headers=ADMIN, json={})
    assert no_confirm.status_code == 400
    rekey = client.post(
        "/admin/security/rekey", headers=ADMIN, json={"confirm": True, "apply": True}
    )
    assert rekey.status_code == 200, rekey.text
    assert rekey.json()["applied"] is True

    rotated = client.post(
        f"/admin/security/rotate-tenant-key/{ctx['tenant_id']}", headers=ADMIN
    )
    assert rotated.status_code == 200, rotated.text
    new_key = rotated.json()["api_key"]
    assert new_key != "v12-key"
    # 旧 Key 立即失效，新 Key 生效
    old = client.post(
        "/v1/chat/completions", headers=HEADERS,
        json={"model": "mock-chat", "messages": [{"role": "user", "content": "old"}]},
    )
    assert old.status_code == 401
    new = client.post(
        "/v1/chat/completions",
        headers={"X-API-Key": new_key, "Content-Type": "application/json"},
        json={"model": "mock-chat", "messages": [{"role": "user", "content": "new"}]},
    )
    assert new.status_code == 200, new.text


def test_health_probe_updates_channel(ctx):
    client, Session = ctx["client"], ctx["Session"]
    r = client.post(
        f"/admin/channels/{ctx['channel_id']}/probe", headers=ADMIN
    )
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert r.json()["latency_ms"] >= 0
    db = Session()
    try:
        ch = db.get(ModelChannel, ctx["channel_id"])
        assert ch.last_probe_ok is True
        assert ch.last_probe_at is not None
    finally:
        db.close()


def test_health_exposes_security_summary(ctx):
    r = ctx["client"].get("/health")
    assert r.status_code == 200
    sec = r.json()["security"]
    assert sec["encryption"] == "AES-256-GCM"
    assert sec["kdf"] == "HKDF-SHA256"
    assert len(sec["key_id"]) == 8


def test_self_signed_tls_generation(monkeypatch, tmp_path):
    from cryptography import x509

    from gateway.config import settings
    from gateway.security import tls

    monkeypatch.setattr(settings, "tls_cert_dir", str(tmp_path / "certs"))
    info = tls.ensure_self_signed(force=True)
    assert info["created"] is True
    cert_path = tmp_path / "certs" / "gateway.crt"
    key_path = tmp_path / "certs" / "gateway.key"
    assert cert_path.exists() and key_path.exists()
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    assert len(info["fingerprint_sha256"]) == 64
    # 已存在时不重复生成
    again = tls.ensure_self_signed()
    assert again["created"] is False
