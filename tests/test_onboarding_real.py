"""接入向导真实闭环：真实模型通道草稿、真实内置工具、测试通过才启用、snippet 可运行。

L0 测试使用本地 HTTP 上游来避免依赖外部账号；测试本身走真实 HTTP 与真实
网关路由，不用 monkeypatch 替换业务函数。
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.models import AgentRegistry, ModelChannel, ToolRegistry

MASTER = {"X-Admin-Key": "gw-admin-master-key"}
REAL_API_KEY = "sk-onboarding-test"


@pytest.fixture()
def onboarding(tmp_path):
    db_url = f"sqlite:///{tmp_path}/onboarding.db"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                body = {}
            requests.append({
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "body": body,
            })
            if self.path != "/v1/chat/completions":
                self._json(404, {"error": {"message": "not found"}})
                return
            if self.headers.get("Authorization") != f"Bearer {REAL_API_KEY}":
                self._json(401, {"error": {"message": "unauthorized"}})
                return
            self._json(200, {
                "id": "chatcmpl-onboarding",
                "object": "chat.completion",
                "model": "deepseek-chat",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "ok"},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            })

        def _json(self, status: int, payload: dict) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):  # noqa: ANN002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}/v1"

    def override_get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(
                client=client,
                Session=Session,
                base_url=base_url,
                requests=requests,
            )
    finally:
        app.dependency_overrides.clear()
        server.shutdown()
        server.server_close()


def _make_tenant(client: TestClient) -> dict:
    r = client.post("/admin/tenants", headers=MASTER, json={"name": "Onboarding Tenant"})
    assert r.status_code == 200, r.text
    return r.json()


def _generate(env, **overrides) -> dict:
    body = {
        "scenario": "gov_query",
        "provider": "deepseek",
        "model": "deepseek-chat",
        "base_url": env.base_url,
        "api_key": REAL_API_KEY,
    }
    body.update(overrides)
    r = env.client.post("/admin/onboarding/generate", headers=MASTER, json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_onboarding_uses_real_channel_and_real_tools_then_enables_after_test(onboarding):
    tenant = _make_tenant(onboarding.client)
    generated = _generate(onboarding)
    assert generated["channel_enabled"] is False
    assert generated["provider"] == "deepseek"
    assert generated["model"] == "deepseek-chat"
    assert generated["tenant_id"] == tenant["id"]
    assert generated["agent_id"].startswith("agent-")
    assert generated["credential"] and generated["credential"].startswith("agc-")
    assert [t["name"] for t in generated["tools"]] == ["list_files", "current_time"]
    assert "X-API-Key" in generated["code_snippet"]
    assert "localhost:8000" not in generated["code_snippet"]
    assert "use_demo_upstream" not in generated["code_snippet"]

    db = onboarding.Session()
    try:
        channel = db.get(ModelChannel, generated["channel_id"])
        assert channel is not None
        assert channel.enabled is False
        assert channel.is_demo is False
        agent = db.query(AgentRegistry).filter_by(agent_id=generated["agent_id"]).one()
        assert agent.tenant_id == tenant["id"]
        assert json.loads(agent.bound_tools) == ["list_files", "current_time"]
        tools = db.query(ToolRegistry).all()
        assert {t.name for t in tools} >= {"list_files", "current_time", "calculator"}
        assert all(not bool(t.is_demo) for t in tools)
        assert not any(t.name in {"policy_search", "doc_query", "ticket_create"} for t in tools)
        assert db.query(ToolRegistry).count() == 7
    finally:
        db.close()

    tested = onboarding.client.post(
        "/admin/onboarding/test",
        headers=MASTER,
        json={"agent_id": generated["agent_id"], "channel_id": generated["channel_id"]},
    )
    assert tested.status_code == 200, tested.text
    result = tested.json()
    assert result["ok"] is True, result
    assert result["channel_id"] == generated["channel_id"]
    assert result["channel_enabled"] is True
    # 真实 HTTP 请求：路径、Bearer Key、模型均来自向导配置。
    assert len(onboarding.requests) == 1
    upstream = onboarding.requests[0]
    assert upstream["path"] == "/v1/chat/completions"
    assert upstream["auth"] == f"Bearer {REAL_API_KEY}"
    assert upstream["body"]["model"] == "deepseek-chat"

    db = onboarding.Session()
    try:
        channel = db.get(ModelChannel, generated["channel_id"])
        assert channel.enabled is True
        assert channel.is_demo is False
        agent = db.query(AgentRegistry).filter_by(agent_id=generated["agent_id"]).one()
        assert agent.today_calls == 1
    finally:
        db.close()

    # 返回的 snippet 所含 tool/action/params/key 经真实网关调用必须成功。
    snippet = generated["code_snippet"]
    body_match = re.search(r"-d '(.+)'$", snippet, re.S)
    key_match = re.search(r"-H \"X-API-Key: ([^\"]+)\"", snippet)
    assert body_match and key_match, snippet
    call = onboarding.client.post(
        "/v1/tools/call",
        headers={"X-API-Key": key_match.group(1)},
        json=json.loads(body_match.group(1)),
    )
    assert call.status_code == 200, call.text


def test_onboarding_draft_stays_disabled_when_real_upstream_test_fails(onboarding):
    _make_tenant(onboarding.client)
    generated = _generate(onboarding, base_url=f"{onboarding.base_url}/bad")
    tested = onboarding.client.post(
        "/admin/onboarding/test",
        headers=MASTER,
        json={"agent_id": generated["agent_id"], "channel_id": generated["channel_id"]},
    )
    assert tested.status_code == 200, tested.text
    result = tested.json()
    assert result["ok"] is False
    assert result["stage"] == "model"

    db = onboarding.Session()
    try:
        channel = db.get(ModelChannel, generated["channel_id"])
        assert channel.enabled is False
    finally:
        db.close()


def test_onboarding_rejects_demo_and_missing_key(onboarding):
    _make_tenant(onboarding.client)
    r = onboarding.client.post(
        "/admin/onboarding/generate",
        headers=MASTER,
        json={"scenario": "gov_query", "use_demo_upstream": True},
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "onboarding_demo_removed"
    r = onboarding.client.post(
        "/admin/onboarding/generate",
        headers=MASTER,
        json={"scenario": "gov_query", "api_key": ""},
    )
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "onboarding_api_key_required"
    db = onboarding.Session()
    try:
        assert db.query(AgentRegistry).count() == 0
        assert db.query(ToolRegistry).count() == 0
        assert db.query(ModelChannel).count() == 0
    finally:
        db.close()
