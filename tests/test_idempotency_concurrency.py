"""并发/流式/工具级幂等回归（真实 HTTP + 本地上游，不使用 monkeypatch）。"""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base, get_db
from gateway.main import app
from gateway.models import AuditLog, ModelChannel, Tenant, ToolPolicy, ToolRegistry

TENANT_KEY = "idem-key"
CHAT_HEADERS = {"X-API-Key": TENANT_KEY, "Content-Type": "application/json"}
TOOL_HEADERS = {"X-API-Key": TENANT_KEY, "Content-Type": "application/json"}


@pytest.fixture()
def idem(tmp_path, monkeypatch):
    db_url = f"sqlite:///{tmp_path}/idem.db"
    engine = create_engine(
        db_url, connect_args={"check_same_thread": False, "timeout": 30}
    )
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    lock = threading.Lock()
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                body = {}
            messages = body.get("messages") or []
            text = ""
            if messages:
                content = (messages[-1] or {}).get("content")
                text = content if isinstance(content, str) else str(content)
            if self.path != "/v1/chat/completions":
                self._json(404, {"error": {"message": "not found"}})
                return
            with lock:
                requests.append({"path": self.path, "body": body})
            if "slow-idem" in text:
                time.sleep(0.45)
            if body.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                for piece in ("po", "ng"):
                    chunk = {
                        "id": "chatcmpl-stream-idem",
                        "model": "mock-chat",
                        "choices": [{
                            "index": 0,
                            "delta": {"role": "assistant", "content": piece},
                            "finish_reason": None,
                        }],
                    }
                    self.wfile.write(
                        ("data: " + json.dumps(chunk) + "\n\n").encode("utf-8")
                    )
                    self.wfile.flush()
                tail = {
                    "id": "chatcmpl-stream-idem",
                    "model": "mock-chat",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
                }
                self.wfile.write(("data: " + json.dumps(tail) + "\n\n").encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return
            self._json(200, {
                "id": "chatcmpl-idem",
                "object": "chat.completion",
                "model": "mock-chat",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "pong"},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13},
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
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}/v1"

    db = Session()
    db.add(Tenant(
        name="idem-tenant",
        api_key=TENANT_KEY,
        secret="idem-secret",
        rate_limit=100000,
        quota_limit=1_000_000,
        desensitize_enabled=False,
    ))
    db.add(ModelChannel(
        name="idem-mock-chat",
        provider="openai",
        model="mock-chat",
        capabilities="chat",
        base_url=base_url,
        api_key="k",
        enabled=True,
        is_demo=False,
        cost_input=0.001,
        cost_output=0.002,
    ))
    db.add(ToolRegistry(
        name="calculator",
        server="local",
        description="幂等测试计算器",
        input_schema=json.dumps({
            "type": "object",
            "required": ["expression"],
            "properties": {"expression": {"type": "string"}},
        }, ensure_ascii=False),
        risk_level="low",
        default_action="calc",
        enabled=True,
        is_demo=False,
    ))
    db.flush()
    calc = db.query(ToolRegistry).filter_by(name="calculator").one()
    db.add(ToolPolicy(
        tool_id=calc.id,
        tenant_id=None,
        allowed_actions="calc",
        amount_threshold=0.0,
        rate_limit=1000,
        policy_profile="basic",
    ))
    db.commit()
    db.close()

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
                requests=requests,
                server=server,
            )
    finally:
        app.dependency_overrides.clear()
        server.shutdown()
        server.server_close()


def _chat_body(text: str, stream: bool = False) -> dict:
    return {
        "model": "mock-chat",
        "stream": stream,
        "temperature": 0,
        "messages": [{"role": "user", "content": text}],
    }


def test_concurrent_chat_idempotency_only_one_upstream(idem):
    body = _chat_body("slow-idem concurrent chat")
    headers = {**CHAT_HEADERS, "Idempotency-Key": "chat-concurrent-1"}
    before = len(idem.requests)
    barrier = threading.Barrier(6)

    def call(_: int):
        barrier.wait()
        return idem.client.post("/v1/chat/completions", headers=headers, json=body)

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(call, range(6)))
    statuses = [r.status_code for r in results]
    assert set(statuses) <= {200, 409}, statuses
    assert 200 in statuses, statuses
    assert len(idem.requests) - before == 1
    # 处理中的并发请求必须明确返回 409 idempotency_in_progress 或重放缓存。
    for r in results:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "idempotency_in_progress"
    replay = idem.client.post("/v1/chat/completions", headers=headers, json=body)
    assert replay.status_code == 200, replay.text
    assert len(idem.requests) - before == 1


def test_stream_idempotency_caches_full_sse_and_does_not_reexecute(idem):
    body = _chat_body("stream-idem chat", stream=True)
    headers = {**CHAT_HEADERS, "Idempotency-Key": "stream-concurrent-1"}
    before = len(idem.requests)
    first = idem.client.post("/v1/chat/completions", headers=headers, json=body)
    assert first.status_code == 200, first.text
    assert "[DONE]" in first.text
    assert "po" in first.text and "ng" in first.text
    assert len(idem.requests) - before == 1
    second = idem.client.post("/v1/chat/completions", headers=headers, json=body)
    assert second.status_code == 200, second.text
    assert second.text == first.text
    assert len(idem.requests) - before == 1


def test_tool_idempotency_concurrent_single_execution_and_replay(idem):
    body = {
        "tool": "calculator",
        "action": "calc",
        "params": {"expression": "2+3"},
    }
    headers = {**TOOL_HEADERS, "Idempotency-Key": "tool-concurrent-1"}
    db = idem.Session()
    try:
        before_audit = db.query(AuditLog).filter(AuditLog.tool_name == "calculator").count()
    finally:
        db.close()
    barrier = threading.Barrier(5)

    def call(_: int):
        barrier.wait()
        return idem.client.post("/v1/tools/call", headers=headers, json=body)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(call, range(5)))
    statuses = [r.status_code for r in results]
    assert set(statuses) <= {200, 409}, [r.text[:200] for r in results]
    assert 200 in statuses
    for r in results:
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "idempotency_in_progress"
    ok = next(r for r in results if r.status_code == 200)
    replay = idem.client.post("/v1/tools/call", headers=headers, json=body)
    assert replay.status_code == 200, replay.text
    assert replay.json()["result"] == ok.json()["result"]
    assert replay.json()["request_id"] == ok.json()["request_id"]
    db = idem.Session()
    try:
        after_audit = db.query(AuditLog).filter(AuditLog.tool_name == "calculator").count()
    finally:
        db.close()
    assert after_audit - before_audit == 1


def test_failed_requests_release_idempotency_placeholder(idem):
    # 工具授权失败：占位必须释放，重试应得到同样的业务错误而不是 409。
    headers = {**TOOL_HEADERS, "Idempotency-Key": "tool-fail-release-1"}
    body = {"tool": "calculator", "action": "forbidden", "params": {"expression": "1+1"}}
    first = idem.client.post("/v1/tools/call", headers=headers, json=body)
    assert first.status_code == 403, first.text
    second = idem.client.post("/v1/tools/call", headers=headers, json=body)
    assert second.status_code == 403, second.text
    assert second.json()["error"]["code"] == first.json()["error"]["code"]


def test_tool_monitor_quarantine_blocks_before_execution(idem, monkeypatch):
    from gateway.security import tool_monitor

    tool_monitor.reset()
    db = idem.Session()
    try:
        tenant_id = db.query(Tenant).filter_by(name="idem-tenant").one().id
    finally:
        db.close()
    monkeypatch.setattr(tool_monitor, "_schema_fields_of", lambda tool: {"expected"})
    level, score, _ = tool_monitor.observe(
        f"{tenant_id}:calculator", {"unexpected": "x", "other": "y"}
    )
    assert level == "critical", (level, score)
    assert tool_monitor.is_quarantined(f"{tenant_id}:calculator") is True
    try:
        r = idem.client.post(
            "/v1/tools/call",
            headers=TOOL_HEADERS,
            json={"tool": "calculator", "action": "calc", "params": {"expression": "2+3"}},
        )
        assert r.status_code == 403, r.text
        assert r.json()["error"]["code"] == "tool_quarantined"
    finally:
        tool_monitor.reset()

    # 模型请求失败（无通道）：同样释放占位，不被 409 锁死。
    headers = {**CHAT_HEADERS, "Idempotency-Key": "chat-fail-release-1"}
    body = _chat_body("no-such-model")
    body["model"] = "does-not-exist"
    first = idem.client.post("/v1/chat/completions", headers=headers, json=body)
    assert first.status_code >= 400, first.text
    second = idem.client.post("/v1/chat/completions", headers=headers, json=body)
    assert second.status_code == first.status_code, second.text
    assert second.json()["error"]["code"] == first.json()["error"]["code"]
