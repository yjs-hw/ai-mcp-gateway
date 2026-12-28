"""v1.3 AI 原生能力测试：Agent 执行环、语义工具推荐、反馈自学习、目标群体模式。"""
import json
import threading
import time

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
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

# ----------------------------------------------------------------------
# Mock 上游：根据是否已有 tool 消息决定返回工具调用还是最终回答
# ----------------------------------------------------------------------
mock_app = FastAPI()
calls = {"n": 0, "received_tools": []}
TEST_SESSION = None


def _resp(content="pong", model="mock-v13"):
    return {
        "id": "chatcmpl-v13", "object": "chat.completion", "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
    }


def _tool_call(name, args):
    return {
        "id": "chatcmpl-tool", "object": "chat.completion", "model": "mock-v13",
        "choices": [{"index": 0, "message": {
            "role": "assistant", "content": None,
            "tool_calls": [{"id": "call_v13", "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args, ensure_ascii=False)}}],
        }, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 15, "completion_tokens": 10, "total_tokens": 25},
    }


@mock_app.post("/v1/chat/completions")
def mock_chat(body: dict):
    calls["n"] += 1
    names = []
    for t in body.get("tools") or []:
        try:
            names.append(t["function"]["name"])
        except Exception:  # noqa: BLE001
            pass
    calls["received_tools"].append(names)
    msgs = body.get("messages") or []
    if any(isinstance(m, dict) and m.get("role") == "tool" for m in msgs):
        return _resp("查询结果：股票 000001 当前价 12.34 元，数据来自模拟行情源。")
    if "create_order" in names:
        return _tool_call("create_order", {"action": "create", "amount": 200, "sku": "A1"})
    if "query_stock" in names:
        return _tool_call("query_stock", {"action": "query", "code": "000001"})
    return _resp("pong")


def _start_mock():
    server = uvicorn.Server(uvicorn.Config(mock_app, host="127.0.0.1", port=8813, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        try:
            httpx.get("http://127.0.0.1:8813/docs", timeout=1)
            return server
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    return server


@pytest.fixture(scope="module")
def client():
    global TEST_SESSION
    server = _start_mock()
    engine = create_engine(
        "sqlite:///./test_ai_native_v13.db", connect_args={"check_same_thread": False}
    )
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    TEST_SESSION = Session

    tenant = Tenant(name="v13", api_key="gwtest-v13", secret="sec",
                    rate_limit=1000, desensitize_enabled=False)
    channel = ModelChannel(
        name="v13-mock", provider="openai", model="mock-v13",
        capabilities="chat", base_url="http://127.0.0.1:8813/v1",
        api_key="k", cost_input=0.001, cost_output=0.002, precision_score=80,
    )
    stock = ToolRegistry(
        name="query_stock", description="查询股票实时行情与历史价格，输入股票代码",
        input_schema=json.dumps({"type": "object", "properties": {"code": {"type": "string"}}}),
        risk_level="low", enabled=True,
    )
    order = ToolRegistry(
        name="create_order", description="创建采购订单，金额超过阈值需要人工确认",
        input_schema=json.dumps({"type": "object", "properties": {
            "amount": {"type": "number"}, "sku": {"type": "string"}}}),
        risk_level="high", enabled=True,
    )
    db = Session()
    db.add_all([tenant, channel, stock, order])
    db.flush()
    db.add_all([
        ToolPolicy(tool_id=stock.id, allowed_actions="query", rate_limit=100,
                   param_rules="{}"),
        ToolPolicy(tool_id=order.id, allowed_actions="create,cancel",
                   amount_threshold=100.0, rate_limit=10, param_rules="{}"),
    ])
    db.commit()
    db.close()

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
    server.should_exit = True


H = {"X-API-Key": "gwtest-v13", "Content-Type": "application/json"}


def _run(client, **extra):
    body = {"model": "mock-v13", "messages": [{"role": "user", "content": "查询股票 000001"}],
            "max_steps": 4}
    body.update(extra)
    return client.post("/v1/agents/run", headers=H, json=body)


# ----------------------------------------------------------------------
# Agent 执行环
# ----------------------------------------------------------------------
def test_agent_loop_runs_tool_and_returns_final(client):
    calls["n"] = 0
    r = _run(client, tools=["query_stock"])
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["status"] == "completed"
    assert "查询结果" in data["output_text"]
    types = [s["type"] for s in data["steps"]]
    assert types == ["model", "tool", "model"], data["steps"]
    assert data["tools_selected"] == ["query_stock"]
    assert data["usage"]["total_tokens"] > 0
    assert data["cost"] > 0
    assert calls["n"] == 2


def test_agent_loop_auto_selects_tool(client):
    r = _run(client, messages=[{"role": "user", "content": "帮我查询股票 000001 的实时行情"}], auto_tools=True)
    assert r.status_code == 200, r.text
    data = r.json()
    assert "query_stock" in data["tools_selected"], data.get("tool_recommendation")
    assert data["status"] == "completed"
    assert "查询结果" in data["output_text"]


def test_agent_loop_requires_confirmation(client):
    r = _run(client, messages=[{"role": "user", "content": "创建一个 200 元的采购订单"}],
             tools=["create_order"])
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["status"] == "requires_confirmation"
    assert data["pending"]["tool"] == "create_order"
    assert data["pending"].get("confirm_token")
    assert data["pending"]["params"]["amount"] == 200
    assert data["pending"]["tool_call_id"]
    assert isinstance(data["pending"]["resume_messages"], list)


def test_agent_loop_confirm_and_resume_with_real_tool_result(client):
    """人工确认后，用 pending 里的上下文继续 Agent 环（前端“把结果交给 AI 继续”）。"""
    r = _run(client, messages=[{"role": "user", "content": "创建一个 200 元的采购订单"}],
             tools=["create_order"])
    assert r.status_code == 200, r.text
    pending = r.json()["pending"]
    conf = client.post("/v1/tools/confirm", headers=H, json={
        "tool": pending["tool"], "action": pending["action"],
        "params": pending["params"], "confirm_token": pending["confirm_token"],
    })
    assert conf.status_code == 200, conf.text
    result = conf.json().get("result", conf.json())
    resume = pending["resume_messages"] + [{
        "role": "tool", "tool_call_id": pending["tool_call_id"],
        "content": json.dumps(result, ensure_ascii=False),
    }]
    r2 = client.post("/v1/agents/run", headers=H, json={
        "model": "mock-v13", "messages": resume,
        "tools": pending["tools_selected"], "auto_tools": False, "max_steps": 3,
    })
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["status"] == "completed"
    assert "查询结果" in d2["output_text"]


def test_agent_loop_without_tools_is_plain_chat(client):
    r = _run(client, messages=[{"role": "user", "content": "你好"}], auto_tools=False)
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "completed"
    assert data["output_text"] == "pong"
    assert data["tools_selected"] == []


# ----------------------------------------------------------------------
# 语义工具推荐
# ----------------------------------------------------------------------
def test_tool_recommend_endpoint(client):
    r = client.post("/v1/tools/recommend", headers=H,
                    json={"query": "查询股票实时行情 000001", "limit": 3})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["tools"], data
    assert data["tools"][0]["name"] == "query_stock"
    assert 0 <= data["tools"][0]["score"] <= 1.5


# ----------------------------------------------------------------------
# 反馈自学习
# ----------------------------------------------------------------------
def test_feedback_updates_channel_precision(client):
    r = _run(client, tools=["query_stock"])
    assert r.status_code == 200
    request_id = r.json()["request_id"]
    fb = client.post("/v1/feedback", headers=H,
                     json={"request_id": request_id, "rating": 5, "comment": "回答准确"})
    assert fb.status_code == 200, fb.text
    d = fb.json()
    assert d["status"] == "ok"
    assert d["routing_adjusted"] is not None
    assert d["routing_adjusted"]["precision_after"] > d["routing_adjusted"]["precision_before"]
    # 反馈再次提交也是允许的（可多次评分）
    fb2 = client.post("/v1/feedback", headers=H, json={"request_id": request_id, "thumb": "down"})
    assert fb2.status_code == 200


# ----------------------------------------------------------------------
# 目标群体模式
# ----------------------------------------------------------------------
def test_profiles_catalog_and_recommend():
    from gateway import profiles

    assert set(profiles.PROFILES) == {"solo", "micro", "smb", "classified", "platform", "campus"}
    assert profiles.recommend_profile({"classified": True})["recommended"] == "classified"
    assert profiles.recommend_profile({"team_size": "1"})["recommended"] == "solo"
    assert profiles.recommend_profile({"team_size": "2-10"})["recommended"] == "micro"
    assert profiles.recommend_profile({"education": True})["recommended"] == "campus"
    assert profiles.recommend_profile({"platform": True})["recommended"] == "platform"
    m = profiles.feature_matrix()
    assert len(m["profiles"]) == 6
    assert any(r["feature"] == "agent_loop" for r in m["rows"])


def test_apply_profile_changes_defaults_and_restores(client):
    from gateway import classified, profiles
    from gateway.config import settings

    before = profiles.active_profile_code()
    try:
        res = profiles.apply_profile(_db_for_test(), "classified", write_audit=False)
        assert res["profile"]["code"] == "classified"
        assert settings.classified_mode is True
        assert settings.cache_enabled is False
        assert settings.otel_genai_enabled is False
        assert classified.is_enabled(_db_for_test()) is True
        cap = client.get("/v1/capabilities", headers=H)
        assert cap.status_code == 200
        assert cap.json()["profile"]["code"] == "classified"
        assert cap.json()["features"]["classified"] == "on"
        assert cap.json()["features"]["agent_loop"] == "on"
    finally:
        profiles.apply_profile(_db_for_test(), before, write_audit=False)


def _db_for_test():
    return TEST_SESSION()
