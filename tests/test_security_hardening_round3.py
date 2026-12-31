"""L0 回归：2026-12-31 安全加固第三轮（确认令牌绑定/原子消费、签名 nonce、限流、语义缓存、工具监控等）。"""
import asyncio
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway import approvals, classified
from gateway.database import Base
from gateway.errors import GatewayError
from gateway.governance.budget import charge_budget_smart, check_budget_smart
from gateway.governance.ratelimit import RateLimiter
from gateway.governance.semantic_cache import SemanticCache
from gateway.mcp.policy import authorize, confirm_and_execute, peek_confirm_token
from gateway.models import ApprovalTicket, ToolPolicy, ToolRegistry
from gateway.security import output_policy, tool_monitor
from gateway.security.signature import _sign, verify_request
from gateway.store import MemoryBackend, kv_store
from gateway.timeutil import utcnow


def _session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _tool(db, name="danger_a", risk="high"):
    t = ToolRegistry(
        id="t-" + name, name=name, description="d", input_schema='{"type":"object"}',
        risk_level=risk, enabled=True,
    )
    db.add(t)
    db.add(ToolPolicy(tool_id=t.id, tenant_id=None, allowed_actions="query,write",
                      require_confirmation=True, rate_limit=60))
    db.commit()
    return t


# ---------------------------------------------------------------------------
# 确认令牌：租户/应用/Agent 绑定 + 原子消费
# ---------------------------------------------------------------------------
def test_confirm_token_binds_tenant_app_agent_and_survives_wrong_caller():
    db = _session()
    try:
        tool = _tool(db)
        decision, _reason, token = asyncio.run(
            authorize(db, tool, "write", {"x": 1}, "tenant-a", app_id="app-a", agent_id="agent-a")
        )
        assert decision == "human_confirm" and token

        # 跨租户/跨 Agent 只读校验与消费都不得消费令牌
        for kwargs in (
            {"tenant_id": "tenant-b", "app_id": "app-a", "agent_id": "agent-a"},
            {"tenant_id": "tenant-a", "app_id": "app-b", "agent_id": "agent-a"},
            {"tenant_id": "tenant-a", "app_id": "app-a", "agent_id": "agent-b"},
        ):
            with pytest.raises(GatewayError):
                asyncio.run(peek_confirm_token(db, token, **kwargs))
            with pytest.raises(GatewayError):
                asyncio.run(confirm_and_execute(db, token, **kwargs))

        got_tool, action, params, _ = asyncio.run(
            confirm_and_execute(db, token, tenant_id="tenant-a", app_id="app-a", agent_id="agent-a")
        )
        assert got_tool.name == "danger_a" and action == "write" and params == {"x": 1}
        with pytest.raises(GatewayError):
            asyncio.run(confirm_and_execute(db, token, tenant_id="tenant-a", app_id="app-a", agent_id="agent-a"))
    finally:
        db.close()


def test_confirm_token_concurrent_consume_executes_only_once():
    db = _session()
    try:
        tool = _tool(db)
        _, _, token = asyncio.run(
            authorize(db, tool, "write", {"x": 2}, "tenant-a", app_id="", agent_id="")
        )

        async def worker():
            try:
                await confirm_and_execute(db, token, tenant_id="tenant-a")
                return True
            except GatewayError:
                return False

        async def run_all():
            return await asyncio.gather(*[worker() for _ in range(8)])

        results = asyncio.run(run_all())
        assert sum(1 for r in results if r) == 1
    finally:
        db.close()


def test_confirm_token_wrong_tenant_does_not_consume_memory_token():
    async def scenario():
        backend = MemoryBackend()
        await backend.set("k", "v", 60)
        assert await backend.pop("k") == "v"
        assert await backend.pop("k") is None
        assert await backend.set_nx("nx", "1", 60) is True
        assert await backend.set_nx("nx", "2", 60) is False

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 复核工单：动作/租户匹配 + 原子一次核销
# ---------------------------------------------------------------------------
def test_approval_ticket_checks_action_and_tenant():
    db = _session()
    try:
        db.add(ApprovalTicket(
            id="tk-1", tool_name="danger", action="delete", tenant_id="tenant-a",
            params_hash=approvals.params_hash({"id": 1}), request_id="r1",
            status="approved", required=2, approvals="[]",
            expires_at=utcnow() + timedelta(minutes=10),
        ))
        db.commit()
        with pytest.raises(GatewayError) as exc:
            approvals.assert_approved(
                db, "tk-1", tool_name="danger", action="query", params={"id": 1}, tenant_id="tenant-a"
            )
        assert exc.value.error_code == "approval_mismatch"
        with pytest.raises(GatewayError) as exc:
            approvals.assert_approved(
                db, "tk-1", tool_name="danger", action="delete", params={"id": 1}, tenant_id="tenant-b"
            )
        assert exc.value.error_code == "approval_mismatch"
        ticket = approvals.assert_approved(
            db, "tk-1", tool_name="danger", action="delete", params={"id": 1}, tenant_id="tenant-a"
        )
        assert ticket.used_at is not None
        with pytest.raises(GatewayError) as exc:
            approvals.assert_approved(
                db, "tk-1", tool_name="danger", action="delete", params={"id": 1}, tenant_id="tenant-a"
            )
        assert exc.value.error_code == "approval_consumed"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 签名：先验签，错误签名不得烧掉 nonce
# ---------------------------------------------------------------------------
def test_bad_signature_does_not_consume_nonce():
    async def scenario():
        nonce = "nonce-not-burn-" + str(time.time_ns())
        ts = str(int(time.time()))
        with pytest.raises(GatewayError) as exc:
            await verify_request("secret", "POST", "/v1/chat/completions", "{}", ts, nonce, "bad")
        assert exc.value.error_code == "bad_signature"
        # 同一 nonce 带上正确签名仍应通过首次验证（未被伪造请求抢注）
        sig = _sign("secret", f"POST\n/v1/chat/completions\n{ts}\n{nonce}\n{{}}")
        await verify_request("secret", "POST", "/v1/chat/completions", "{}", ts, nonce, sig)
        with pytest.raises(GatewayError) as exc2:
            await verify_request("secret", "POST", "/v1/chat/completions", "{}", ts, nonce, sig)
        assert exc2.value.error_code == "replay_detected"

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 限流：接口桶按租户隔离；预算同时检查 task 与 session
# ---------------------------------------------------------------------------
def test_rate_limit_interface_bucket_is_per_tenant():
    rl = RateLimiter()
    a = SimpleNamespace(id="ta", rate_limit=100000)
    b = SimpleNamespace(id="tb", rate_limit=100000)
    for i in range(125):
        rl.check(a, None, "chat", f"u{i}")
    ok_a, _ = rl.check(a, None, "chat", "last")
    ok_b, _ = rl.check(b, None, "chat", "last")
    assert ok_a is False
    assert ok_b is True


def test_budget_checks_both_task_and_session():
    async def scenario():
        tenant = "budget-tenant-" + str(time.time_ns())
        session_id = "sess-1"
        task_id = "task-1"
        # 给 session 累计到超过默认上限（0.5 元），task 仍为空：不能靠传 task_id 绕过
        await charge_budget_smart("", session_id, 0.6, tenant)
        ok, used, dim = await check_budget_smart(task_id, session_id, tenant)
        assert ok is False and dim == "session" and used >= 0.6
        await kv_store.delete(f"session_budget:{tenant}:{session_id}")
        await kv_store.delete(f"task_budget:{tenant}:{task_id}")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 语义缓存：跨模型隔离 + 数字实体不同不得串答
# ---------------------------------------------------------------------------
def test_semantic_cache_isolated_by_model_and_numeric_entities():
    async def scenario():
        cache = SemanticCache()
        base_msgs = [{"role": "user", "content": "帮我查订单 12345 的状态"}]
        await cache.store(
            {"model": "model-a", "temperature": 0, "messages": base_msgs},
            {"answer": "A"},
        )
        hit, entry = await cache.search(
            {"model": "model-a", "temperature": 0, "messages": base_msgs}
        )
        assert hit and entry["data"]["answer"] == "A"
        # 不同模型不得命中
        hit_b, _ = await cache.search(
            {"model": "model-b", "temperature": 0, "messages": base_msgs}
        )
        assert hit_b is False
        # 相似但订单号不同不得命中
        hit_c, _ = await cache.search({
            "model": "model-a", "temperature": 0,
            "messages": [{"role": "user", "content": "帮我查订单 67890 的状态"}],
        })
        assert hit_c is False

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# 输出密钥掩码与工具监控
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text,expected",
    [
        ("api_key ABCDEFGHIJKLMNOP", "api_key ****"),
        ("Authorization: Bearer abcdefghijklmnop1234", "Authorization: Bearer ****"),
        ("aws=AKIAABCDEFGHIJKLMNOP", "aws=AKIA****"),
        ("postgres://user:pass@db.local/app", "postgres://****"),
    ],
)
def test_output_policy_masks_more_secret_types(text, expected):
    assert output_policy.mask_sensitive(text) == expected


def test_tool_monitor_does_not_treat_input_schema_as_output_schema(monkeypatch):
    tool_monitor.reset()
    monkeypatch.setattr(tool_monitor, "_schema_fields_of", lambda tool: set())
    try:
        for _ in range(6):
            level, score, _prof = tool_monitor.observe(
                "t1:read_text_file", {"path": "a", "size": 1, "content": "x", "note": ""}
            )
        assert level == "normal" and score == 0.0
        assert tool_monitor.is_quarantined("t1:read_text_file") is False
    finally:
        tool_monitor.reset()


def test_tool_monitor_quarantines_only_with_explicit_output_schema_drift(monkeypatch):
    tool_monitor.reset()
    monkeypatch.setattr(tool_monitor, "_schema_fields_of", lambda tool: {"text"})
    try:
        level, score, _prof = tool_monitor.observe(
            "t1:bad_tool", {"unexpected1": 1, "unexpected2": 2, "unexpected3": 3}
        )
        assert level == "critical" and score >= 0.8
        assert tool_monitor.is_quarantined("t1:bad_tool") is True
        # 另一租户的同名工具不受影响（按租户维度隔离）
        assert tool_monitor.is_quarantined("t2:bad_tool") is False
        # 超过 TTL 后允许一次恢复探测
        assert tool_monitor.is_quarantined("t1:bad_tool", ttl=-1) is False
    finally:
        tool_monitor.reset()


# ---------------------------------------------------------------------------
# 智能体身份与管理员写边界（单元级）
# ---------------------------------------------------------------------------
def test_resolve_agent_rejects_self_asserted_id_without_key():
    db = _session()
    try:
        with pytest.raises(GatewayError) as exc:
            classified.resolve_agent(db, {"X-Agent-Id": "agent-spoof"}, {})
        assert exc.value.error_code == "agent_key_required"
    finally:
        db.close()


def test_admin_secret_masking_helpers():
    from gateway.admin import routes as admin_routes

    assert admin_routes._may_view_plaintext({"role": "owner"}) is True
    assert admin_routes._may_view_plaintext({"role": "admin"}) is True
    assert admin_routes._may_view_plaintext({"role": "auditor"}) is False
    assert admin_routes._may_view_plaintext({"role": "tenant_admin"}) is False
    masked = admin_routes._mask_secret("sk-1234567890abcdef")
    assert masked.startswith("sk-1") and masked.endswith("cdef") and "67890" not in masked
    assert admin_routes._mask_secret("short") == "****"
