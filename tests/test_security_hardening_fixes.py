"""安全加固回归：租户隔离、认证绑定、一次性令牌、流式脱敏、工作区隔离等。"""
import asyncio
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.config import settings
from gateway.database import Base, get_db
from gateway.errors import GatewayError
from gateway.main import app
from gateway.mcp.executor import execute_tool
from gateway.models import (
    AgentRegistry,
    ApprovalTicket,
    Tenant,
    ToolPolicy,
    ToolRegistry,
)
from gateway.security.crypto import encrypt_token
from gateway.security.policy_engine import redact_text
from gateway.security.auth import authenticate_agent
from gateway.store import RedisBackend, kv_store
from gateway.timeutil import utcnow

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


def _memory_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


# ----------------------------------------------------------------------
# 1. 预算键按租户隔离
# ----------------------------------------------------------------------
def test_budget_keys_isolated_by_tenant():
    from gateway.governance.budget import (
        budget_state,
        charge_budget,
        charge_task_budget,
        check_budget,
        check_task_budget,
        task_budget_key,
    )

    async def scenario():
        sid = "same-session-for-two-tenants"
        tid = "same-task-for-two-tenants"
        for key in (
            budget_state(sid, "tenant-a")["key"],
            budget_state(sid, "tenant-b")["key"],
            task_budget_key(tid, "tenant-a"),
            task_budget_key(tid, "tenant-b"),
        ):
            await kv_store.delete(key)
        await charge_budget(sid, 5.0, "tenant-a")
        ok_b, used_b = await check_budget(sid, "tenant-b")
        assert ok_b is True and used_b == 0.0
        await charge_task_budget(tid, 5.0, "tenant-a")
        ok_tb, used_tb = await check_task_budget(tid, "tenant-b")
        assert ok_tb is True and used_tb == 0.0
        assert budget_state(sid, "tenant-a")["key"] != budget_state(sid, "tenant-b")["key"]
        assert task_budget_key(tid, "tenant-a") != task_budget_key(tid, "tenant-b")

    asyncio.run(scenario())


# ----------------------------------------------------------------------
# 2. Redis 固定窗口：后续 INCR 不得重置 TTL
# ----------------------------------------------------------------------
class _FakeRedis:
    def __init__(self):
        self.data = {}
        self.ttls = {}
        self.set_calls = 0

    async def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return None
        self.data[key] = int(value) if isinstance(value, (int, float)) else value
        if ex is not None:
            self.ttls[key] = ex
        self.set_calls += 1
        return True

    async def incr(self, key):
        self.data[key] = int(self.data.get(key, 0)) + 1
        return self.data[key]

    async def incrbyfloat(self, key, amount):
        self.data[key] = float(self.data.get(key, 0.0)) + float(amount)
        return self.data[key]


def test_redis_ttl_not_reset_on_subsequent_incr():
    fake = _FakeRedis()
    backend = RedisBackend.from_client(fake)

    async def scenario():
        assert await backend.incr("k", ttl=60) == 1
        assert await backend.incr("k", ttl=60) == 2
        assert fake.set_calls == 1 and fake.ttls["k"] == 60

        assert await backend.incrbyfloat("f", 0.5, ttl=30) == 0.5
        assert await backend.incrbyfloat("f", 0.5, ttl=30) == 1.0
        assert fake.ttls["f"] == 30 and fake.set_calls == 2

    asyncio.run(scenario())


# ----------------------------------------------------------------------
# 3. Agent 认证必须绑定启用中的租户
# ----------------------------------------------------------------------
def test_agent_auth_requires_active_tenant():
    db = _memory_session()
    try:
        t_on = Tenant(name="on", api_key=encrypt_token("k-on"), api_key_hash="h-on")
        t_off = Tenant(name="off", api_key=encrypt_token("k-off"), api_key_hash="h-off", enabled=False)
        db.add_all([t_on, t_off])
        db.flush()

        def make_agent(agent_id, token, tenant_id, status="online"):
            from gateway.security.auth import token_hash

            return AgentRegistry(
                agent_id=agent_id,
                name=agent_id,
                auth_credential=encrypt_token(token),
                auth_hash=token_hash(token),
                tenant_id=tenant_id,
                status=status,
            )

        ok_agent = make_agent("a-ok", "agc-ok", t_on.id)
        no_tenant = make_agent("a-none", "agc-none", None)
        disabled_tenant = make_agent("a-off", "agc-off", t_off.id)
        paused = make_agent("a-paused", "agc-paused", t_on.id, status="paused")
        db.add_all([ok_agent, no_tenant, disabled_tenant, paused])
        db.commit()

        tenant, agent = authenticate_agent(db, "agc-ok")
        assert tenant is not None and tenant.id == t_on.id and agent.id == ok_agent.id
        assert authenticate_agent(db, "agc-none") == (None, None)
        assert authenticate_agent(db, "agc-off") == (None, None)
        assert authenticate_agent(db, "agc-paused") == (None, None)
    finally:
        db.close()


# ----------------------------------------------------------------------
# 4. 确认令牌高熵、租户绑定、一次性消费
# ----------------------------------------------------------------------
def test_confirm_token_tenant_bound_and_single_use():
    from gateway.mcp.policy import authorize, confirm_and_execute

    db = _memory_session()
    try:
        tool = ToolRegistry(name="write_x", risk_level="medium")
        db.add(tool)
        db.flush()
        db.add(ToolPolicy(tool_id=tool.id, allowed_actions="write", require_confirmation=True))
        db.commit()

        async def scenario():
            decision, _reason, token = await authorize(db, tool, "write", {}, "tenant-a")
            assert decision == "human_confirm"
            assert token and token.startswith("cf-") and len(token) > 20

            # 其它租户拿到 token 也无法消费
            with pytest.raises(GatewayError) as e:
                await confirm_and_execute(db, token, tenant_id="tenant-b")
            assert e.value.error_code == "invalid_confirm_token"

            got_tool, action, params, _ = await confirm_and_execute(db, token, tenant_id="tenant-a")
            assert got_tool.id == tool.id and action == "write" and params == {}

            # 同一 token 不能二次执行
            with pytest.raises(GatewayError) as e2:
                await confirm_and_execute(db, token, tenant_id="tenant-a")
            assert e2.value.error_code == "invalid_confirm_token"

        asyncio.run(scenario())
    finally:
        db.close()


# ----------------------------------------------------------------------
# 5. 双人复核工单一次性消费
# ----------------------------------------------------------------------
def test_approval_ticket_is_single_use():
    from gateway.approvals import assert_approved, params_hash

    db = _memory_session()
    try:
        ticket = ApprovalTicket(
            id="ticket-single-use",
            tool_name="danger",
            action="delete",
            params_hash=params_hash({}),
            request_id="req-1",
            status="approved",
            required=2,
            approvals="[]",
            expires_at=utcnow() + timedelta(minutes=10),
        )
        db.add(ticket)
        db.commit()

        t1 = assert_approved(db, ticket.id, tool_name="danger", action="delete", params={})
        assert t1.used_at is not None
        with pytest.raises(GatewayError) as exc:
            assert_approved(db, ticket.id, tool_name="danger", action="delete", params={})
        assert exc.value.error_code == "approval_consumed"
    finally:
        db.close()


# ----------------------------------------------------------------------
# 6. 默认审计员 Key 在非开发模式被拒，启动时生成随机值
# ----------------------------------------------------------------------
def test_default_auditor_key_rejected_and_random_generated(tmp_path, monkeypatch):
    from gateway.auth_session import actor_from_key
    from gateway.security.keygen import DEFAULT_AUDITOR_KEY, ensure_auditor_key

    monkeypatch.setenv("GATEWAY_DEV_BYPASS", "0")
    monkeypatch.setattr(settings, "admin_auditor_key", DEFAULT_AUDITOR_KEY)
    monkeypatch.setattr(settings, "admin_auditor_key_file", str(tmp_path / "admin_auditor_key.txt"))

    db = _memory_session()
    try:
        assert actor_from_key(db, DEFAULT_AUDITOR_KEY) is None
    finally:
        db.close()

    key, generated = ensure_auditor_key()
    assert generated is True
    assert key != DEFAULT_AUDITOR_KEY and key.startswith("gw-aud-")
    assert settings.admin_auditor_key == key
    assert (tmp_path / "admin_auditor_key.txt").read_text(encoding="utf-8").strip() == key

    key2, generated2 = ensure_auditor_key()
    assert key2 == key and generated2 is False

    db2 = _memory_session()
    try:
        actor = actor_from_key(db2, key)
        assert actor is not None and actor["role"] == "auditor"
    finally:
        db2.close()


# ----------------------------------------------------------------------
# 7. 工作区按租户隔离 + 符号链接越界防护
# ----------------------------------------------------------------------
def _make_escaping_link(tmp_path: Path, root: Path) -> tuple[str, str]:
    """在当前平台创建一条指向工作区外的链接。

    普通 Windows 账户没有创建文件符号链接的特权（WinError 1314），但可以创建
    目录联接（junction）。两种链接都会被 Path.resolve() 解析到真实目标，因此
    都可以验证工作区的越界防护；优先使用文件符号链接，失败时回退到 junction。
    返回 (kind, 相对路径或用于读取的子路径)。
    """
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("top-secret", encoding="utf-8")
    try:
        os.symlink(outside_file, root / "escape.txt")
        return "file_symlink", "escape.txt"
    except (OSError, NotImplementedError):
        pass

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir(exist_ok=True)
    (outside_dir / "secret.txt").write_text("top-secret", encoding="utf-8")
    if os.name == "nt":
        junction = root / "escape_dir"
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside_dir)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode == 0:
            return "dir_junction", "escape_dir/secret.txt"
    pytest.skip("当前平台/账户无法创建符号链接或目录联接，无法验证越界链接拦截")


def test_workspace_tenant_isolation_and_symlink_containment(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "personal_workspace_dir", str(tmp_path / "ws"))

    async def scenario():
        r = await execute_tool(
            "write_text_file", {"path": "note.txt", "content": "tenant-a secret"}, tenant_id="tenant-a"
        )
        assert "error" not in r, r
        assert (tmp_path / "ws" / "tenants" / "tenant-a" / "note.txt").exists()

        # 另一个租户看不到也读不到
        r2 = await execute_tool("read_text_file", {"path": "note.txt"}, tenant_id="tenant-b")
        assert "error" in r2

        # 工作区内指向根目录外的链接：读取被拒绝，列表/搜索中被跳过。
        tenant_root = tmp_path / "ws" / "tenants" / "tenant-a"
        link_kind, link_path = _make_escaping_link(tmp_path, tenant_root)
        r3 = await execute_tool("read_text_file", {"path": link_path}, tenant_id="tenant-a")
        assert "error" in r3
        listing = await execute_tool("list_files", {"path": "."}, tenant_id="tenant-a")
        entries = listing.get("entries", [])
        names = [e.get("path", "") for e in entries]
        assert "note.txt" in names
        assert all("escape" not in name for name in names)
        searched = await execute_tool(
            "search_files", {"query": "top-secret", "path": "."}, tenant_id="tenant-a"
        )
        hits = searched.get("matches", [])
        assert all("escape" not in str(hit.get("path", "")) for hit in hits)
        assert not any("top-secret" in str(hit.get("snippet", "")) for hit in hits)
        if link_kind == "dir_junction":
            # 目录联接已足以覆盖真实解析路径越界；记录不使用符号链接的原因。
            assert (tenant_root / "escape_dir").exists()

    asyncio.run(scenario())


# ----------------------------------------------------------------------
# 8. stdio 子进程最小环境白名单
# ----------------------------------------------------------------------
def test_stdio_minimal_env_blocks_inherited_secrets(monkeypatch):
    from gateway.mcp.client import _minimal_stdio_env

    monkeypatch.setenv("ADMIN_MASTER_KEY", "host-master-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    env = _minimal_stdio_env()
    assert "PATH" in env
    assert "ADMIN_MASTER_KEY" not in env
    assert "DATABASE_URL" not in env


# ----------------------------------------------------------------------
# 9. 多消息 PII 脱敏共享计数器，占位符不覆盖
# ----------------------------------------------------------------------
def test_redact_multiple_messages_share_counter():
    counters = {}
    masked = lambda s: "M****"  # noqa: E731
    t1, m1 = redact_text("联系 13800138000", mask_fn=masked, counters=counters)
    t2, m2 = redact_text("备用 13900139000", mask_fn=masked, counters=counters)
    assert "{PHONE#1}" in t1 and "{PHONE#2}" in t2
    assert m1["{PHONE#1}"] == "M****"
    assert m2["{PHONE#2}"] == "M****"
    assert "{PHONE#1}" in m1 and "{PHONE#2}" in m2


# ----------------------------------------------------------------------
# 10. 流式输出掩码：跨 chunk 不截断 PII + 占位符还原 + 尾块
# ----------------------------------------------------------------------
def test_stream_output_masker_cross_chunk_and_placeholder_restore():
    from gateway.pipeline import _StreamOutputMasker
    from gateway.security.output_policy import mask_sensitive

    full = "你好 {PHONE#1} 身份证 110101199001011234 结束"
    mask_map = {"{PHONE#1}": "138****0000"}
    masker = _StreamOutputMasker(mask_map, enabled=True)
    parts = []
    for chunk in ("你好 {PH", "ONE#1} 身份证 110101199001", "011234 结束"):
        parts.append(masker.feed(chunk))
    parts.append(masker.flush())
    got = "".join(parts)
    assert "138****0000" in got
    assert "138****0000" in got and "110101199001011234" not in got
    assert got == mask_sensitive(full.replace("{PHONE#1}", "138****0000"))


def test_stream_output_masker_disabled_passthrough():
    from gateway.pipeline import _StreamOutputMasker

    masker = _StreamOutputMasker({}, enabled=False)
    assert masker.feed("abc") == "abc"
    assert masker.flush() == ""


# ----------------------------------------------------------------------
# 11. 流式幂等回放生成协议合法 SSE 事件序列
# ----------------------------------------------------------------------
def test_replay_stream_events_protocol_shapes():
    from gateway.pipeline import _replay_stream_events

    async def collect(protocol, hit, origin):
        return "".join([ev async for ev in _replay_stream_events(protocol, hit, origin)])

    hit_m = {"id": "m1", "model": "mock-chat", "content": [{"type": "text", "text": "pong"}],
             "usage": {"input_tokens": 3, "output_tokens": 4}}
    out_m = asyncio.run(collect("messages", hit_m, {"model": "mock-chat", "max_tokens": 64, "messages": []}))
    assert "event: message_start" in out_m
    assert "event: content_block_delta" in out_m
    assert "pong" in out_m
    assert "event: message_stop" in out_m

    hit_r = {"id": "r1", "model": "mock-chat", "output_text": "pong", "output": [],
             "usage": {"input_tokens": 3, "output_tokens": 4}}
    out_r = asyncio.run(collect("responses", hit_r, {"model": "mock-chat", "input": "hi"}))
    assert "event: response.created" in out_r
    assert "event: response.output_text.delta" in out_r
    assert "event: response.completed" in out_r
    assert "pong" in out_r


# ----------------------------------------------------------------------
# 12. 管理端：新注册 Agent 必须绑定启用租户 + bound_tools 强制生效
# ----------------------------------------------------------------------
@pytest.fixture()
def api(tmp_path):
    db_url = f"sqlite:///{tmp_path}/hardening.db"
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


def test_register_agent_requires_active_tenant(api):
    client, _ = api
    r = client.post("/admin/agents", headers=MASTER, json={"name": "no-tenant"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "agent_tenant_required"

    r2 = client.post("/admin/agents", headers=MASTER, json={
        "name": "bad-tenant", "tenant_id": "not-exist",
    })
    assert r2.status_code == 400 and r2.json()["error"]["code"] == "agent_tenant_invalid"

    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": "valid-tenant"}).json()
    r3 = client.post("/admin/agents", headers=MASTER, json={
        "name": "ok-agent", "tenant_id": tenant["id"],
    })
    assert r3.status_code == 200 and r3.json()["credential"].startswith("agc-")


def test_agent_bound_tools_enforced_in_list_and_call(api):
    client, _ = api
    tenant = client.post("/admin/tenants", headers=MASTER, json={
        "name": "bound-tenant",
    }).json()
    echo = client.post("/admin/tools", headers=MASTER, json={"name": "echo"}).json()
    other = client.post("/admin/tools", headers=MASTER, json={"name": "other"}).json()
    for tool in (echo, other):
        client.put(f"/admin/tools/{tool['id']}/policy", headers=MASTER, json={
            "allowed_actions": "query", "amount_threshold": 0, "rate_limit": 60,
            "policy_profile": "basic",
        })
    agent = client.post("/admin/agents", headers=MASTER, json={
        "name": "bound-agent", "capabilities": ["tools"],
        "tenant_id": tenant["id"], "tool_names": ["echo"],
    }).json()
    assert agent["bound_tools"] == ["echo"]
    h = {"X-Agent-Key": agent["credential"]}

    # MCP tools/list 只暴露绑定的工具
    r = client.post("/mcp", headers=h, json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
    })
    assert r.status_code == 200, r.text
    names = [t["name"] for t in r.json()["result"]["tools"]]
    assert "echo" in names and "other" not in names

    # 越界直接调用非绑定工具 → 403 tool_not_bound
    r2 = client.post("/v1/tools/call", headers=h, json={
        "tool": "other", "action": "query", "params": {},
    })
    assert r2.status_code == 403, r2.text
    assert r2.json()["error"]["code"] == "tool_not_bound"

    # 绑定内工具正常放行
    r3 = client.post("/v1/tools/call", headers=h, json={
        "tool": "echo", "action": "query", "params": {},
    })
    assert r3.status_code == 200, r3.text


# ----------------------------------------------------------------------
# 13. MCP 2026-07-28（无状态）版本协商入口开放
# ----------------------------------------------------------------------
def test_mcp_accepts_stateless_protocol_version(api):
    client, _ = api
    tenant = client.post("/admin/tenants", headers=MASTER, json={
        "name": "proto-tenant",
    }).json()
    h = {"X-API-Key": tenant["api_key"], "MCP-Protocol-Version": "2026-07-28"}

    r = client.post("/mcp", headers=h, json={
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2026-07-28"},
    })
    assert r.status_code == 200, r.text
    assert r.json()["result"]["protocolVersion"] == "2026-07-28"

    ping = client.post("/mcp", headers=h, json={
        "jsonrpc": "2.0", "id": 2, "method": "ping",
    })
    assert ping.status_code == 200 and ping.json().get("result") == {}

    bad = client.post("/mcp", headers={"X-API-Key": tenant["api_key"], "MCP-Protocol-Version": "1999-01-01"},
                      json={"jsonrpc": "2.0", "id": 3, "method": "ping"})
    assert bad.status_code == 200 and bad.json()["error"]["code"] == -32600
