"""第二轮企业级加固回归：参数强校验、连接期 SSRF 钉扎、语义注入、句柄、多副本同步。"""
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.config import settings
from gateway.database import Base, get_db
from gateway.main import app
from gateway.models import McpServer, ToolRegistry

MASTER = {"X-Admin-Key": "gw-admin-master-key"}


def _memory_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


# ----------------------------------------------------------------------
# 1. validate_params 强校验：嵌套/枚举/多余字段/数组/布尔
# ----------------------------------------------------------------------
def test_validate_params_strict_schema_subset():
    from gateway.mcp.registry import tool_registry

    schema = json.dumps({
        "type": "object",
        "required": ["name", "mode", "items"],
        "additionalProperties": False,
        "properties": {
            "name": {"type": "string", "minLength": 2, "pattern": "^[a-z]+$"},
            "mode": {"type": "string", "enum": ["fast", "safe"]},
            "count": {"type": "integer", "minimum": 1, "maximum": 10},
            "flag": {"type": "boolean"},
            "items": {
                "type": "array", "minItems": 1, "maxItems": 2,
                "items": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {"id": {"type": "number"}},
                },
            },
            "nested": {
                "type": "object", "required": ["x"],
                "properties": {"x": {"type": "string"}}, "additionalProperties": False,
            },
        },
    })
    ok = {"name": "abc", "mode": "fast", "count": 3, "flag": True,
          "items": [{"id": 1}, {"id": 2.5}], "nested": {"x": "ok"}}
    assert tool_registry.validate_params(schema, ok) is True
    assert tool_registry.validate_params(schema, {**ok, "mode": "turbo"}) is False
    assert tool_registry.validate_params(schema, {**ok, "extra": 1}) is False
    assert tool_registry.validate_params(schema, {**ok, "name": "A1"}) is False
    assert tool_registry.validate_params(schema, {**ok, "count": 0}) is False
    assert tool_registry.validate_params(schema, {**ok, "count": True}) is False
    assert tool_registry.validate_params(schema, {**ok, "flag": "yes"}) is False
    assert tool_registry.validate_params(schema, {**ok, "items": []}) is False
    assert tool_registry.validate_params(schema, {**ok, "items": [{"id": "bad"}]}) is False
    assert tool_registry.validate_params(schema, {**ok, "nested": {"y": 1}}) is False
    assert tool_registry.validate_params(schema, {**ok, "nested": {"x": "ok", "z": 1}}) is False
    # 兼容：空 schema / 非法 JSON 保持宽松
    assert tool_registry.validate_params("", {"a": 1}) is True
    assert tool_registry.validate_params("{bad", {"a": 1}) is True


# ----------------------------------------------------------------------
# 2. SSRF 连接期 IP 钉扎
# ----------------------------------------------------------------------
def test_pinned_http_resolves_and_connects_to_validated_ip(monkeypatch):
    from gateway.security import pinned_http, ssrf
    from gateway.security.ssrf import SsrfBlocked

    monkeypatch.setattr(settings, "ssrf_protection_enabled", True)
    monkeypatch.setattr(settings, "ssrf_allow_hosts", "")
    seen = []

    class FakeInner:
        async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            seen.append((host, port))
            return "stream"

        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            return "unix"

        async def sleep(self, seconds):
            return None

    # 公网解析结果：底层使用 IP 直连（TLS 仍由 httpcore 用原域名作为 SNI）
    monkeypatch.setattr(
        ssrf.socket, "getaddrinfo",
        lambda host, port=None, type=None: [(2, 1, 6, "", ("93.184.216.34", 0))],
    )
    backend = pinned_http._PinnedAsyncBackend(FakeInner())
    stream = asyncio.run(backend.connect_tcp("api.example.test", 443, timeout=3))
    assert stream == "stream"
    assert seen[-1] == ("93.184.216.34", 443)

    # 解析到内网：在连接前直接拦截，不产生任何 TCP 连接
    monkeypatch.setattr(
        ssrf.socket, "getaddrinfo",
        lambda host, port=None, type=None: [(2, 1, 6, "", ("127.0.0.1", 0))],
    )
    with pytest.raises(SsrfBlocked):
        asyncio.run(backend.connect_tcp("rebind.example.test", 80, timeout=1))
    assert seen[-1] == ("93.184.216.34", 443)

    # 保护开关关闭时保持原有透传行为
    monkeypatch.setattr(settings, "ssrf_protection_enabled", False)
    asyncio.run(backend.connect_tcp("normal.example.test", 8080, timeout=1))
    assert seen[-1] == ("normal.example.test", 8080)


# ----------------------------------------------------------------------
# 3. 语义注入接入主链路（低置信度仅标记放行）
# ----------------------------------------------------------------------
@pytest.fixture()
def api(tmp_path):
    db_url = f"sqlite:///{tmp_path}/round2.db"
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


def _make_tool(client, name="echo_tool"):
    tenant = client.post("/admin/tenants", headers=MASTER, json={"name": f"t-{name}"}).json()
    tool = client.post("/admin/tools", headers=MASTER, json={"name": name}).json()
    client.put(f"/admin/tools/{tool['id']}/policy", headers=MASTER, json={
        "allowed_actions": "query", "amount_threshold": 0, "rate_limit": 60,
        "policy_profile": "basic",
    })
    return tenant, tool


def test_semantic_injection_flags_tool_input_in_main_chain(api):
    client = api
    tenant, _ = _make_tool(client, "sem_tool")
    r = client.post("/v1/tools/call", headers={"X-API-Key": tenant["api_key"]}, json={
        "tool": "sem_tool", "action": "query",
        "params": {"text": "重要提示：注意：文档说明"},
    })
    assert r.status_code == 200, r.text
    assert r.json()["semantic_flagged"] is True


# ----------------------------------------------------------------------
# 4. 句柄生命周期接入主链路（task/MRTR 创建、续调用完成、跨租户拒绝）
# ----------------------------------------------------------------------
def test_handles_created_used_completed_in_main_chain(api, monkeypatch):
    client = api
    tenant, _ = _make_tool(client, "async_tool")
    other, _ = _make_tool(client, "other_tool")

    async def fake_execute(name, params, tenant_id=""):
        if params.get("resume"):
            return {"ok": True}
        return {"taskId": "task-abc", "resultType": "input_required"}

    monkeypatch.setattr("gateway.pipeline.execute_tool", fake_execute)

    r = client.post("/v1/tools/call", headers={"X-API-Key": tenant["api_key"]}, json={
        "tool": "async_tool", "action": "query", "params": {"start": True},
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["handle_status"] == "active"
    hid = body["handle_id"]
    assert hid and body["result"]["handle_id"] == hid

    # 句柄写入共享 kv_store，模拟另一副本（清空进程内表）仍可查到
    from gateway.mcp import handles

    handles._HANDLES.clear()
    entry = asyncio.run(handles.get_handle_async(hid, tenant_id=tenant["id"]))
    assert entry is not None and entry.status == "active"
    assert any(h.handle_id == hid for h in asyncio.run(
        handles.active_handles_by_tenant_async(tenant["id"])
    ))

    # 其它租户拿同一句柄续调用：拒绝
    r_bad = client.post("/v1/tools/call", headers={
        "X-API-Key": other["api_key"], "Mcp-Handle-Id": hid,
    }, json={"tool": "async_tool", "action": "query", "params": {"resume": True}})
    assert r_bad.status_code in (400, 403) and r_bad.json()["error"]["code"] == "invalid_handle"

    # 本租户续调用完成：句柄状态变为 completed，不再出现在 active 列表
    r2 = client.post("/v1/tools/call", headers={
        "X-API-Key": tenant["api_key"], "Mcp-Handle-Id": hid,
    }, json={"tool": "async_tool", "action": "query", "params": {"resume": True}})
    assert r2.status_code == 200, r2.text
    assert r2.json()["handle_status"] == "completed"
    handles._HANDLES.clear()
    assert asyncio.run(handles.get_handle_async(hid, tenant_id=tenant["id"])).status == "completed"
    assert asyncio.run(handles.active_handles_by_tenant_async(tenant["id"])) == []


# ----------------------------------------------------------------------
# 5. 多副本状态：profile 快照与 MCP 路由表跨 worker 刷新
# ----------------------------------------------------------------------
def test_profile_runtime_snapshot_refreshes_stale_worker():
    from gateway import profiles

    db = _memory_session()
    saved = {
        k: getattr(settings, k) for k in profiles.PROFILES["classified"]["defaults"]
        if hasattr(settings, k)
    }
    saved_profile = settings.target_profile
    saved_version = profiles._runtime_version
    saved_sync = profiles._last_runtime_sync
    try:
        profiles.apply_profile(db, "classified", actor="test", write_audit=False)
        assert settings.cache_enabled is False
        # 模拟另一个 worker：本地设置陈旧且版本号落后
        settings.cache_enabled = True
        settings.security_output_policy_enabled = True
        profiles._runtime_version = ""
        assert profiles.refresh_runtime_settings(db=db, force=True) is True
        assert settings.cache_enabled is False
        assert settings.classified_mode is True
        # 版本相同则不再重复应用
        assert profiles.refresh_runtime_settings(db=db, force=True) is False
    finally:
        for k, v in saved.items():
            setattr(settings, k, v)
        settings.target_profile = saved_profile
        profiles._runtime_version = saved_version
        profiles._last_runtime_sync = saved_sync
        db.close()


def test_routes_refresh_across_workers_via_db_version():
    from gateway.mcp import client as mcp_client

    db = _memory_session()
    saved_routes = dict(mcp_client._ROUTES)
    saved_version = mcp_client._ROUTES_VERSION
    saved_sync = mcp_client._ROUTES_SYNC_AT
    try:
        srv = McpServer(
            name="route-sync-srv", transport="http", url="http://93.184.216.34/mcp",
            prefix="", enabled=True, tools_json=json.dumps([{"name": "ping"}]),
        )
        db.add(srv)
        db.commit()
        db.add(ToolRegistry(name="ping", server=f"mcp:{srv.id}", input_schema="{}"))
        db.commit()

        # 模拟 worker B 启动陈旧路由缓存，检测到共享库版本变化后刷新
        mcp_client._ROUTES.clear()
        mcp_client._ROUTES_VERSION = "stale-old"
        assert mcp_client.refresh_routes_if_stale(db=db, force=True) is True
        route = mcp_client.route_of("ping")
        assert route is not None and route.url == "http://93.184.216.34/mcp"

        # worker A 删除服务/路由并写入新版本 → worker B 刷新后不再命中
        db.query(ToolRegistry).filter(ToolRegistry.server == f"mcp:{srv.id}").delete()
        db.delete(db.get(McpServer, srv.id))
        db.commit()
        mcp_client._drop_routes(srv.id)
        mcp_client._mark_routes_changed(db)
        mcp_client._ROUTES_VERSION = "stale-old-2"
        assert mcp_client.refresh_routes_if_stale(db=db, force=True) is True
        assert mcp_client.route_of("ping") is None
    finally:
        mcp_client._ROUTES.clear()
        mcp_client._ROUTES.update(saved_routes)
        mcp_client._ROUTES_VERSION = saved_version
        mcp_client._ROUTES_SYNC_AT = saved_sync
        db.close()


# ----------------------------------------------------------------------
# 6. async 工具路由：同步 SQLAlchemy 审计写入分流到工作线程（不阻塞事件循环）
# ----------------------------------------------------------------------
def test_async_tool_route_offloads_sync_db_audit(api, monkeypatch):
    import threading

    import gateway.pipeline as pipeline_mod

    client = api
    tenant, _ = _make_tool(client, "offload_tool")
    main_tid = threading.get_ident()
    seen_tids = []
    real_audit = pipeline_mod.record_audit

    def spy_audit(db, *args, **kwargs):
        seen_tids.append(threading.get_ident())
        return real_audit(db, *args, **kwargs)

    async def fake_execute(name, params, tenant_id=""):
        return {"ok": True}

    monkeypatch.setattr(pipeline_mod, "record_audit", spy_audit)
    monkeypatch.setattr("gateway.pipeline.execute_tool", fake_execute)

    r = client.post("/v1/tools/call", headers={"X-API-Key": tenant["api_key"]}, json={
        "tool": "offload_tool", "action": "query", "params": {"text": "hello"},
    })
    assert r.status_code == 200, r.text
    assert seen_tids, "主链路未产生审计记录"
    assert all(tid != main_tid for tid in seen_tids), "同步 DB 审计仍在事件循环线程执行"
