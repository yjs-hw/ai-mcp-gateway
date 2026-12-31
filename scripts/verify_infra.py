#!/usr/bin/env python3
"""Integration check for real PostgreSQL and Redis service containers.

This script is intended for CI (and can be run locally against disposable
services). It verifies that the gateway actually starts on PostgreSQL, applies
its schema, serves authenticated admin/tenant HTTP requests, writes long
external-MCP-style tool names into audit/ticket tables, and that the configured
Redis backend supports the atomic lock/token/counter operations used by the
gateway. It never prints API keys or connection URLs.

Required environment:
    DATABASE_URL   postgresql+psycopg://... (disposable database)
    REDIS_URL      redis://... (disposable Redis 7 instance)

Optional isolation paths (recommended; generated if absent):
    GATEWAY_MASTER_KEY_FILE, ADMIN_KEY_FILE, ADMIN_AUDITOR_KEY_FILE

Usage:
    python scripts/verify_infra.py

This is integration evidence for infrastructure compatibility, not full L1
acceptance or production-load evidence.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _configure_isolation() -> Path:
    temp = Path(tempfile.mkdtemp(prefix="gw-infra-"))
    os.environ.setdefault("GATEWAY_MASTER_KEY_FILE", str(temp / "master_key.txt"))
    os.environ.setdefault("ADMIN_KEY_FILE", str(temp / "admin_key.txt"))
    os.environ.setdefault(
        "ADMIN_AUDITOR_KEY_FILE", str(temp / "admin_auditor_key.txt")
    )
    os.environ.setdefault("PERSONAL_WORKSPACE_DIR", str(temp / "workspace"))
    os.environ.setdefault("MCP_STDIO_TIMEOUT", "10")
    return temp


def _require_env(name: str) -> str:
    value = (os.environ.get(name) or "").strip()
    if not value:
        raise SystemExit(f"[infra] {name} is required (use disposable services)")
    return value


def verify_postgres() -> dict[str, object]:
    from fastapi.testclient import TestClient
    from sqlalchemy import select, text

    from gateway import __version__
    from gateway.database import SessionLocal, engine
    from gateway.main import app
    from gateway.models import (
        AgentRegistry,
        ApprovalTicket,
        AuditLog,
        McpServer,
        ToolRegistry,
    )

    if engine.dialect.name != "postgresql":
        raise SystemExit("[infra] DATABASE_URL must point at PostgreSQL")

    expected_widths = {
        "tool_registry.name": 128,
        "approval_tickets.tool_name": 128,
        "audit_logs.tool_name": 128,
    }
    pg_version = ""
    widths: dict[str, int] = {}

    admin_key_file = Path(os.environ["ADMIN_KEY_FILE"])
    nonce = secrets.token_hex(4)
    api_long_name = f"ci-infra-api-{nonce}-" + ("a" * 72)
    db_long_name = f"ci-infra-db-{nonce}-" + ("x" * 72)
    tenant_id = ""
    tool_id = ""
    direct_ids: dict[str, str] = {}
    db = SessionLocal()
    try:
        with TestClient(app, raise_server_exceptions=True) as client:
            health = client.get("/health")
            if health.status_code != 200:
                raise AssertionError(f"/health returned {health.status_code}")
            health_body = health.json()
            if health_body.get("status") != "ok" or health_body.get("version") != __version__:
                raise AssertionError(f"unexpected /health payload: {health_body}")

            with engine.connect() as conn:
                pg_version = str(conn.execute(text("SELECT version()")).scalar() or "")
                widths = {
                    f"{table}.{column}": int(length or 0)
                    for table, column, length in conn.execute(
                        text(
                            "SELECT table_name, column_name, character_maximum_length "
                            "FROM information_schema.columns "
                            "WHERE (table_name, column_name) IN "
                            "(('tool_registry','name'),"
                            "('approval_tickets','tool_name'),"
                            "('audit_logs','tool_name'))"
                        )
                    )
                }
            if not pg_version.startswith("PostgreSQL"):
                raise AssertionError(f"unexpected database server: {pg_version}")
            if widths != expected_widths:
                raise AssertionError(f"unexpected tool-name column widths: {widths}")

            admin_key = admin_key_file.read_text(encoding="utf-8").strip()
            headers = {"X-Admin-Key": admin_key}
            tenants = client.get("/admin/tenants", headers=headers)
            if tenants.status_code != 200 or not isinstance(tenants.json(), list):
                raise AssertionError(f"admin tenant list failed: {tenants.status_code}")

            created = client.post(
                "/admin/tenants",
                headers=headers,
                json={"name": f"ci-infra-{nonce}", "quota_limit": 424242},
            )
            if created.status_code != 200:
                raise AssertionError(f"tenant create failed: {created.status_code}")
            created_body = created.json()
            tenant_id = str(created_body["id"])
            tenant_key = str(created_body["api_key"])
            if not tenant_key.startswith("sk-"):
                raise AssertionError("created tenant key has unexpected shape")

            app_res = client.post(
                "/admin/apps",
                headers=headers,
                json={
                    "tenant_id": tenant_id,
                    "name": "CI Infra App",
                    "permissions": "chat,tools",
                },
            )
            if app_res.status_code != 200 or not app_res.json().get("app_key"):
                raise AssertionError(f"app create failed: {app_res.status_code}")

            models_res = client.get(
                "/v1/models", headers={"Authorization": f"Bearer {tenant_key}"}
            )
            if models_res.status_code != 200:
                raise AssertionError(
                    f"tenant bearer auth failed: {models_res.status_code}"
                )

            tool_res = client.post(
                "/admin/tools",
                headers=headers,
                json={
                    "name": api_long_name,
                    "server": "ci-infra",
                    "description": "long name through PostgreSQL admin API",
                    "risk_level": "low",
                    "input_schema": {"type": "object"},
                },
            )
            if tool_res.status_code != 200:
                raise AssertionError(f"long-name tool create failed: {tool_res.status_code}")
            tool_id = str(tool_res.json()["id"])
            listed = client.get("/admin/tools", headers=headers)
            if listed.status_code != 200 or not any(
                item.get("name") == api_long_name for item in listed.json()
            ):
                raise AssertionError("long-name tool missing from admin list")
            deleted = client.delete(f"/admin/tools/{tool_id}", headers=headers)
            if deleted.status_code != 200:
                raise AssertionError(f"long-name tool delete failed: {deleted.status_code}")
            tool_id = ""

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        tool = ToolRegistry(
            name=db_long_name,
            server="ci-infra",
            description="long-name migration regression",
            risk_level="low",
            remote_name="remote-" + ("y" * 64),
            def_hash="d" * 64,
        )
        db.add(tool)
        db.flush()
        ticket = ApprovalTicket(
            tool_name=db_long_name,
            action="write",
            tenant_id=tenant_id,
            params_hash="a" * 64,
            request_id=f"ci-{nonce}",
            status="approved",
            required=2,
            used_at=now,
        )
        server = McpServer(
            name=f"ci-infra-{nonce}",
            transport="stdio",
            command="python",
            args_json='["-V"]',
            cwd=str(ROOT),
        )
        agent = AgentRegistry(
            agent_id=f"ci-infra-{nonce}",
            name="CI Infra Agent",
            tenant_id=tenant_id,
            auth_hash="b" * 64,
            auth_credential="encrypted-placeholder",
            bound_tools=json.dumps([db_long_name]),
            clearance="secret",
            status="offline",
        )
        audit = AuditLog(
            request_id=f"ci-{nonce}",
            tenant_id=tenant_id,
            path="/ci-infra",
            method="POST",
            status_code=200,
            operator="ci-infra-operator",
            tool_name=db_long_name,
            decision_event='{"test":true}',
            chain_hash="c" * 64,
            task_id="ci-task",
            parent_task_id="ci-parent",
            result_type="complete",
        )
        db.add_all([ticket, server, agent, audit])
        db.commit()
        direct_ids = {
            "approval_ticket": ticket.id,
            "mcp_server": server.id,
            "agent": agent.id,
            "audit": audit.id,
            "tool": tool.id,
        }
        db.expire_all()
        if db.scalar(select(ToolRegistry).where(ToolRegistry.id == tool.id)) is None:
            raise AssertionError("long-name tool readback failed")
        if db.scalar(select(ApprovalTicket).where(ApprovalTicket.id == ticket.id)) is None:
            raise AssertionError("long-name approval ticket readback failed")
        if db.scalar(select(AuditLog).where(AuditLog.id == audit.id)) is None:
            raise AssertionError("long-name audit readback failed")
        if db.scalar(select(McpServer).where(McpServer.id == server.id)) is None:
            raise AssertionError("mcp server readback failed")
        if db.scalar(select(AgentRegistry).where(AgentRegistry.id == agent.id)) is None:
            raise AssertionError("agent readback failed")
        db.rollback()
    finally:
        try:
            db.rollback()
            for model, pk in (
                (ApprovalTicket, direct_ids.get("approval_ticket")),
                (McpServer, direct_ids.get("mcp_server")),
                (AgentRegistry, direct_ids.get("agent")),
                (AuditLog, direct_ids.get("audit")),
                (ToolRegistry, direct_ids.get("tool")),
            ):
                if pk:
                    row = db.get(model, pk)
                    if row is not None:
                        db.delete(row)
            db.commit()
            if tenant_id:
                tenant = db.execute(
                    text("SELECT 1 FROM tenants WHERE id = :id"), {"id": tenant_id}
                ).first()
                if tenant:
                    db.execute(
                        text("DELETE FROM apps WHERE tenant_id = :id"), {"id": tenant_id}
                    )
                    db.execute(
                        text("DELETE FROM tenants WHERE id = :id"), {"id": tenant_id}
                    )
                    db.commit()
            if tool_id:
                # API DELETE normally removes the tool; this covers a failed run.
                tool = db.get(ToolRegistry, tool_id)
                if tool is not None:
                    db.delete(tool)
                    db.commit()
                db.execute(text("DELETE FROM tool_policies WHERE tool_id = :id"), {"id": tool_id})
                db.commit()
        finally:
            db.close()

    return {
        "postgres_version": pg_version.split(" on ")[0],
        "gateway_version": __version__,
        "tool_name_widths": widths,
        "long_tool_name_lengths": {
            "admin_api": len(api_long_name),
            "orm_and_audit": len(db_long_name),
        },
        "api_health": "ok",
        "api_admin_rw": "ok",
        "api_tenant_auth": "ok",
        "long_name_tables": [
            "tool_registry",
            "approval_tickets",
            "audit_logs",
            "mcp_servers",
            "agent_registry",
        ],
    }


async def _verify_redis_async(url: str) -> dict[str, object]:
    from redis import asyncio as aioredis

    from gateway.store import KVStore, RedisBackend

    client = aioredis.from_url(url, decode_responses=True)
    backend = RedisBackend.from_client(client)
    prefix = "ci-infra-" + secrets.token_hex(4)
    try:
        info = await client.info("server")
        redis_version = str(info.get("redis_version") or "")
        major = int(redis_version.split(".")[0]) if redis_version else 0
        if major < 7:
            raise AssertionError(f"expected Redis 7+, got {redis_version!r}")
        key_lock = f"{prefix}:lock"
        key_token = f"{prefix}:token"
        key_incr = f"{prefix}:incr"
        key_float = f"{prefix}:float"
        if not await backend.set_nx(key_lock, "owner", ttl=30):
            raise AssertionError("SET NX did not acquire an unused lock")
        if await backend.set_nx(key_lock, "other", ttl=30):
            raise AssertionError("SET NX unexpectedly overwrote an existing lock")
        await backend.set(key_token, "one-shot", ttl=30)
        if await backend.pop(key_token) != "one-shot":
            raise AssertionError("atomic GET+DEL did not return the token")
        if await backend.pop(key_token) is not None:
            raise AssertionError("atomic GET+DEL returned a token twice")
        first = await backend.incr(key_incr, ttl=5)
        ttl_before = int(await client.ttl(key_incr))
        second = await backend.incr(key_incr, ttl=5)
        ttl_after = int(await client.ttl(key_incr))
        if (first, second) != (1, 2):
            raise AssertionError(f"INCR sequence unexpected: {(first, second)}")
        if not (1 <= ttl_before <= 5 and 1 <= ttl_after <= ttl_before):
            raise AssertionError(f"fixed-window TTL reset: {ttl_before} -> {ttl_after}")
        if abs(await backend.incrbyfloat(key_float, 0.25, ttl=5) - 0.25) > 1e-9:
            raise AssertionError("INCRBYFLOAT unexpected result")
        if await backend.eval("return redis.call('GET', KEYS[1])", [key_token], []) is not None:
            raise AssertionError("Lua eval read unexpected value")
        await backend.clear_prefix(prefix + ":")

        # The gateway's configured KVStore must select RedisBackend for this env.
        configured = KVStore()
        if not isinstance(configured.backend, RedisBackend):
            raise AssertionError("KVStore did not select RedisBackend from REDIS_URL")
        try:
            return {
                "redis_version": redis_version,
                "set_nx": "ok",
                "atomic_pop_lua": "ok",
                "fixed_window_ttl": f"{ttl_before}->{ttl_after}s",
                "kvstore_backend": type(configured.backend).__name__,
            }
        finally:
            try:
                await configured.backend._redis.aclose()
            except AttributeError:
                await configured.backend._redis.close()
    finally:
        try:
            await backend.clear_prefix(prefix + ":")
        finally:
            try:
                await client.aclose()
            except AttributeError:
                await client.close()


def verify_redis() -> dict[str, object]:
    url = _require_env("REDIS_URL")
    return asyncio.run(_verify_redis_async(url))


def main() -> int:
    database_url = _require_env("DATABASE_URL")
    _require_env("REDIS_URL")
    if not database_url.startswith(("postgresql+psycopg://", "postgresql://")):
        raise SystemExit("[infra] DATABASE_URL must be a PostgreSQL SQLAlchemy URL")
    _configure_isolation()
    pg = verify_postgres()
    print("[infra] PostgreSQL:", json.dumps(pg, ensure_ascii=False))
    redis = verify_redis()
    print("[infra] Redis:", json.dumps(redis, ensure_ascii=False))
    print("[infra] all infrastructure checks passed (CI integration; not full L1)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
