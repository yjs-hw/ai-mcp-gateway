"""v1.5 管理运维 API：就绪清单、数据与隐私、隔离体检、模式影响预览。

所有状态都从当前数据库/运行时真实读取；没有数据的项标为 warn/unconfigured，
不伪造“已通过”。这些接口只读；只有 clear-cache 是写操作且需要管理员写权限。
"""
from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func
from sqlalchemy.orm import Session

from gateway.timeutil import utcnow
from gateway import __version__
from gateway.admin.routes import require_admin_global, require_admin_write
from gateway.config import settings
from gateway.database import get_db
from gateway.errors import GatewayError
from gateway.models import (
    AgentRegistry,
    AuditLog,
    McpServer,
    ModelChannel,
    Tenant,
)

ops_router = APIRouter(prefix="/admin", tags=["admin-ops"])

_CHAT_PATHS = (
    "/v1/chat/completions", "/v1/messages", "/v1/responses",
    "/v1/agents/run",
)


@ops_router.post("/personal/access")
def personal_access(
    actor: dict = Depends(require_admin_write),
    db: Session = Depends(get_db),
):
    """一键创建/获取「我的个人空间」Key，并把浏览器带到个人工作台。

    只创建一个真实租户（个人空间）；不会创建演示数据，不会自动改模型通道。
    Key 只在管理员调用时返回；请保存在本地浏览器或密钥管理器。
    """
    import secrets as _secrets

    from gateway.security.crypto import decrypt_token, encrypt_token, is_encrypted, token_hash

    if actor.get("role") not in ("owner", "admin"):
        raise GatewayError("没有权限：仅全局管理员可以创建个人空间", 403, "rbac_forbidden")

    name = "我的个人空间"
    tenant = db.query(Tenant).filter(Tenant.name == name).first()
    created = False
    plain = ""
    if tenant is None:
        plain = "sk-personal-" + _secrets.token_urlsafe(24)
        tenant = Tenant(
            name=name,
            api_key=encrypt_token(plain),
            api_key_hash=token_hash(plain),
            secret=encrypt_token(_secrets.token_hex(32)),
            rate_limit=600,
            desensitize_enabled=True,
        )
        db.add(tenant)
        db.commit()
        db.refresh(tenant)
        created = True
    else:
        try:
            plain = decrypt_token(tenant.api_key or "")
        except Exception:  # noqa: BLE001
            plain = ""
        if not plain:
            plain = "sk-personal-" + _secrets.token_urlsafe(24)
            tenant.api_key = encrypt_token(plain)
            tenant.api_key_hash = token_hash(plain)
            db.commit()
        elif not is_encrypted(tenant.api_key) or tenant.api_key_hash != token_hash(plain):
            # 兼容旧明文/缺哈希数据：拿到真实 Key 的同时补加密与查找索引，不改变 Key 本身。
            tenant.api_key = encrypt_token(plain)
            tenant.api_key_hash = token_hash(plain)
            db.commit()
    # 不记录 Key 本身；创建与后续读取都留审计，便于发现异常取用。
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, tenant_id=tenant.id,
        path="/admin/personal/access", method="POST", status_code=200,
        tool_name="personal", tool_action="create-access" if created else "get-access",
        decision="allow", operator=(actor.get("name") or "admin")[:64],
        error_message="created personal tenant" if created else "retrieved personal access key",
    ))
    db.commit()
    return {
        "tenant_id": tenant.id,
        "tenant_name": tenant.name,
        "api_key": plain,
        "created": created,
        "workbench_url": "/ui/",
        "note": "此 Key 是真实个人租户 Key，可直接用于 /ui/、/mcp 与 /v1 API；请勿公开。",
    }


@ops_router.get("/readiness", dependencies=[Depends(require_admin_global)])
def readiness(request: Request, db: Session = Depends(get_db)):
    """五步真实就绪清单（真实 DB/审计状态；缺失就失败并给下一步）。"""
    from gateway.personal import _channel_state

    channels = db.query(ModelChannel).filter(ModelChannel.enabled.is_(True)).all()
    states = [_channel_state(c) for c in channels]
    ready_channels = [
        c for c, (st, _reason) in zip(channels, states, strict=True) if st == "ready"
    ]
    tenants = db.query(Tenant).filter(Tenant.enabled.is_(True)).count()
    agents = db.query(AgentRegistry).count()

    recent = (
        db.query(AuditLog)
        .join(ModelChannel, AuditLog.channel_id == ModelChannel.id)
        .filter(
            AuditLog.path.in_(_CHAT_PATHS),
            AuditLog.status_code == 200,
            AuditLog.tokens_input > 0,
            AuditLog.is_cache_hit.is_(False),
            ModelChannel.is_demo.is_(False),
        )
        .order_by(AuditLog.created_at.desc())
        .first()
    )
    steps = [
        {
            "key": "service", "label": "网关服务已启动", "ok": True,
            "detail": f"v{__version__} · {str(request.base_url).rstrip('/')}",
            "action": "", "action_url": "/health",
        },
        {
            "key": "admin", "label": "管理员 Key 有效", "ok": True,
            "detail": "已通过管理员鉴权（当前面板可操作）",
            "action": "", "action_url": "/admin-ui/",
        },
        {
            "key": "model", "label": "真实模型通道已配置（未配置真实 Key 不算通过）",
            "ok": bool(ready_channels),
            "detail": (
                "已就绪：" + "、".join(f"{c.name} / {c.model}" for c in ready_channels[:3])
                if ready_channels else "没有配置真实 API Key 的可用通道；占位/mock 已隐藏"
            ),
            "action": "管理后台 → 模型通道：填写真实 API Key 并刷新",
            "action_url": "/admin-ui/",
        },
        {
            "key": "identity", "label": "已创建可用对话 Key（租户 Key 或 Agent Key）",
            "ok": bool(tenants or agents),
            "detail": f"租户 {tenants} 个 · 智能体 {agents} 个（均可在管理后台查看）",
            "action": "管理后台 → 通行证 / 智能体",
            "action_url": "/admin-ui/",
        },
        {
            "key": "chat", "label": "已完成一次真实问答（有真实 token 用量记录）",
            "ok": recent is not None,
            "detail": (
                f"最近成功：{recent.model or '?'} · {recent.tokens_input}→{recent.tokens_output} tokens"
                f" · request {recent.request_id[:8]}…"
                if recent else "审计中没有非缓存、有 token 用量的成功对话记录"
            ),
            "action": "打开 /ui/ 用真实模型完成一次对话",
            "action_url": "/ui/",
        },
    ]
    return {
        "ready": all(s["ok"] for s in steps),
        "steps": steps,
        "generated_at": utcnow().isoformat(timespec="seconds") + "Z",
        "note": "就绪状态来自当前真实配置与审计记录；没有真实调用记录不会标绿。",
    }


@ops_router.get("/privacy/summary", dependencies=[Depends(require_admin_global)])
def privacy_summary(db: Session = Depends(get_db)):
    """当前数据保留/缓存/TTL/数据流摘要。"""
    from gateway.personal import _channel_state

    channels = db.query(ModelChannel).all()
    model_flows = []
    for c in channels:
        st, _ = _channel_state(c)
        model_flows.append({
            "name": c.name, "provider": c.provider, "model": c.model,
            "state": st, "enabled": bool(c.enabled),
        })
    audit_rows = db.query(func.count(AuditLog.id)).scalar() or 0
    return {
        "retention": {
            "board_history": "浏览器 localStorage（按 Key 指纹隔离）；可在 /ui/ 新对话/删除",
            "response_cache_ttl_seconds": settings.cache_ttl,
            "semantic_cache_ttl_seconds": settings.semantic_cache_ttl,
            "audit_logs": f"未配置自动清理；当前 {audit_rows} 行（按内部合规需要保留）",
            "tool_confirm_ttl_seconds": settings.tool_confirm_ttl,
        },
        "storage": {
            "database": (settings.database_url.split(":", 1)[0] if settings.database_url else ""),
            "cache_backend": "redis" if settings.redis_url else "memory (process-local)",
            "redis_configured": bool(settings.redis_url),
            "audit_rows": audit_rows,
        },
        "privacy": {
            "desensitize_enabled": bool(settings.desensitize_enabled),
            "prompt_inject_enabled": bool(settings.prompt_inject_enabled),
            "cache_enabled": bool(settings.cache_enabled),
            "semantic_cache_enabled": bool(settings.semantic_cache_enabled),
            "classified_mode": bool(_classified_active(db)),
            "otel_genai_enabled": bool(settings.otel_genai_enabled),
            "ssrf_protection_enabled": bool(settings.ssrf_protection_enabled),
        },
        "data_flows": {
            "model_channels": model_flows,
            "embedding_endpoint": settings.semantic_cache_embed_url or "未配置",
            "mcp_servers": db.query(McpServer).count(),
        },
        "actions": {
            "clear_cache": "/admin/privacy/clear-cache",
            "export_audit_csv": "/admin/audit/export.csv",
            "export_billing_csv": "/admin/billing/export.csv",
        },
        "note": "没有配置保留期自动清理；当前只展示真实配置与计数，不声称已自动删除。",
    }


def _classified_active(db: Session) -> bool:
    try:
        from gateway import classified

        return bool(classified.is_enabled(db))
    except Exception:  # noqa: BLE001
        return bool(settings.classified_mode)


@ops_router.post("/privacy/clear-cache", dependencies=[Depends(require_admin_write)])
async def clear_cache(
    db: Session = Depends(get_db),
    actor: dict = Depends(require_admin_write),
):
    """清空本地响应缓存、协议缓存与语义缓存（真实删除 KV 键）。"""
    from gateway.governance.semantic_cache import semantic_cache
    from gateway.store import kv_store

    cleared = 0
    for prefix in ("cache:", "proto:messages:cache:", "proto:responses:cache:", "semacache:"):
        try:
            cleared += int(await kv_store.clear_prefix(prefix))
        except Exception:  # noqa: BLE001
            continue
    try:
        semantic_cache.clear()
    except Exception:  # noqa: BLE001
        pass
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path="/admin/privacy/clear-cache",
        method="POST", status_code=200, tool_name="privacy",
        tool_action="clear-cache", decision="allow",
        operator=actor.get("name", "admin"), error_message=f"cleared_keys={cleared}",
    ))
    db.commit()
    return {
        "status": "ok",
        "cleared_cache_keys": cleared,
        "note": "已清空响应/语义缓存；审计日志与模型调用记录未被删除。",
    }


@ops_router.get("/profile/preview", dependencies=[Depends(require_admin_global)])
def profile_preview(profile: str, db: Session = Depends(get_db)):
    """六模式应用前的影响预览：仅改运行时默认开关，不触碰 ToolPolicy。"""
    from gateway import profiles

    code = (profile or "").strip()
    if code not in profiles.PROFILES:
        raise GatewayError(f"未知模式：{code}", 400, "unknown_profile")
    return profiles.preview_profile(code, db)


@ops_router.get("/profile/history", dependencies=[Depends(require_admin_global)])
def profile_history(limit: int = 20, db: Session = Depends(get_db)):
    """最近的模式切换/回滚记录（含真实前后运行时值，可逐条回滚）。"""
    from gateway import profiles

    items = profiles.profile_history(db, limit=limit)
    return {
        "items": items,
        "count": len(items),
        "limit": max(1, min(int(limit or 20), 100)),
        "note": "仅记录模式会改的运行时默认值；不包含 ToolPolicy、租户自定义规则与模型通道。",
    }


@ops_router.post("/profile/rollback/{rollback_id}")
def profile_rollback(
    rollback_id: str,
    actor: dict = Depends(require_admin_write),
    db: Session = Depends(get_db),
):
    """恢复到指定模式变更前的运行时默认值；回滚本身追加历史/审计。"""
    from gateway import profiles

    try:
        return profiles.rollback_profile(db, rollback_id, actor=str(actor.get("name") or ""))
    except ValueError as exc:
        raise GatewayError(str(exc), 404, "profile_snapshot_not_found") from exc


@ops_router.get("/isolation/report", dependencies=[Depends(require_admin_global)])
def isolation_report(db: Session = Depends(get_db)):
    """基础体检：全部为可复查的运行时/配置探测，不虚构“已通过”。"""
    from types import SimpleNamespace

    from gateway.governance import response_cache as _rc
    from gateway.pipeline import _cache_scope

    checks = []

    def add(key, label, status, detail, fix=""):
        checks.append({
            "key": key, "label": label, "status": status,
            "detail": detail, "fix": fix,
        })

    try:
        payload = {"messages": [{"role": "user", "content": "__isolation_probe__"}], "temperature": 0}
        sa = _cache_scope(SimpleNamespace(id="tenant-a"), None, SimpleNamespace(agent_id="agent-a"), "chat", payload)
        sb = _cache_scope(SimpleNamespace(id="tenant-b"), None, SimpleNamespace(agent_id="agent-b"), "chat", payload)
        ka = _rc.key_for(payload, scope=sa)
        kb = _rc.key_for(payload, scope=sb)
        add("cache_scope", "缓存租户/Agent 隔离", "pass" if ka != kb else "warn",
            f"scope 探测：同 payload 不同租户/Agent key {'不同' if ka != kb else '相同（危险）'}")
    except Exception as exc:  # noqa: BLE001
        add("cache_scope", "缓存租户/Agent 隔离", "warn", f"探测失败：{exc}")

    try:
        admin_file = Path(__file__).resolve().parents[2] / "admin_key.txt"
        key = admin_file.read_text(encoding="utf-8").strip() if admin_file.exists() else ""
        # 只有文件缺失或仍是公开默认值才算警告；dev/启动器下 admin_key 可能是随机值且与默认配置一致，
        # 不应误报为“仍是默认”。
        is_default = not key or key == "gw-admin-master-key"
        add("admin_key", "管理员 Key 已随机化", "warn" if is_default else "pass",
            "admin_key.txt " + ("未发现/仍为默认" if is_default else "已存在随机 Key"), "轮换管理员 Key")
    except Exception as exc:  # noqa: BLE001
        add("admin_key", "管理员 Key 已随机化", "warn", f"检查失败：{exc}")

    try:
        hosts = []
        for c in db.query(ModelChannel).all():
            k = c.api_key or ""
            if k and not k.startswith("enc:") and "REPLACE_WITH" not in k and not k.startswith("app-copilot"):
                hosts.append(c.name)
        add("secret_storage", "渠道密钥已加密存储", "warn" if hosts else "pass",
            ("发现未加密渠道密钥：" + "、".join(hosts[:5])) if hosts else "未发现明文渠道密钥")
    except Exception as exc:  # noqa: BLE001
        add("secret_storage", "渠道密钥已加密存储", "warn", f"检查失败：{exc}")

    try:
        add("ssrf", "MCP 出站 SSRF 防护", "pass" if settings.ssrf_protection_enabled else "warn",
            "SSRF_PROTECTION_ENABLED=" + str(bool(settings.ssrf_protection_enabled)))
    except Exception:  # noqa: BLE001
        add("ssrf", "MCP 出站 SSRF 防护", "warn", "无法读取配置")

    try:
        host = os.environ.get("GATEWAY_HOST", settings.gateway_host)
        loopback = host in ("127.0.0.1", "localhost", "::1")
        add("bind_scope", "默认仅本机监听", "pass" if loopback else "warn",
            f"当前 GATEWAY_HOST={host}", "如非必要不要绑定 0.0.0.0；远程必须 HTTPS")
    except Exception as exc:  # noqa: BLE001
        add("bind_scope", "默认仅本机监听", "warn", f"检查失败：{exc}")

    try:
        caches = "redis" if settings.redis_url else "memory"
        add("cache_storage", "缓存后端与持久化", "pass",
            f"当前缓存后端：{caches}" + ("；Redis 跨重启保留，请确认 TTL/ACL/密码配置" if caches == "redis" else "；进程退出即清空"))
    except Exception:  # noqa: BLE001
        pass

    try:
        backup_candidates = [
            Path(__file__).resolve().parents[2] / "备份数据.bat",
            Path(__file__).resolve().parents[2] / "备份数据.sh",
        ]
        has_backup = any(p.exists() for p in backup_candidates)
        add("backup", "一键备份 / 恢复演练", "pass" if has_backup else "info",
            "已发现备份脚本" if has_backup else "未发现一键备份/恢复脚本", "实现数据库+主密钥分离备份")
    except Exception:  # noqa: BLE001
        pass

    # 以下两项为已知的“增强建议”，不应让整体健康判定永远失败；仍如实展示。
    add("mcp_allowlist", "MCP 域名/IP 白名单", "info", "尚未实现白名单；当前依赖 SSRF 与连接期 IP 钉扎", "补充 MCP 出站域名/IP 白名单")
    add("retention", "数据保留期与自动清理", "info", "当前未配置自动清理；隐私摘要显示真实计数", "在数据与隐私页增加保留策略")
    summary = {
        "pass": sum(1 for c in checks if c["status"] == "pass"),
        "warn": sum(1 for c in checks if c["status"] == "warn"),
        "info": sum(1 for c in checks if c["status"] == "info"),
    }
    return {
        # healthy 只由真实配置告警决定；info 为增强建议，不等于失败
        "healthy": summary["warn"] == 0,
        "summary": summary,
        "checks": checks,
        "generated_at": utcnow().isoformat(timespec="seconds") + "Z",
        "note": "体检是基础运行时探测，不等于等保/涉密测评或大厂级认证。",
    }
