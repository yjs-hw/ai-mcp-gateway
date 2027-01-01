"""管理后台 REST API：租户、应用、通道、工具、日志、账单、大盘。"""
import json
import uuid
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Cookie, Depends, Header, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from gateway.timeutil import utcnow
from gateway import auth_session
from gateway.config import settings
from gateway.security.pinned_http import pinned_sync_client
from gateway.database import get_db
from gateway.errors import GatewayError
from gateway.models import (
    AdminUser,
    AgentRegistry,
    App,
    ApprovalTicket,
    AuditChainEntry,
    AuditLog,
    Feedback,
    McpServer,
    ModelChannel,
    PolicySnapshot,
    Tenant,
    ToolPolicy,
    ToolRegistry,
)
from gateway.monitor import metrics
from gateway.security.crypto import decrypt_token, encrypt_token, token_hash

admin_router = APIRouter(prefix="/admin", tags=["admin"])


def _resolve_actor(x_admin_key: str, gw_session: Optional[str], db: Session) -> dict:
    """统一身份解析：Cookie 会话优先，其次 X-Admin-Key（程序调用/过渡期）。"""
    actor = None
    if x_admin_key:
        actor = auth_session.actor_from_key(db, x_admin_key)
    if actor is None and gw_session:
        actor = auth_session.resolve_session(db, gw_session)
    if actor is None:
        raise GatewayError("未登录或登录已过期，请重新登录", 401, "admin_unauthorized")
    auth_session.set_actor(actor)
    db.info["actor"] = actor
    return actor


def require_admin(
    x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    gw_session: Optional[str] = Cookie(default=None, alias=auth_session.SESSION_COOKIE),
    db: Session = Depends(get_db),
) -> dict:
    """读权限：会话或密钥均可。"""
    return _resolve_actor(x_admin_key, gw_session, db)


def require_admin_write(
    request: Request,
    x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    gw_session: Optional[str] = Cookie(default=None, alias=auth_session.SESSION_COOKIE),
    db: Session = Depends(get_db),
) -> dict:
    """写权限：auditor 只读；tenant_admin 不能动全局账号/租户/通道。"""
    actor = _resolve_actor(x_admin_key, gw_session, db)
    role = actor.get("role")
    if role == "auditor":
        raise GatewayError("没有权限：审计员为只读账号，不能做修改操作", 403, "rbac_forbidden")
    if role == "tenant_admin":
        # 当前没有为 tenant_admin 实现按租户过滤的写接口；默认拒绝全部写入，
        # 避免其配置 stdio MCP（本机命令执行）、换 Key、修改全局策略或复核他租户工单。
        raise GatewayError(
            "没有权限：租户管理员当前仅可只读访问，写接口尚未按租户开放",
            403, "rbac_forbidden",
        )
    return actor


def require_admin_global(actor: dict = Depends(require_admin)) -> dict:
    """全局只读接口：仅 owner/admin/auditor；tenant_admin 只能访问本租户数据。

    tenant_admin 的写接口已由 require_admin_write 全部拒绝；读接口先收紧
    全局配置/运维视图，再在租户数据接口强制 tenant_id 过滤（见 _tenant_admin_scope）。
    """
    if actor.get("role") == "tenant_admin":
        raise GatewayError(
            "没有权限：租户管理员只能访问本租户数据",
            403, "rbac_forbidden",
        )
    return actor


def _tenant_admin_scope(actor: dict) -> Optional[str]:
    """返回 tenant_admin 必须使用的租户过滤值；其他角色返回 None（不限制）。

    未绑定 tenant_id 的 tenant_admin（历史数据或异常账号）必须拒绝，不能因为
    缺少过滤条件而看到全部租户数据。
    """
    if actor.get("role") == "tenant_admin":
        tenant_id = str(actor.get("tenant_id") or "").strip()
        if not tenant_id:
            raise GatewayError("租户管理员未绑定租户", 403, "rbac_forbidden")
        return tenant_id
    return None


def _mask_secret(value: str) -> str:
    """列表接口脱敏：保留可辨识前缀/尾部，不返回完整凭据。"""
    text = str(value or "")
    if len(text) <= 8:
        return "****"
    return f"{text[:4]}…{text[-4:]}"


def _may_view_plaintext(actor: dict) -> bool:
    """完整租户/应用 Key 仅对 owner/admin 可见；auditor 与 tenant_admin 一律掩码。"""
    return actor.get("role") in ("owner", "admin")


# ----------------------------------------------------------------------
# 登录 / 会话（企业级账号体系；Key 仍兼容程序调用）
# ----------------------------------------------------------------------
class LoginIn(BaseModel):
    name: str = ""
    password: str = ""
    admin_key: str = ""
    totp: str = ""


class PasswordIn(BaseModel):
    old_password: str = ""
    new_password: str


@admin_router.post("/auth/login")
def auth_login(
    body: LoginIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """账号密码登录，或用管理员 Key 换取会话。成功后下发 HttpOnly Cookie。"""
    client_ip = request.client.host if request.client else ""
    identity = f"{body.name.strip() or 'key'}@{client_ip}"
    blocked = auth_session.login_blocked(identity)
    if blocked > 0:
        raise GatewayError(
            f"登录失败次数过多，请 {blocked} 秒后再试", 429, "login_locked"
        )

    actor = None
    if body.admin_key.strip():
        actor = auth_session.actor_from_key(db, body.admin_key.strip())
    elif body.name.strip() and body.password:
        actor = auth_session.actor_from_login(db, body.name.strip(), body.password)
    if actor is None:
        auth_session.record_login_failure(identity)
        raise GatewayError("账号或密码不正确，或该 Key 无效", 401, "bad_credentials")

    # 账号开启 TOTP 后，必须带动态码
    if actor.get("via") == "password" and actor.get("user_id"):
        user = db.query(AdminUser).filter(AdminUser.id == actor["user_id"]).first()
        if user is not None and user.totp_enabled:
            from gateway import totp as _totp

            if not _totp.verify(user.totp_secret, body.totp):
                auth_session.record_login_failure(identity)
                raise GatewayError("动态验证码不正确", 401, "totp_required")

    auth_session.clear_login_failures(identity)
    token = auth_session.create_session(
        db, name=actor["name"], role=actor["role"],
        user_id=actor["user_id"], client_ip=client_ip,
    )
    response.set_cookie(
        auth_session.SESSION_COOKIE, token, httponly=True, samesite="lax",
        max_age=auth_session.SESSION_HOURS * 3600, path="/",
    )
    auth_session.set_actor(actor)
    return {"ok": True, "actor": actor,
            "expires_in": auth_session.SESSION_HOURS * 3600}


@admin_router.post("/auth/logout")
def auth_logout(
    response: Response,
    gw_session: Optional[str] = Cookie(default=None, alias=auth_session.SESSION_COOKIE),
    db: Session = Depends(get_db),
):
    auth_session.revoke_session(db, gw_session)
    auth_session.clear_actor()
    response.delete_cookie(auth_session.SESSION_COOKIE, path="/")
    return {"ok": True}


@admin_router.get("/auth/me")
def auth_me(actor: dict = Depends(require_admin)):
    return actor


@admin_router.post("/auth/password", dependencies=[Depends(require_admin_write)])
def set_password(body: PasswordIn, db: Session = Depends(get_db)):
    """给当前登录账号设置/修改密码（内置 master/auditor 请用「管理员」页建账号）。"""
    actor = db.info.get("actor") or auth_session.current_actor()
    user = (
        db.query(AdminUser).filter(AdminUser.id == (actor.get("user_id") or "")).first()
        if actor.get("user_id") else None
    )
    if user is None:
        raise GatewayError("内置身份不能设置密码，请先在「管理员」页创建自己的账号", 400, "not_a_user")
    if user.password_hash and not auth_session.verify_password(body.old_password, user.password_hash):
        raise GatewayError("原密码不正确", 403, "bad_old_password")
    if len(body.new_password or "") < 8:
        raise GatewayError("新密码至少 8 位", 400, "weak_password")
    user.password_hash = auth_session.hash_password(body.new_password)
    db.commit()
    return {"ok": True, "name": user.name}


class TotpCodeIn(BaseModel):
    code: str = ""


@admin_router.post("/auth/totp/setup", dependencies=[Depends(require_admin_write)])
def totp_setup(db: Session = Depends(get_db)):
    """生成 TOTP 密钥并返回录入 URI（此时尚未启用）。"""
    from gateway import totp as _totp

    actor = db.info.get("actor") or {}
    user = (
        db.query(AdminUser).filter(AdminUser.id == (actor.get("user_id") or "")).first()
        if actor.get("user_id") else None
    )
    if user is None:
        raise GatewayError("内置身份不支持 TOTP，请用自己创建的账号", 400, "not_a_user")
    secret = _totp.generate_secret()
    user.totp_secret = secret
    user.totp_enabled = False
    db.commit()
    return {"secret": secret, "uri": _totp.provisioning_uri(secret, user.name)}


@admin_router.post("/auth/totp/enable", dependencies=[Depends(require_admin_write)])
def totp_enable(body: TotpCodeIn, db: Session = Depends(get_db)):
    """校验一次动态码后启用 TOTP。"""
    from gateway import totp as _totp

    actor = db.info.get("actor") or {}
    user = (
        db.query(AdminUser).filter(AdminUser.id == (actor.get("user_id") or "")).first()
        if actor.get("user_id") else None
    )
    if user is None or not user.totp_secret:
        raise GatewayError("请先调用 /admin/auth/totp/setup", 400, "totp_not_setup")
    if not _totp.verify(user.totp_secret, body.code):
        raise GatewayError("动态验证码不正确", 401, "bad_totp")
    user.totp_enabled = True
    db.commit()
    return {"ok": True, "enabled": True}


@admin_router.post("/auth/totp/disable", dependencies=[Depends(require_admin_write)])
def totp_disable(body: TotpCodeIn, db: Session = Depends(get_db)):
    from gateway import totp as _totp

    actor = db.info.get("actor") or {}
    user = (
        db.query(AdminUser).filter(AdminUser.id == (actor.get("user_id") or "")).first()
        if actor.get("user_id") else None
    )
    if user is None or not user.totp_enabled:
        return {"ok": True, "enabled": False}
    if not _totp.verify(user.totp_secret, body.code):
        raise GatewayError("动态验证码不正确", 401, "bad_totp")
    user.totp_enabled = False
    user.totp_secret = ""
    db.commit()
    return {"ok": True, "enabled": False}


@admin_router.get("/stats/cost", dependencies=[Depends(require_admin)])
def cost_stats(group_by: str = "tenant", hours: int = 24, db: Session = Depends(get_db)):
    """成本归因：按租户/工具/通道/模型聚合调用量、tokens、成本、缓存命中、拦截。"""
    from datetime import timedelta

    since = utcnow() - timedelta(hours=max(1, min(hours, 24 * 30)))
    q = db.query(AuditLog).filter(AuditLog.created_at >= since)
    q = q.filter(~AuditLog.path.like("/admin%"))
    actor = db.info.get("actor") or {}
    scope = _tenant_admin_scope(actor)
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    rows = q.all()

    def key_of(row):
        if group_by == "tool":
            return row.tool_name or "(对话)"
        if group_by == "channel":
            return row.channel_id or "(未知)"
        if group_by == "model":
            return row.model or "(未知)"
        return row.tenant_id or "(全局)"

    agg: dict[str, dict] = {}
    for row in rows:
        k = key_of(row)
        item = agg.setdefault(k, {"key": k, "calls": 0, "cost": 0.0,
                                  "tokens": 0, "cache_hits": 0, "denied": 0})
        item["calls"] += 1
        item["cost"] += float(row.cost or 0)
        item["tokens"] += int(row.tokens_input or 0) + int(row.tokens_output or 0)
        item["cache_hits"] += 1 if row.is_cache_hit else 0
        item["denied"] += 1 if (row.decision or "") == "deny" else 0

    items = sorted(agg.values(), key=lambda x: x["cost"], reverse=True)
    return {
        "group_by": group_by,
        "hours": hours,
        "total": {
            "calls": sum(i["calls"] for i in items),
            "cost": round(sum(i["cost"] for i in items), 4),
            "tokens": sum(i["tokens"] for i in items),
            "denied": sum(i["denied"] for i in items),
        },
        "items": items,
    }


# ----------------------------------------------------------------------
# 请求模型
# ----------------------------------------------------------------------
class TenantIn(BaseModel):
    name: str
    rate_limit: int = 600
    quota_limit: int = 1_000_000
    signature_required: bool = False
    desensitize_enabled: bool = True


class TenantUpdate(BaseModel):
    """租户配额/限流/状态调整（市场版新增：配额从展示变成可运营）。"""

    rate_limit: Optional[int] = None
    quota_limit: Optional[int] = None
    quota_used: Optional[int] = None
    enabled: Optional[bool] = None
    desensitize_enabled: Optional[bool] = None
    signature_required: Optional[bool] = None


class AppIn(BaseModel):
    tenant_id: str
    name: str
    permissions: str = "chat,embeddings,images"
    rate_limit: int = 120


class ChannelIn(BaseModel):
    name: str
    provider: str
    model: str
    aliases: str = ""
    capabilities: str = "chat"
    base_url: str
    api_key: str
    weight: int = 1
    cost_input: float = 0.0
    cost_output: float = 0.0
    precision_score: float = 80.0


class ChannelUpdate(BaseModel):
    name: Optional[str] = None
    enabled: Optional[bool] = None
    weight: Optional[int] = None
    api_key: Optional[str] = None
    cost_input: Optional[float] = None
    cost_output: Optional[float] = None
    precision_score: Optional[float] = None
    aliases: Optional[str] = None
    capabilities: Optional[str] = None


class ToolIn(BaseModel):
    name: str
    server: str = "local"
    description: str = ""
    input_schema: dict = {}
    risk_level: str = "low"
    cost_per_call: float = 0.0


class ToolPolicyIn(BaseModel):
    allowed_actions: str = "query"
    param_rules: dict = {}
    amount_threshold: float = 0.0
    rate_limit: int = 60
    policy_profile: str = "basic"  # basic / standard / fintech（动态授权模板）


# ----------------------------------------------------------------------
# 大盘
# ----------------------------------------------------------------------
@admin_router.get("/dashboard", dependencies=[Depends(require_admin_global)])
def dashboard(db: Session = Depends(get_db)):
    return {
        "realtime": metrics.snapshot(),
        "tenants": db.query(Tenant).count(),
        "apps": db.query(App).count(),
        "channels": db.query(ModelChannel).count(),
        "channels_enabled": db.query(ModelChannel)
        .filter(ModelChannel.enabled.is_(True))
        .count(),
        "today_logs": db.query(AuditLog)
        .filter(func.date(AuditLog.created_at) == utcnow().date())
        .count(),
    }


@admin_router.get("/otel/spans", dependencies=[Depends(require_admin_global)])
def otel_spans(limit: int = 50):
    """查看最近生成的 OTel GenAI span（进程内缓冲，便于对接 APM 前自检）。"""
    from gateway.monitor import otel_exporter

    return otel_exporter.peek(limit=limit)


@admin_router.get("/compat", dependencies=[Depends(require_admin_global)])
def compat_matrix():
    """协议兼容矩阵：给前端/接入文档用的能力发现接口。"""
    from gateway import __version__
    from gateway.config import settings

    return {
        "version": __version__,
        "endpoints": {
            "chat_completions": "/v1/chat/completions",
            "responses": "/v1/responses"
            if settings.protocol_compat_enabled
            else None,
            "messages": "/v1/messages"
            if settings.protocol_compat_enabled
            else None,
            "messages_count_tokens": "/v1/messages/count_tokens"
            if settings.protocol_compat_enabled
            else None,
            "embeddings": "/v1/embeddings",
            "images": "/v1/images/generations",
            "moderations": "/v1/moderations",
            "models": "/v1/models",
            "mcp_server": "/mcp",
            "tools_call": "/v1/tools/call",
        },
        "features": {
            "streaming_sse": True,
            "stream_usage_accounting": bool(settings.stream_include_usage),
            "protocol_translation": bool(settings.protocol_compat_enabled),
            "previous_response_id": True,
            "model_aliases": True,
            "strict_model_resolution": bool(settings.strict_model_resolution),
            "quota_enforced": bool(settings.quota_enforced),
            "otel_genai": bool(settings.otel_genai_enabled),
            "traceparent": True,
            "mcp_tool_annotations": True,
            "mcp_structured_content": True,
            "moderations": True,
        },
        "protocols": ["openai-chat", "openai-responses", "anthropic-messages"],
    }


@admin_router.get("/security/encryption", dependencies=[Depends(require_admin_global)])
def security_encryption(db: Session = Depends(get_db)):
    """加密盘点：主密钥指纹、各敏感字段密文/明文数量与是否需 rekey。"""
    from gateway.security.keymgmt import encryption_report

    report = encryption_report(db)
    report["oauth"] = {
        "enabled": bool(settings.oauth_enabled),
        "token_ttl": int(settings.oauth_token_ttl or 3600),
        "grant_types": ["client_credentials"],
        "scopes": ["mcp:read", "mcp:tools"],
        "token_endpoint": "/oauth/token",
        "metadata_url": "/.well-known/oauth-protected-resource",
    }
    report["tls"] = {
        "enabled": bool(settings.tls_enabled),
        "cert_dir": settings.tls_cert_dir,
    }
    return report


@admin_router.post("/security/rekey", dependencies=[Depends(require_admin_write)])
def security_rekey(body: dict, db: Session = Depends(get_db)):
    """把全部敏感字段重加密为当前主密钥的 AES-256-GCM v2 密文。"""
    if not body.get("confirm"):
        raise GatewayError("危险操作：请传 confirm=true 确认重加密", 400, "confirm_required")
    from gateway.security.keymgmt import rekey_database

    apply = bool(body.get("apply", True))
    result = rekey_database(db, apply=apply)
    if apply:
        db.add(AuditLog(
            request_id=uuid.uuid4().hex, path="/admin/security/rekey", method="POST",
            status_code=200, tool_name="encryption", tool_action="rekey",
            decision="allow", error_message=f"updated={result.get('updated')}",
        ))
        db.commit()
    return result


@admin_router.post(
    "/security/rotate-tenant-key/{tenant_id}",
    dependencies=[Depends(require_admin_write)],
)
def security_rotate_tenant_key(tenant_id: str, db: Session = Depends(get_db)):
    """轮换租户 API Key：生成新随机 Key，旧 Key 立即失效。"""
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise GatewayError("租户不存在", 404, "not_found")
    new_key = "sk-" + uuid.uuid4().hex[:32]
    tenant.api_key = encrypt_token(new_key)
    tenant.api_key_hash = token_hash(new_key)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path="/admin/security/rotate-tenant-key",
        method="POST", status_code=200, tool_name="tenant_key",
        tool_action="rotate", decision="allow", tenant_id=tenant.id,
    ))
    db.commit()
    return {
        "id": tenant.id,
        "name": tenant.name,
        "api_key": new_key,
        "note": "旧 API Key 已立即失效，请更新调用方配置",
    }


@admin_router.get("/profiles", dependencies=[Depends(require_admin_global)])
def list_target_profiles(db: Session = Depends(get_db)):
    """目标群体模式目录 + 能力矩阵（v1.3）。"""
    from gateway import profiles as _profiles

    active = _profiles.active_profile_code(db)
    return {
        "active": active,
        "profiles": _profiles.list_profiles(db),
        "matrix": _profiles.feature_matrix(),
    }


@admin_router.get("/profile", dependencies=[Depends(require_admin_global)])
def get_target_profile(db: Session = Depends(get_db)):
    from gateway import profiles as _profiles

    code = _profiles.active_profile_code(db)
    return _profiles.profile_payload(code, db)


@admin_router.post("/profile/apply", dependencies=[Depends(require_admin_write)])
def apply_target_profile(
    body: dict,
    actor: dict = Depends(require_admin_write),
    db: Session = Depends(get_db),
):
    """一键切换目标群体模式（solo/micro/smb/classified/platform/campus）。"""
    from gateway import profiles as _profiles

    code = str(body.get("profile") or body.get("code") or "").strip()
    if code not in _profiles.PROFILES:
        raise GatewayError(f"未知模式：{code}", 400, "unknown_profile")
    if body.get("confirm") is False:
        raise GatewayError("请确认切换模式（confirm=true）", 400, "confirm_required")
    return _profiles.apply_profile(
        db, code, actor=str(actor.get("name") or ""), write_audit=True
    )


@admin_router.post("/profile/recommend", dependencies=[Depends(require_admin_global)])
def recommend_target_profile(body: dict):
    """按问卷式回答推荐模式（不写库）。"""
    from gateway import profiles as _profiles

    return _profiles.recommend_profile(body)


@admin_router.get("/feedback/summary", dependencies=[Depends(require_admin)])
def feedback_summary(
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """用户反馈聚合：tenant_admin 仅看本租户；整体评分、最近反馈、按通道平均分。"""
    scope = _tenant_admin_scope(actor)
    q = db.query(Feedback)
    if scope is not None:
        q = q.filter(Feedback.tenant_id == scope)
    rows = q.order_by(Feedback.created_at.desc()).limit(200).all()
    if not rows:
        return {"count": 0, "average_rating": None, "by_channel": [], "recent": []}
    by_channel: dict[str, list[int]] = {}
    for r in rows:
        if r.channel_id:
            by_channel.setdefault(r.channel_id, []).append(int(r.rating))
    return {
        "count": len(rows),
        "average_rating": round(sum(r.rating for r in rows) / len(rows), 2),
        "by_channel": [
            {"channel_id": cid, "count": len(vals), "average": round(sum(vals) / len(vals), 2)}
            for cid, vals in sorted(by_channel.items(), key=lambda kv: -len(kv[1]))
        ],
        "recent": [
            {"id": r.id, "request_id": r.request_id, "channel_id": r.channel_id,
             "rating": r.rating, "comment": r.comment or "",
             "created_at": r.created_at.isoformat() if r.created_at else None}
            for r in rows[:20]
        ],
    }


@admin_router.get("/ai-value", dependencies=[Depends(require_admin)])
def ai_value_report(
    days: int = 7,
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """AI 价值看板：tenant_admin 仅统计本租户；缓存节省、模型用量、工具治理、Agent 与反馈。"""
    days = max(1, min(int(days or 7), 90))
    cutoff = utcnow() - timedelta(days=days)
    scope = _tenant_admin_scope(actor)
    q = db.query(AuditLog).filter(AuditLog.created_at >= cutoff)
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    logs = q.all()
    cache_hits = sum(1 for r in logs if r.is_cache_hit)
    paid_chat = [
        r for r in logs
        if r.path in ("/v1/chat/completions", "/v1/messages", "/v1/responses")
        and not r.is_cache_hit and r.cost > 0
    ]
    avg_paid_cost = (sum(r.cost for r in paid_chat) / len(paid_chat)) if paid_chat else 0.0
    cache_saving = round(cache_hits * avg_paid_cost, 4)
    tokens_in = sum(int(r.tokens_input or 0) for r in logs)
    tokens_out = sum(int(r.tokens_output or 0) for r in logs)
    models: dict[str, dict] = {}
    for r in logs:
        if r.model:
            m = models.setdefault(r.model, {"model": r.model, "calls": 0, "cost": 0.0, "tokens": 0})
            m["calls"] += 1
            m["cost"] += float(r.cost or 0)
            m["tokens"] += int(r.tokens_input or 0) + int(r.tokens_output or 0)
    for m in models.values():
        m["cost"] = round(m["cost"], 4)
    tool_calls = sum(1 for r in logs if r.tool_name)
    return {
        "window_days": days,
        "requests": len(logs),
        "tokens_input": tokens_in,
        "tokens_output": tokens_out,
        "cost": round(sum(float(r.cost or 0) for r in logs), 4),
        "cache_hits": cache_hits,
        "cache_hit_rate": round(cache_hits / len(logs), 4) if logs else 0.0,
        "estimated_cache_saving": cache_saving,
        "tool_calls": tool_calls,
        "human_confirmations": sum(1 for r in logs if r.decision == "human_confirm"),
        "agent_runs": sum(1 for r in logs if r.path == "/v1/agents/run"),
        "feedback_count": (
            db.query(func.count(Feedback.id))
            .filter(Feedback.tenant_id == scope)
            .scalar()
            if scope is not None
            else (db.query(func.count(Feedback.id)).scalar() or 0)
        ) or 0,
        "top_models": sorted(models.values(), key=lambda m: -m["calls"])[:10],
        "note": "estimated_cache_saving 为按同窗口非缓存请求平均成本估算，仅作运营参考。",
    }


# ----------------------------------------------------------------------
# 租户
# ----------------------------------------------------------------------
@admin_router.get("/tenants", dependencies=[Depends(require_admin)])
def list_tenants(
    actor: dict = Depends(require_admin), db: Session = Depends(get_db)
):
    """租户列表：租户管理员只看到自己的租户；非 owner/admin 不返回明文 Key。"""
    query = db.query(Tenant)
    scope = _tenant_admin_scope(actor)
    if scope is not None:
        query = query.filter(Tenant.id == scope)
    show_plain = _may_view_plaintext(actor)
    out = []
    for t in query.all():
        api_key = decrypt_token(t.api_key)
        secret = decrypt_token(t.secret)
        out.append({
            "id": t.id,
            "name": t.name,
            "api_key": api_key if show_plain else _mask_secret(api_key),
            "secret": secret if show_plain else _mask_secret(secret),
            "rate_limit": t.rate_limit,
            "quota_limit": t.quota_limit,
            "quota_used": t.quota_used,
            "enabled": t.enabled,
        })
    return out


@admin_router.post("/tenants", dependencies=[Depends(require_admin_write)])
def create_tenant(body: TenantIn, db: Session = Depends(get_db)):
    api_key = "sk-" + uuid.uuid4().hex[:32]
    secret = uuid.uuid4().hex
    tenant = Tenant(
        name=body.name,
        api_key=encrypt_token(api_key),
        api_key_hash=token_hash(api_key),
        secret=encrypt_token(secret),
        rate_limit=body.rate_limit,
        quota_limit=body.quota_limit,
        signature_required=body.signature_required,
        desensitize_enabled=body.desensitize_enabled,
    )
    db.add(tenant)
    db.commit()
    return {"id": tenant.id, "api_key": api_key, "secret": secret}


@admin_router.put("/tenants/{tenant_id}", dependencies=[Depends(require_admin_write)])
def update_tenant(
    tenant_id: str, body: TenantUpdate, db: Session = Depends(get_db)
):
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise GatewayError("租户不存在", 404, "not_found")
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(tenant, field, value)
    db.commit()
    return {
        "id": tenant.id,
        "quota_limit": tenant.quota_limit,
        "quota_used": tenant.quota_used,
        "rate_limit": tenant.rate_limit,
        "enabled": tenant.enabled,
    }


@admin_router.delete("/tenants/{tenant_id}", dependencies=[Depends(require_admin_write)])
def delete_tenant(tenant_id: str, db: Session = Depends(get_db)):
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise GatewayError("租户不存在", 404, "not_found")
    db.delete(tenant)
    db.commit()
    return {"deleted": tenant_id}


# ----------------------------------------------------------------------
# 应用
# ----------------------------------------------------------------------
@admin_router.get("/apps", dependencies=[Depends(require_admin)])
def list_apps(actor: dict = Depends(require_admin), db: Session = Depends(get_db)):
    """应用列表：tenant_admin 仅见本租户应用；非 owner/admin 不返回明文 app_key。"""
    query = db.query(App)
    scope = _tenant_admin_scope(actor)
    if scope is not None:
        query = query.filter(App.tenant_id == scope)
    show_plain = _may_view_plaintext(actor)
    return [
        {
            "id": a.id,
            "tenant_id": a.tenant_id,
            "name": a.name,
            "app_key": decrypt_token(a.app_key) if show_plain else _mask_secret(decrypt_token(a.app_key)),
            "permissions": a.permissions,
            "rate_limit": a.rate_limit,
            "enabled": a.enabled,
        }
        for a in query.all()
    ]


@admin_router.post("/apps", dependencies=[Depends(require_admin_write)])
def create_app(body: AppIn, db: Session = Depends(get_db)):
    app_key = "app-" + uuid.uuid4().hex[:24]
    app = App(
        tenant_id=body.tenant_id,
        name=body.name,
        app_key=encrypt_token(app_key),
        app_key_hash=token_hash(app_key),
        permissions=body.permissions,
        rate_limit=body.rate_limit,
    )
    db.add(app)
    db.commit()
    return {"id": app.id, "app_key": app_key}


# ----------------------------------------------------------------------
# 模型通道
# ----------------------------------------------------------------------
@admin_router.get("/channels", dependencies=[Depends(require_admin_global)])
def list_channels(db: Session = Depends(get_db)):
    return [
        {
            "id": c.id,
            "name": c.name,
            "provider": c.provider,
            "model": c.model,
            "aliases": c.aliases or "",
            "capabilities": c.capabilities,
            "base_url": c.base_url,
            "weight": c.weight,
            "cost_input": c.cost_input,
            "cost_output": c.cost_output,
            "precision_score": c.precision_score,
            "latency_ms": c.latency_ms,
            "error_rate": c.error_rate,
            "last_probe_at": c.last_probe_at.isoformat() if c.last_probe_at else None,
            "last_probe_ok": c.last_probe_ok,
            "enabled": c.enabled,
        }
        for c in db.query(ModelChannel).all()
    ]


@admin_router.post("/channels/{channel_id}/probe", dependencies=[Depends(require_admin_write)])
async def probe_single_channel(channel_id: str, db: Session = Depends(get_db)):
    """一键健康探测：发送最小请求并更新延迟/错误率/熔断观测。"""
    from gateway.scheduler.probe import probe_channel

    channel = db.get(ModelChannel, channel_id)
    if channel is None:
        raise GatewayError("通道不存在", 404, "not_found")
    return await probe_channel(db, channel)


@admin_router.post("/channels/probe-all", dependencies=[Depends(require_admin_write)])
async def probe_all_channels(db: Session = Depends(get_db)):
    """探测所有已启用对话通道（管理员手动触发，可能产生极小上游费用）。"""
    from gateway.scheduler.probe import probe_all

    results = await probe_all(db)
    return {
        "count": len(results),
        "ok": sum(1 for r in results if r["ok"]),
        "results": results,
    }


@admin_router.post("/route/explain", dependencies=[Depends(require_admin_global)])
def route_explain(body: dict, db: Session = Depends(get_db)):
    """解释一次路由决策：候选通道五维得分、权重与健康惩罚明细。"""
    from gateway.router import classify_task
    from gateway.scheduler import scheduler

    strategy = str(body.get("strategy") or "smart")
    scenario = str(body.get("scenario") or "balanced")
    requested = str(body.get("model") or "auto")
    channels = (
        db.query(ModelChannel)
        .filter(
            ModelChannel.enabled.is_(True),
            ModelChannel.capabilities.contains("chat"),
        )
        .all()
    )
    if requested not in ("", "auto"):
        exact = [
            c for c in channels
            if c.model == requested
            or requested in {a.strip() for a in (c.aliases or "").split(",") if a.strip()}
        ]
        if exact:
            channels = exact
    raw_messages = body.get("messages")
    if isinstance(raw_messages, list):
        messages = raw_messages
    else:
        messages = [{"role": "user", "content": str(raw_messages or body.get("prompt") or "")}]
    payload = {"messages": messages}
    explanation = scheduler.explain(channels, strategy, scenario, key=requested or "default")
    explanation["requested_model"] = requested
    explanation["task_classification"] = classify_task(payload)
    return explanation


@admin_router.post("/channels", dependencies=[Depends(require_admin_write)])
def create_channel(body: ChannelIn, db: Session = Depends(get_db)):
    data = body.model_dump()
    data["api_key"] = encrypt_token(data["api_key"])  # 密文入库，运行时动态解密
    channel = ModelChannel(**data)
    db.add(channel)
    db.commit()
    return {"id": channel.id}


@admin_router.put("/channels/{channel_id}", dependencies=[Depends(require_admin_write)])
def update_channel(
    channel_id: str, body: ChannelUpdate, db: Session = Depends(get_db)
):
    channel = db.get(ModelChannel, channel_id)
    if not channel:
        raise GatewayError("通道不存在", 404, "not_found")
    for field, value in body.model_dump(exclude_none=True).items():
        if field == "api_key" and value:
            value = encrypt_token(value)
        setattr(channel, field, value)
    db.commit()
    return {"id": channel_id, "updated": True}


@admin_router.delete("/channels/{channel_id}", dependencies=[Depends(require_admin_write)])
def delete_channel(channel_id: str, db: Session = Depends(get_db)):
    channel = db.get(ModelChannel, channel_id)
    if not channel:
        raise GatewayError("通道不存在", 404, "not_found")
    db.delete(channel)
    db.commit()
    return {"deleted": channel_id}


# ----------------------------------------------------------------------
# MCP 工具注册与授权策略
# ----------------------------------------------------------------------
@admin_router.get("/tools", dependencies=[Depends(require_admin_global)])
def list_tools(db: Session = Depends(get_db)):
    tools = db.query(ToolRegistry).all()
    return [
        {
            "id": t.id,
            "name": t.name,
            "server": t.server,
            "description": t.description,
            "risk_level": t.risk_level,
            "cost_per_call": t.cost_per_call,
            "enabled": t.enabled,
            "is_demo": bool(getattr(t, "is_demo", False)),
            "policies": [
                {
                    "id": p.id,
                    "tenant_id": p.tenant_id,
                    "allowed_actions": p.allowed_actions,
                    "amount_threshold": p.amount_threshold,
                    "rate_limit": p.rate_limit,
                    "policy_profile": p.policy_profile,
                }
                for p in t.policies
            ],
        }
        for t in tools
    ]


@admin_router.post("/tools", dependencies=[Depends(require_admin_write)])
def register_tool(body: ToolIn, db: Session = Depends(get_db)):
    if db.query(ToolRegistry).filter(ToolRegistry.name == body.name).first():
        raise GatewayError("工具已注册", 409, "tool_exists")
    tool = ToolRegistry(
        name=body.name,
        server=body.server,
        description=body.description,
        input_schema=json.dumps(body.input_schema, ensure_ascii=False),
        risk_level=body.risk_level,
        cost_per_call=body.cost_per_call,
    )
    db.add(tool)
    db.flush()
    db.add(ToolPolicy(tool_id=tool.id, tenant_id=None))
    db.commit()
    return {"id": tool.id, "name": tool.name}


@admin_router.put("/tools/{tool_id}/policy", dependencies=[Depends(require_admin_write)])
def update_tool_policy(
    tool_id: str, body: ToolPolicyIn, tenant_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    tool = db.get(ToolRegistry, tool_id)
    if not tool:
        raise GatewayError("工具不存在", 404, "not_found")
    policy = (
        db.query(ToolPolicy)
        .filter(ToolPolicy.tool_id == tool_id, ToolPolicy.tenant_id == tenant_id)
        .first()
    )
    if policy is None:
        policy = ToolPolicy(tool_id=tool_id, tenant_id=tenant_id)
        db.add(policy)
    policy.allowed_actions = body.allowed_actions
    policy.param_rules = json.dumps(body.param_rules, ensure_ascii=False)
    policy.amount_threshold = body.amount_threshold
    policy.rate_limit = body.rate_limit
    if body.policy_profile in ("basic", "standard", "fintech"):
        policy.policy_profile = body.policy_profile
    db.commit()
    return {"id": policy.id, "updated": True, "profile": policy.policy_profile}


@admin_router.delete("/tools/{tool_id}", dependencies=[Depends(require_admin_write)])
def delete_tool(tool_id: str, db: Session = Depends(get_db)):
    tool = db.get(ToolRegistry, tool_id)
    if not tool:
        raise GatewayError("工具不存在", 404, "not_found")
    db.delete(tool)
    db.commit()
    return {"deleted": tool_id}


# ----------------------------------------------------------------------
# 审计日志与账单
# ----------------------------------------------------------------------
@admin_router.get("/logs", dependencies=[Depends(require_admin)])
def list_logs(limit: int = 100, db: Session = Depends(get_db)):
    actor = db.info.get("actor") or {}
    scope = _tenant_admin_scope(actor)
    q = db.query(AuditLog)
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    logs = q.order_by(AuditLog.created_at.desc()).limit(min(limit, 500)).all()
    return [
        {
            "request_id": log.request_id,
            "tenant_id": log.tenant_id,
            "app_id": log.app_id,
            "provider": log.provider,
            "model": log.model,
            "path": log.path,
            "status_code": log.status_code,
            "operator": log.operator or "",
            "latency_ms": log.latency_ms,
            "tokens_input": log.tokens_input,
            "tokens_output": log.tokens_output,
            "cost": log.cost,
            "is_cache_hit": log.is_cache_hit,
            "ttft_ms": log.ttft_ms,
            "tool_name": log.tool_name,
            "tool_action": log.tool_action,
            "decision": log.decision,
            "chain_hash": log.chain_hash,
            "decision_event": log.decision_event,
            "error_message": log.error_message,
            "created_at": log.created_at,
        }
        for log in logs
    ]


@admin_router.get("/billing", dependencies=[Depends(require_admin)])
def billing(actor: dict = Depends(require_admin), db: Session = Depends(get_db)):
    scope = _tenant_admin_scope(actor)
    q = (
        db.query(
            AuditLog.tenant_id,
            AuditLog.provider,
            AuditLog.model,
            func.count(AuditLog.id),
            func.sum(AuditLog.tokens_input),
            func.sum(AuditLog.tokens_output),
            func.sum(AuditLog.cost),
        )
        .filter(AuditLog.provider.isnot(None))
        .filter(AuditLog.is_cache_hit.is_(False))
    )
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    rows = q.group_by(
        AuditLog.tenant_id, AuditLog.provider, AuditLog.model
    ).all()
    return [
        {
            "tenant_id": r[0],
            "provider": r[1],
            "model": r[2],
            "calls": r[3],
            "tokens_input": int(r[4] or 0),
            "tokens_output": int(r[5] or 0),
            "cost": round(float(r[6] or 0), 6),
        }
        for r in rows
    ]


# ----------------------------------------------------------------------
# CSV 导出（中小企业报账/审计留档：带 UTF-8 BOM，Excel 直接打开不乱码）
# ----------------------------------------------------------------------
def _csv_response(rows: list[list], filename: str) -> "Response":
    import csv
    import io

    from fastapi.responses import PlainTextResponse

    buf = io.StringIO()
    writer = csv.writer(buf)
    for row in rows:
        writer.writerow(row)
    body = "\ufeff" + buf.getvalue()  # BOM：Excel 识别 UTF-8
    return PlainTextResponse(
        body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@admin_router.get("/audit/export.csv", dependencies=[Depends(require_admin)])
def export_audit_csv(
    limit: int = 10000,
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """审计日志 CSV 导出（tenant_admin 仅导出本租户，最近 limit 条）。"""
    scope = _tenant_admin_scope(actor)
    q = db.query(AuditLog)
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    logs = q.order_by(AuditLog.created_at.desc()).limit(min(limit, 100000)).all()
    rows = [[
        "时间", "租户ID", "应用ID", "厂商", "模型", "接口", "状态码", "时延(ms)",
        "输入Token", "输出Token", "成本(元)", "缓存命中", "决策", "工具", "动作", "错误信息",
    ]]
    for log in logs:
        rows.append([
            str(log.created_at or ""), str(log.tenant_id or ""), str(log.app_id or ""),
            str(log.provider or ""), str(log.model or ""), str(log.path or ""),
            str(log.status_code or ""), str(log.latency_ms or ""),
            str(log.tokens_input or 0), str(log.tokens_output or 0),
            f"{float(log.cost or 0):.6f}", "是" if log.is_cache_hit else "否",
            str(log.decision or ""), str(log.tool_name or ""), str(log.tool_action or ""),
            str(log.error_message or ""),
        ])
    return _csv_response(rows, "audit_logs.csv")


@admin_router.get("/billing/export.csv", dependencies=[Depends(require_admin)])
def export_billing_csv(
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """账单 CSV 导出（tenant_admin 仅导出本租户；按租户/厂商/模型聚合）。"""
    scope = _tenant_admin_scope(actor)
    q = (
        db.query(
            AuditLog.tenant_id,
            AuditLog.provider,
            AuditLog.model,
            func.count(AuditLog.id),
            func.sum(AuditLog.tokens_input),
            func.sum(AuditLog.tokens_output),
            func.sum(AuditLog.cost),
        )
        .filter(AuditLog.provider.isnot(None))
        .filter(AuditLog.is_cache_hit.is_(False))
    )
    if scope is not None:
        q = q.filter(AuditLog.tenant_id == scope)
    rows = q.group_by(
        AuditLog.tenant_id, AuditLog.provider, AuditLog.model
    ).all()
    data = [["租户ID", "厂商", "模型", "调用次数", "输入Token", "输出Token", "成本(元)"]]
    for r in rows:
        data.append([
            str(r[0] or ""), str(r[1] or ""), str(r[2] or ""),
            str(r[3]), str(int(r[4] or 0)), str(int(r[5] or 0)),
            f"{float(r[6] or 0):.6f}",
        ])
    return _csv_response(data, "billing.csv")


# ----------------------------------------------------------------------
# AI Copilot 策略下发：技术人员定边界、AI 助手做配置、网关底层强拦截
# ----------------------------------------------------------------------
class PolicyApplyIn(BaseModel):
    target_profile: str            # basic / standard / fintech
    tool_names: list[str] = []      # 空=全部启用工具
    action: str = "apply"           # AI 解析出的动作；审计日志清理类动作刚性拒绝


# 降级方向表：高安全画像禁止被 AI 单方面下调
_DOWNGRADE = {"fintech": {"basic", "standard"}, "standard": {"basic"}}


@admin_router.post("/policy/apply", dependencies=[Depends(require_admin_write)])
def apply_policy(body: PolicyApplyIn, db: Session = Depends(get_db)):
    from gateway.mcp.policy import PROFILE_TEMPLATES

    if body.target_profile not in PROFILE_TEMPLATES:
        raise GatewayError("未知授权模板", 400, "bad_profile")

    # 刚性拦截一：审计日志清理/删除类请求一律拒绝
    action_l = (body.action or "").lower()
    if ("audit" in action_l and any(k in action_l for k in ("delete", "clear", "drop", "erase"))) or "delete_audit" in action_l:
        raise GatewayError(
            "刚性拦截：AI 助手禁止删除/清理审计日志", 403, "rbac_forbidden"
        )

    tools = db.query(ToolRegistry).filter(ToolRegistry.enabled.is_(True)).all()
    if body.tool_names:
        wanted = set(body.tool_names)
        tools = [t for t in tools if t.name in wanted]

    tpl = PROFILE_TEMPLATES[body.target_profile]
    applied: list[str] = []
    blocked: list[dict] = []
    for tool in tools:
        pol = (
            db.query(ToolPolicy)
            .filter(ToolPolicy.tool_id == tool.id, ToolPolicy.tenant_id.is_(None))
            .first()
        )
        current = (pol.policy_profile if pol else "basic") or "basic"

        # 刚性拦截二：禁止高安全画像违规降级
        if current in _DOWNGRADE and body.target_profile in _DOWNGRADE[current]:
            blocked.append({"tool": tool.name, "reason": f"违规降级 {current}→{body.target_profile}"})
            continue

        if pol is None:
            pol = ToolPolicy(tool_id=tool.id, tenant_id=None)
            db.add(pol)
        pol.policy_profile = body.target_profile
        pol.allowed_actions = tpl["allowed_actions"]
        pol.amount_threshold = tpl["amount_threshold"]
        pol.rate_limit = tpl["rate_limit"]
        applied.append(tool.name)

    db.commit()
    return {
        "target_profile": body.target_profile,
        "applied": applied,
        "blocked": blocked,
        "note": "刚性规则已执行：审计日志清理请求与违规降级已拒绝",
    }


# ----------------------------------------------------------------------
# 接入自检：可操作中文诊断（便于非专业用户排查）
# ----------------------------------------------------------------------
@admin_router.get("/selfcheck", dependencies=[Depends(require_admin_global)])
def selfcheck(db: Session = Depends(get_db)):
    """一键诊断：依赖、数据库、通道、安全默认项，返回可操作中文提示。"""

    checks = []

    # 1. 数据库与 seed
    try:
        tenant_n = db.query(Tenant).count()
        tool_n = db.query(ToolRegistry).count()
        checks.append({"item": "数据库与初始化", "ok": tenant_n > 0,
                       "detail": f"租户 {tenant_n} 个、工具 {tool_n} 个",
                       "fix": "若为 0，重启启动器自动 seed"})
    except Exception as exc:
        checks.append({"item": "数据库连接", "ok": False, "detail": str(exc)[:80],
                       "fix": "检查 data 目录写权限"})

    # 2. 通道可用性
    channels = db.query(ModelChannel).all()
    real = [c for c in channels if c.api_key and not c.api_key.startswith("REPLACE")]
    checks.append({"item": "模型通道", "ok": len(real) > 0,
                   "detail": f"共 {len(channels)} 个，已配置真实 Key {len(real)} 个",
                   "fix": "未配置真实 Key 时用演示上游走通流程；配置后转发需填厂商 Key"})

    # 3. 安全默认项（易用性不减安全）
    sec = {
        "注入检测": settings.prompt_inject_enabled,
        "出站SSRF防护": settings.ssrf_protection_enabled,
        "会话预算熔断": settings.session_budget_enabled,
        "死循环指纹": settings.fingerprint_enabled,
        "PII脱敏": settings.desensitize_enabled,
    }
    off = [k for k, v in sec.items() if not v]
    checks.append({"item": "安全默认基线", "ok": len(off) == 0,
                   "detail": "；".join(f"{k}={'开' if v else '关'}" for k, v in sec.items()),
                   "fix": f"以下安全项被关闭：{off}（低权限不可关闭）" if off else "全部默认开启"})

    # 4. 上游连通性（仅对已配真实 Key 的通道做 HEAD/GET 轻探）
    reachable = 0
    for c in real[:3]:
        try:
            # 与真实调用同一套出站校验：自检不能成为探测内网的旁路
            if settings.ssrf_protection_enabled:
                from gateway.security.ssrf import assert_url_allowed

                assert_url_allowed(c.base_url)
            with pinned_sync_client(timeout=3, follow_redirects=False) as _client:
                _client.get(c.base_url)
            reachable += 1
        except Exception:
            pass
    checks.append({"item": "上游连通性", "ok": reachable > 0 or len(real) == 0,
                   "detail": f"{reachable}/{min(len(real), 3)} 个可达",
                   "fix": "不可达请检查 base_url 与网络"})

    passed = sum(1 for c in checks if c["ok"])
    return {"summary": f"{passed}/{len(checks)} 项通过", "checks": checks}


# ----------------------------------------------------------------------
# 外部 MCP Server（网关作为客户端挂载其工具）
# ----------------------------------------------------------------------
class McpServerIn(BaseModel):
    name: str
    transport: str = "http"  # http / stdio
    url: str = ""
    auth_token: str = ""
    prefix: str = ""
    enabled: bool = True
    command: str = ""
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)  # 可能含密钥，加密落库且不回显
    cwd: str = ""


def _mcp_args_of(srv: McpServer) -> list:
    try:
        args = json.loads(srv.args_json or "[]")
    except Exception:  # noqa: BLE001
        return []
    return args if isinstance(args, list) else []


@admin_router.get("/mcp_servers", dependencies=[Depends(require_admin_global)])
def list_mcp_servers(db: Session = Depends(get_db)):
    return [
        {
            "id": s.id, "name": s.name, "url": s.url, "prefix": s.prefix,
            "enabled": s.enabled,
            "transport": s.transport or "http",
            "command": s.command or "",
            "args": _mcp_args_of(s),
            "cwd": s.cwd or "",
            "has_env": bool(s.env_json),
            "tools": len(json.loads(s.tools_json or "[]")),
            "last_sync_at": s.last_sync_at.isoformat() if s.last_sync_at else None,
        }
        for s in db.query(McpServer).all()
    ]


@admin_router.post("/mcp_servers", dependencies=[Depends(require_admin_write)])
async def create_mcp_server(body: McpServerIn, db: Session = Depends(get_db)):
    from gateway.mcp.client import sync_server

    transport = (body.transport or "http").strip().lower() or "http"
    if transport not in ("http", "stdio"):
        raise GatewayError("transport 只允许 http 或 stdio", 400, "bad_transport")

    args = [str(a) for a in body.args]
    env = dict(body.env)
    command = ""
    cwd = ""
    if transport == "http":
        if not body.url.startswith(("http://", "https://")):
            raise GatewayError("url 必须以 http:// 或 https:// 开头", 400, "bad_url")
        # HTTP 传输不使用本机启动参数；清空以免把无用密钥一并保存
        args, env = [], {}
    else:
        command = (body.command or "").strip()
        cwd = (body.cwd or "").strip()
        if not command:
            raise GatewayError("stdio 传输必须提供 command", 400, "bad_mcp_stdio_command")
        if "\x00" in command or any("\x00" in a for a in args) or "\x00" in cwd:
            raise GatewayError("command/args/cwd 含非法字符", 400, "bad_mcp_stdio_config")
        for key, value in env.items():
            if not isinstance(key, str) or not key or "=" in key or "\x00" in key:
                raise GatewayError("env 变量名不合法", 400, "bad_mcp_env")
            if not isinstance(value, str) or "\x00" in value:
                raise GatewayError("env 变量值不合法", 400, "bad_mcp_env")

    if db.query(McpServer).filter(McpServer.name == body.name).first():
        raise GatewayError("同名 MCP Server 已存在", 409, "mcp_exists")
    srv = McpServer(
        name=body.name, transport=transport, url=body.url,
        auth_token=encrypt_token(body.auth_token) if body.auth_token else "",
        command=command,
        args_json=json.dumps(args, ensure_ascii=False),
        env_json=encrypt_token(json.dumps(env, ensure_ascii=False)) if env else "",
        cwd=cwd,
        prefix=body.prefix, enabled=body.enabled,
    )
    db.add(srv)
    db.commit()
    server_id = srv.id
    try:
        sync = await sync_server(db, srv)
    except Exception:
        # 首次 sync 失败：回滚半成品 Server / 工具 / 策略 / 路由，避免留下不可用条目
        from gateway.mcp.client import _drop_routes

        try:
            db.rollback()
            for tool in (
                db.query(ToolRegistry)
                .filter(ToolRegistry.server == f"mcp:{server_id}")
                .all()
            ):
                db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).delete()
                db.delete(tool)
            row = db.get(McpServer, server_id)
            if row is not None:
                db.delete(row)
            db.commit()
        except Exception:  # noqa: BLE001 - 清理失败不掩盖原始同步错误
            db.rollback()
        _drop_routes(server_id)
        try:
            from gateway.mcp.client import _mark_routes_changed

            _mark_routes_changed(db)
        except Exception:  # noqa: BLE001
            pass
        raise
    srv.last_sync_at = utcnow()
    db.commit()
    return {"id": srv.id, "transport": srv.transport, "sync": sync}


@admin_router.post("/mcp_servers/{server_id}/sync", dependencies=[Depends(require_admin_write)])
async def resync_mcp_server(server_id: str, db: Session = Depends(get_db)):
    from gateway.mcp.client import sync_server

    srv = db.get(McpServer, server_id)
    if srv is None:
        raise GatewayError("MCP Server 不存在", 404, "not_found")
    sync = await sync_server(db, srv)
    srv.last_sync_at = utcnow()
    db.commit()
    return {"id": srv.id, "sync": sync}


@admin_router.delete("/mcp_servers/{server_id}", dependencies=[Depends(require_admin_write)])
def delete_mcp_server(server_id: str, db: Session = Depends(get_db)):
    from gateway.mcp.client import _drop_routes

    srv = db.get(McpServer, server_id)
    if srv is None:
        raise GatewayError("MCP Server 不存在", 404, "not_found")
    for tool in db.query(ToolRegistry).filter(ToolRegistry.server == f"mcp:{server_id}").all():
        db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).delete()
        db.delete(tool)
    db.delete(srv)
    db.commit()
    _drop_routes(server_id)
    try:
        from gateway.mcp.client import _mark_routes_changed

        _mark_routes_changed(db)
    except Exception:  # noqa: BLE001
        pass
    return {"deleted": server_id}


# ----------------------------------------------------------------------
# 策略即代码：export / plan(diff) / apply
# ----------------------------------------------------------------------
@admin_router.get("/policy/export", dependencies=[Depends(require_admin_global)])
def policy_export(db: Session = Depends(get_db)):
    from gateway import policy_as_code

    return policy_as_code.export_bundle(db)


@admin_router.post("/policy/bundle/plan", dependencies=[Depends(require_admin_global)])
def policy_plan(bundle: dict, db: Session = Depends(get_db)):
    from gateway import policy_as_code

    changes = policy_as_code.diff_bundle(db, bundle)
    return {"changes": changes, "count": len(changes)}


@admin_router.post("/policy/bundle/apply", dependencies=[Depends(require_admin_write)])
def policy_apply(bundle: dict, db: Session = Depends(get_db)):
    from gateway import policy_as_code

    result = policy_as_code.apply_bundle(db, bundle)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path="/admin/policy/bundle/apply", method="POST",
        status_code=200, tool_name="policy",
        tool_action=f"changes:{len(result['changes'])}", decision="allow",
    ))
    db.commit()
    return result


# ----------------------------------------------------------------------
# 三层授权：自定义规则与严格模式切换（管理员写权限 + 审计）
# ----------------------------------------------------------------------
from gateway.mcp.policy import validate_custom_rule  # noqa: E402


# ----------------------------------------------------------------------
# 涉密控制：模式开关 + 通道/工具可承载密级
# ----------------------------------------------------------------------
class ClassifiedModeIn(BaseModel):
    enabled: bool
    default_level: str | None = None


class ClassifiedLevelIn(BaseModel):
    max_level: str


def _valid_level(level: str) -> str:
    from gateway.security import classification as cls

    value = cls.normalize(level, "")
    if value not in cls.LEVELS:
        raise GatewayError(
            f"密级不合法：{level}（可选 {'/'.join(cls.LEVELS)}）", 400, "bad_level"
        )
    return value


@admin_router.get("/classified", dependencies=[Depends(require_admin_global)])
def get_classified(db: Session = Depends(get_db)):
    """涉密控制总览：开关状态、通道/工具的密级、风险提示。"""
    from gateway import classified

    return classified.summary(db)


@admin_router.put("/classified", dependencies=[Depends(require_admin_write)])
def set_classified(body: ClassifiedModeIn, db: Session = Depends(get_db)):
    """开启/关闭涉密模式（可选同时设置默认数据密级）。"""
    from gateway import classified

    if body.default_level is not None:
        _valid_level(body.default_level)
    classified.set_enabled(db, body.enabled)
    if body.default_level is not None:
        classified.set_default_level(db, body.default_level)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path="/admin/classified", method="PUT",
        status_code=200, tool_name="classified", tool_action="mode",
        decision="allow",
    ))
    db.commit()
    return classified.summary(db)


@admin_router.put("/classified/channel/{channel_id}", dependencies=[Depends(require_admin_write)])
def set_channel_level(channel_id: str, body: ClassifiedLevelIn, db: Session = Depends(get_db)):
    """设置某条模型通道最多可承载的数据密级。"""
    from gateway import classified
    level = _valid_level(body.max_level)
    channel = db.get(ModelChannel, channel_id)
    if channel is None:
        raise GatewayError("通道不存在", 404, "not_found")
    channel.max_level = level
    classified.bump_cache_epoch(db)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/classified/channel/{channel_id}",
        method="PUT", status_code=200, tool_name="classified",
        tool_action=f"channel:{channel.name}:{level}", decision="allow",
    ))
    db.commit()
    return {"id": channel.id, "max_level": channel.max_level}


@admin_router.put("/classified/tool/{tool_id}", dependencies=[Depends(require_admin_write)])
def set_tool_level(tool_id: str, body: ClassifiedLevelIn, db: Session = Depends(get_db)):
    """设置某个工具最多可处理的数据密级。"""
    from gateway import classified
    level = _valid_level(body.max_level)
    tool = db.get(ToolRegistry, tool_id)
    if tool is None:
        raise GatewayError("工具不存在", 404, "not_found")
    tool.max_level = level
    classified.bump_cache_epoch(db)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/classified/tool/{tool_id}",
        method="PUT", status_code=200, tool_name="classified",
        tool_action=f"tool:{tool.name}:{level}", decision="allow",
    ))
    db.commit()
    return {"id": tool.id, "max_level": tool.max_level}


class ClearanceIn(BaseModel):
    clearance: str


@admin_router.put("/classified/agent/{agent_id:path}", dependencies=[Depends(require_admin_write)])
def set_agent_clearance(agent_id: str, body: ClearanceIn, db: Session = Depends(get_db)):
    """设置某个智能体获准处理的最高数据密级。"""
    from gateway import classified
    level = _valid_level(body.clearance)
    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == agent_id).first()
    if agent is None:
        raise GatewayError("智能体不存在", 404, "not_found")
    agent.clearance = level
    classified.bump_cache_epoch(db)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/classified/agent/{agent_id}",
        method="PUT", status_code=200, tool_name="classified",
        tool_action=f"agent:{agent.name}:{level}", decision="allow",
    ))
    db.commit()
    return {"agent_id": agent.agent_id, "clearance": agent.clearance}


# ----------------------------------------------------------------------
# 双人复核：高危工具工单
# ----------------------------------------------------------------------
def _approver_identity(x_admin_key: str = Header(default="", alias="X-Admin-Key"), db: Session = Depends(get_db)) -> str:
    import hmac

    if hmac.compare_digest(x_admin_key, settings.admin_master_key):
        return "master"
    if settings.admin_auditor_key and hmac.compare_digest(
        x_admin_key, settings.admin_auditor_key
    ):
        return "auditor"
    user = auth_session.find_user_by_admin_key(db, x_admin_key)
    return user.name if user else "admin"


@admin_router.get("/approvals", dependencies=[Depends(require_admin)])
def list_approvals(
    status: str = "",
    limit: int = 50,
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from gateway import approvals as _ap

    q = db.query(ApprovalTicket)
    scope = _tenant_admin_scope(actor)
    if scope is not None:
        q = q.filter(ApprovalTicket.tenant_id == scope)
    if status:
        q = q.filter(ApprovalTicket.status == status)
    rows = q.order_by(ApprovalTicket.created_at.desc()).limit(min(limit, 200)).all()
    return [_ap.serialize(t) for t in rows]


@admin_router.post("/approvals/{ticket_id}/approve", dependencies=[Depends(require_admin_write)])
def approve_ticket(
    ticket_id: str,
    x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    db: Session = Depends(get_db),
):
    from gateway import approvals as _ap

    actor = db.info.get("actor") or auth_session.current_actor()
    approver = actor.get("name") or _approver_identity(x_admin_key, db)
    identity = actor.get("user_id") or f"key:{x_admin_key}"
    ticket = _ap.approve(db, ticket_id, approver, identity)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/approvals/{ticket_id}/approve",
        method="POST", status_code=200, tool_name="approval",
        tool_action=f"{ticket.tool_name}:{ticket.status}", decision="allow",
        error_message=f"approver={approver}",
    ))
    db.commit()
    return _ap.serialize(ticket)


@admin_router.post("/approvals/{ticket_id}/reject", dependencies=[Depends(require_admin_write)])
def reject_ticket(
    ticket_id: str,
    x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    db: Session = Depends(get_db),
):
    from gateway import approvals as _ap

    actor = db.info.get("actor") or auth_session.current_actor()
    approver = actor.get("name") or _approver_identity(x_admin_key, db)
    ticket = _ap.reject(db, ticket_id, approver)
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/approvals/{ticket_id}/reject",
        method="POST", status_code=200, tool_name="approval",
        tool_action=f"{ticket.tool_name}:rejected", decision="deny",
        error_message=f"approver={approver}",
    ))
    db.commit()
    return _ap.serialize(ticket)


# ----------------------------------------------------------------------
# 审计链校验：落库记录重算哈希 + HMAC
# ----------------------------------------------------------------------
@admin_router.get("/audit/verify", dependencies=[Depends(require_admin_global)])
def verify_audit_chain(limit: int = 200, db: Session = Depends(get_db)):
    """校验落库的审计哈希链：链节哈希、前后衔接、HMAC。"""
    from gateway.security.audit_chain import compute_mac, link_hash

    rows = (
        db.query(AuditChainEntry)
        .order_by(AuditChainEntry.request_id, AuditChainEntry.seq)
        .limit(min(limit, 2000))
        .all()
    )
    grouped: dict[str, list[AuditChainEntry]] = {}
    for r in rows:
        grouped.setdefault(r.request_id, []).append(r)

    mismatches: list[str] = []
    checked = 0
    for request_id, items in grouped.items():
        prev = None
        for idx, r in enumerate(sorted(items, key=lambda x: x.seq)):
            checked += 1
            if r.link_hash != link_hash(r.prev_hash, r.payload_hash):
                mismatches.append(f"{request_id}#{r.seq}: 链节哈希不匹配")
            if idx == 0:
                if r.seq != 0:
                    continue
                prev = r.link_hash
                continue
            if r.prev_hash != prev:
                mismatches.append(f"{request_id}#{r.seq}: 前序哈希不连续")
            prev = r.link_hash
            if r.mac and r.mac != compute_mac(request_id, r.seq, r.prev_hash, r.payload_hash, r.link_hash):
                mismatches.append(f"{request_id}#{r.seq}: HMAC 校验失败")
    from gateway.config import settings as _s

    return {
        "checked": checked,
        "requests": len(grouped),
        "ok": len(mismatches) == 0,
        "mac_enabled": bool(_s.audit_mac_key),
        "mismatches": mismatches[:20],
    }


class CustomRuleIn(BaseModel):
    tool_name: str
    rule: dict


class StrictnessModeIn(BaseModel):
    tool_name: str
    mode: str  # tighten_only | allow_relax_with_confirm
    confirmed: bool = False  # 放宽模式需显式二次确认


@admin_router.post("/policy/custom_rule", dependencies=[Depends(require_admin_write)])
def add_custom_rule(body: CustomRuleIn, db: Session = Depends(get_db)):
    """新增自定义覆盖规则：先校验字段/硬底线/收紧约束，通过后写入 custom_rules 并记录版本。"""
    tool = db.query(ToolRegistry).filter(ToolRegistry.name == body.tool_name).first()
    if not tool:
        raise GatewayError(f"工具不存在：{body.tool_name}", 404, "tool_not_found")
    policy = db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).first()
    if not policy:
        policy = ToolPolicy(tool_id=tool.id, policy_profile="standard", custom_rules="[]")
        db.add(policy)
    ok, msg = validate_custom_rule(body.rule, policy.policy_profile or "standard",
                                  policy.strictness_mode or "tighten_only")
    if not ok:
        raise GatewayError(msg, 400, "custom_rule_rejected")
    import json as _j
    rules = _j.loads(policy.custom_rules or "[]")
    body.rule.setdefault("rule_id", f"r{len(rules)+1}")
    body.rule.setdefault("version", 1)
    body.rule.setdefault("created_by", "admin")
    rules.append(body.rule)
    policy.custom_rules = _j.dumps(rules, ensure_ascii=False)
    db.commit()
    return {"status": "ok", "tool": tool.name, "rule": body.rule, "total_rules": len(rules)}


@admin_router.put("/policy/strictness_mode", dependencies=[Depends(require_admin_write)])
def switch_strictness_mode(body: StrictnessModeIn, db: Session = Depends(get_db)):
    """切换严格模式：tighten_only → allow_relax_with_confirm 必须 confirmed=True（二次确认）。"""
    if body.mode not in ("tighten_only", "allow_relax_with_confirm"):
        raise GatewayError("非法模式值", 400, "invalid_mode")
    tool = db.query(ToolRegistry).filter(ToolRegistry.name == body.tool_name).first()
    if not tool:
        raise GatewayError(f"工具不存在：{body.tool_name}", 404, "tool_not_found")
    policy = db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).first()
    if not policy:
        raise GatewayError("策略不存在", 404, "policy_not_found")
    if policy.strictness_mode == "tighten_only" and body.mode == "allow_relax_with_confirm" and not body.confirmed:
        raise GatewayError("切换到放宽模式需显式 confirmed=True 二次确认", 403, "need_confirmation")
    policy.strictness_mode = body.mode
    db.commit()
    return {"status": "ok", "tool": tool.name, "strictness_mode": body.mode}


# ----------------------------------------------------------------------
# 管理员账号管理（master 可添加/删除其他管理员，不同人用不同 Key 登录）
# ----------------------------------------------------------------------
class AdminUserIn(BaseModel):
    name: str
    role: str = "admin"  # admin = 可写，auditor = 只读，tenant_admin = 租户管理员
    tenant_id: Optional[str] = None  # tenant_admin 必须绑定租户


@admin_router.get("/users", dependencies=[Depends(require_admin_global)])
def list_admin_users(db: Session = Depends(get_db)):
    """列出所有自定义管理员（Key 只显示前几位）。"""
    users = db.query(AdminUser).order_by(AdminUser.created_at.desc()).all()
    out = []
    for u in users:
        plain = decrypt_token(u.admin_key or "")
        out.append({
            "id": u.id,
            "name": u.name,
            "role": u.role,
            "admin_key_masked": plain[:12] + "..." if len(plain) > 12 else plain,
            "enabled": u.enabled,
            "created_at": u.created_at.isoformat(),
        })
    return out


@admin_router.post("/users", dependencies=[Depends(require_admin_write)])
def create_admin_user(body: AdminUserIn, db: Session = Depends(get_db)):
    """添加新管理员，自动生成登录 Key。"""
    import secrets
    key = "gw-admin-" + secrets.token_hex(16)
    if body.role == "tenant_admin" and not body.tenant_id:
        raise GatewayError("租户管理员必须绑定 tenant_id", 400, "tenant_required")
    user = AdminUser(name=body.name, role=body.role,
                     admin_key=encrypt_token(key),
                     admin_key_hash=token_hash(key),
                     tenant_id=(body.tenant_id or None))
    db.add(user)
    db.commit()
    return {"status": "ok", "name": user.name, "admin_key": key, "role": user.role}


@admin_router.delete("/users/{user_id}", dependencies=[Depends(require_admin_write)])
def delete_admin_user(user_id: str, db: Session = Depends(get_db)):
    """删除管理员账号。"""
    user = db.query(AdminUser).filter(AdminUser.id == user_id).first()
    if not user:
        raise GatewayError("账号不存在", 404, "user_not_found")
    db.delete(user)
    db.commit()
    return {"status": "ok", "deleted": user_id}


# ======================================================================
# 新增：首页 Overview / 模式
# ======================================================================
@admin_router.get("/overview", dependencies=[Depends(require_admin_global)])
def overview(db: Session = Depends(get_db)):
    """首页：状态 + 下一步数据。"""
    today = utcnow().date()
    today_logs = db.query(AuditLog).filter(func.date(AuditLog.created_at) == today)
    today_calls = today_logs.count()
    budget_used = float(
        db.query(func.coalesce(func.sum(AuditLog.cost), 0.0))
        .filter(func.date(AuditLog.created_at) == today)
        .scalar() or 0.0
    )
    anomaly_count = (
        db.query(AuditLog)
        .filter(func.date(AuditLog.created_at) == today)
        .filter(
            (AuditLog.status_code >= 500) | (AuditLog.decision == "deny")
        )
        .count()
    )
    has_redis = bool(settings.redis_url and settings.redis_url.strip())
    resp = {
        "running": True,
        "privacy_protected": bool(settings.desensitize_enabled),
        "mode": "professional" if has_redis else "portable",
        "storage_engine": "redis" if has_redis else "sqlite",
        "today_calls": int(today_calls),
        "budget_used": round(budget_used, 6),
        "budget_limit": float(settings.session_budget_limit),
        "anomaly_count": int(anomaly_count),
        "agents_online": db.query(AgentRegistry).filter(AgentRegistry.status == "online").count(),
        "agents_total": db.query(AgentRegistry).count(),
        "tools_count": db.query(ToolRegistry).count(),
        "channels_enabled": db.query(ModelChannel).filter(ModelChannel.enabled.is_(True)).count(),
        "security": {
            "prompt_inject_enabled": bool(settings.prompt_inject_enabled),
            "ssrf_protection_enabled": bool(settings.ssrf_protection_enabled),
            "session_budget_enabled": bool(settings.session_budget_enabled),
            "fingerprint_enabled": bool(settings.fingerprint_enabled),
            "desensitize_enabled": bool(settings.desensitize_enabled),
        },
    }
    from gateway.tasks.store import counts as _task_counts
    resp.update(_task_counts(db))
    return resp


@admin_router.get("/mode", dependencies=[Depends(require_admin_global)])
def get_mode():
    """当前部署模式说明。"""
    has_redis = bool(settings.redis_url and settings.redis_url.strip())
    url = (settings.database_url or "").lower()
    if url.startswith("postgres"):
        engine, mode = "postgres", "professional"
        note = "专业形态：PostgreSQL 持久化，配 Redis 后可多副本。企业级治理能力（RBAC/审计/涉密/双人复核）两种形态都有，区别只在存储与副本。"
    elif has_redis:
        engine, mode = "redis", "professional"
        note = "单机形态：SQLite + 进程内缓存，适合试用/单节点；接 PostgreSQL+Redis 即为多副本专业形态，治理能力不变。"
    else:
        engine, mode = "sqlite", "portable"
        note = "单机形态：SQLite + 进程内缓存，适合试用/单节点；接 PostgreSQL+Redis 即为多副本专业形态，治理能力不变。"
    return {"mode": mode, "storage_engine": engine, "note": note}


# ======================================================================
# 新增：Agent 注册表
# ======================================================================
class AgentIn(BaseModel):
    name: str
    capabilities: list[str] = []
    callback_url: str = ""
    heartbeat_interval: int = 60
    budget_limit: float = 0.0
    risk_level: str = "low"  # low/medium/high
    tenant_id: Optional[str] = None
    tool_names: list[str] = []


def _mask_credential(stored: str) -> str:
    """凭证只返回掩码：前 4 位 + ..."""
    if not stored:
        return ""
    if stored.startswith("enc:"):
        return "enc:***"
    return stored[:4] + "***"


@admin_router.post("/agents", dependencies=[Depends(require_admin_write)])
def register_agent(body: AgentIn, db: Session = Depends(get_db)):
    """注册新 Agent：生成业务 id 与一次性凭证（明文仅本次返回）。"""
    import secrets as _secrets

    agent_id = "agent-" + uuid.uuid4().hex[:16]
    credential_plain = "agc-" + _secrets.token_hex(16)

    # 企业级隔离：新注册 Agent 必须显式归属一个启用中的租户
    if not body.tenant_id:
        raise GatewayError("Agent 必须绑定租户（tenant_id 不能为空）", 400, "agent_tenant_required")
    _agent_tenant = db.get(Tenant, body.tenant_id)
    if _agent_tenant is None or not _agent_tenant.enabled:
        raise GatewayError("Agent 绑定的租户不存在或已停用", 400, "agent_tenant_invalid")

    # 校验绑定工具存在
    bound = []
    for tn in body.tool_names:
        tool = db.query(ToolRegistry).filter(ToolRegistry.name == tn).first()
        if tool is not None:
            bound.append(tn)

    agent = AgentRegistry(
        agent_id=agent_id,
        name=body.name,
        capabilities=json.dumps(body.capabilities, ensure_ascii=False),
        callback_url=body.callback_url,
        auth_credential=encrypt_token(credential_plain),
        auth_hash=token_hash(credential_plain),
        heartbeat_interval=body.heartbeat_interval,
        budget_limit=body.budget_limit,
        risk_level=body.risk_level,
        tenant_id=body.tenant_id,
        status="offline",
        bound_tools=json.dumps(bound, ensure_ascii=False),
    )
    db.add(agent)
    db.commit()
    return {
        "agent_id": agent_id,
        "agent_name": agent.name,
        "credential": credential_plain,  # 仅本次明文返回
        "bound_tools": bound,
    }


@admin_router.get("/agents", dependencies=[Depends(require_admin)])
def list_agents(actor: dict = Depends(require_admin), db: Session = Depends(get_db)):
    """Agent 卡片列表：凭证只返回掩码。"""
    q = db.query(AgentRegistry)
    scope = _tenant_admin_scope(actor)
    if scope is not None:
        q = q.filter(AgentRegistry.tenant_id == scope)
    rows = q.order_by(AgentRegistry.created_at.desc()).all()
    out = []
    for a in rows:
        try:
            caps = json.loads(a.capabilities or "[]")
        except json.JSONDecodeError:
            caps = []
        try:
            bound = json.loads(a.bound_tools or "[]")
        except json.JSONDecodeError:
            bound = []
        out.append({
            "agent_id": a.agent_id,
            "name": a.name,
            "capabilities": caps,
            "callback_url": a.callback_url,
            "credential_masked": _mask_credential(a.auth_credential),
            "heartbeat_interval": a.heartbeat_interval,
            "budget_limit": a.budget_limit,
            "budget_used": a.budget_used,
            "risk_level": a.risk_level,
            "tenant_id": a.tenant_id,
            "status": a.status,
            "last_heartbeat_at": a.last_heartbeat_at.isoformat() if a.last_heartbeat_at else None,
            "today_calls": a.today_calls,
            "bound_tools": bound,
        })
    return out


@admin_router.post("/agents/{agent_id}/heartbeat")
def agent_heartbeat(
    agent_id: str,
    x_agent_key: str = Header(default="", alias="X-Agent-Key"),
    x_admin_key: str = Header(default="", alias="X-Admin-Key"),
    gw_session: Optional[str] = Cookie(default=None, alias=auth_session.SESSION_COOKIE),
    db: Session = Depends(get_db),
):
    """Agent 心跳：必须持该 Agent 的 X-Agent-Key，或持管理员会话/Key。

    只读审计员不能改状态；租户管理员只能刷新自己租户的 Agent。
    """
    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == agent_id).first()
    if not agent:
        raise GatewayError("Agent 不存在", 404, "agent_not_found")
    if x_agent_key:
        from gateway.security.auth import authenticate_agent

        _tenant, authed = authenticate_agent(db, x_agent_key)
        if authed is None or authed.agent_id != agent_id:
            raise GatewayError("Agent 凭证无效", 401, "agent_unauthorized")
    else:
        actor = _resolve_actor(x_admin_key, gw_session, db)
        if actor.get("role") == "auditor":
            raise GatewayError("没有权限：审计员为只读账号", 403, "rbac_forbidden")
        if actor.get("role") == "tenant_admin" and str(agent.tenant_id or "") != str(
            actor.get("tenant_id") or ""
        ):
            raise GatewayError("没有权限：不能刷新其他租户的 Agent", 403, "rbac_forbidden")
    agent.last_heartbeat_at = utcnow()
    agent.status = "online"
    db.commit()
    return {"ok": True, "agent_id": agent_id, "status": "online",
            "last_heartbeat_at": agent.last_heartbeat_at.isoformat()}


@admin_router.post("/agents/{agent_id}/pause", dependencies=[Depends(require_admin_write)])
def pause_agent(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == agent_id).first()
    if not agent:
        raise GatewayError("Agent 不存在", 404, "agent_not_found")
    agent.status = "paused"
    db.commit()
    return {"ok": True, "agent_id": agent_id, "status": "paused"}


@admin_router.post("/agents/{agent_id}/resume", dependencies=[Depends(require_admin_write)])
def resume_agent(agent_id: str, db: Session = Depends(get_db)):
    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == agent_id).first()
    if not agent:
        raise GatewayError("Agent 不存在", 404, "agent_not_found")
    agent.status = "online"
    agent.last_heartbeat_at = utcnow()
    db.commit()
    return {"ok": True, "agent_id": agent_id, "status": "online"}


@admin_router.post("/agents/{agent_id}/test_connection", dependencies=[Depends(require_admin)])
def test_agent_connection(agent_id: str, db: Session = Depends(get_db)):
    """对 callback_url 发轻探；出站前执行 SSRF 校验，且不跟随重定向。"""
    import time as _time

    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == agent_id).first()
    if not agent:
        raise GatewayError("Agent 不存在", 404, "agent_not_found")
    if not agent.callback_url:
        return {"ok": False, "latency_ms": 0.0, "detail": "未配置回调地址"}
    t0 = _time.time()
    try:
        if settings.ssrf_protection_enabled:
            from gateway.security.ssrf import SsrfBlocked, assert_url_allowed

            try:
                assert_url_allowed(agent.callback_url)
            except SsrfBlocked:
                return {"ok": False, "latency_ms": 0.0,
                        "detail": "回调地址被 SSRF 防护拦截（仅允许公网地址或显式白名单主机）"}
        with pinned_sync_client(timeout=3.0, follow_redirects=False) as _client:
            r = _client.get(agent.callback_url)
        latency = (_time.time() - t0) * 1000
        ok = 200 <= r.status_code < 500
        return {"ok": ok, "latency_ms": round(latency, 2),
                "detail": f"回调可达，HTTP {r.status_code}" if ok else f"回调返回 HTTP {r.status_code}"}
    except Exception as exc:  # noqa: BLE001 - 网络失败只记录类型，不回显内部地址
        latency = (_time.time() - t0) * 1000
        return {"ok": False, "latency_ms": round(latency, 2),
                "detail": f"回调不可达：{type(exc).__name__}"}


# ======================================================================
# 新增：三步接入向导
# ======================================================================
# 控制级别划分参考（组合两类公开框架）：
# 1) MIT Media Lab 的 A1–A5 自主性阶梯（谁发起、谁能提交动作）
# 2) CSA 的 Agentic AI Autonomy Levels & Control Framework（每级叠加控制项）
# 再叠加"风险/可逆性"维度：只读 < 可逆写 < 资金/不可逆 < 涉密
# 本项目的 5 个模板对应 L1–L5，分别映射到网关的策略画像与控制项。
ONBOARDING_SCENARIOS = [
    {
        "key": "gov_query",
        "name": "政务/金融查询助手",
        "level": 1,
        "level_name": "只读辅助",
        "description": "只回答、不改数据；所有动作限定为查询类，越权动作直接拒绝。",
        "controls": ["只读动作集合", "fintech 画像", "提示词注入检测"],
        "tools": [
            {"name": "list_files", "description": "列出工作区内的公开文档", "risk_level": "low"},
            {"name": "current_time", "description": "读取当前日期与时间", "risk_level": "low"},
        ],
        "policy_profile": "fintech",
    },
    {
        "key": "cs_ticket",
        "name": "智能客服工单",
        "level": 2,
        "level_name": "建议-人工确认",
        "description": "可以建单、改单，但每个写动作都要人点确认后才落库。",
        "controls": ["写操作 human_confirm", "频率限制", "审计留痕"],
        "tools": [
            {"name": "list_files", "description": "查询工作区内的工单文件", "risk_level": "low"},
            {"name": "write_text_file", "description": "创建/更新工单文件（需人工确认）", "risk_level": "medium"},
        ],
        "policy_profile": "standard",
    },
    {
        "key": "finance_expense",
        "name": "财务报销审核",
        "level": 3,
        "level_name": "限额内自动",
        "description": "小额自动放行、超阈值转人工；金额与频率双上限。",
        "controls": ["金额阈值", "频率限制", "超限人工确认", "预算熔断"],
        "tools": [
            {"name": "calculator", "description": "核算报销金额", "risk_level": "low"},
            {"name": "write_text_file", "description": "写入报销记录（需人工确认）", "risk_level": "medium"},
        ],
        "policy_profile": "standard",
    },
    {
        "key": "ops_orchestrator",
        "name": "运维多智能体编排",
        "level": 4,
        "level_name": "受控自主编排",
        "description": "跨 Agent 派发任务、串多步操作；靠预算、指纹与任务审批兜底。",
        "controls": ["任务级预算", "死循环指纹", "人工授权节点", "工具运行时监控"],
        "tools": [
            {"name": "list_files", "description": "查看工作区日志文件", "risk_level": "low"},
            {"name": "search_files", "description": "检索运行日志关键词", "risk_level": "low"},
        ],
        "policy_profile": "standard",
    },
    {
        "key": "classified_docs",
        "name": "涉密文档问答",
        "level": 5,
        "level_name": "涉密受限",
        "description": "只在内网模型上跑；禁外联、按密级准入、高危动作双人复核。",
        "controls": ["禁外联", "密级准入", "双人复核", "审计链校验"],
        "tools": [
            {"name": "list_files", "description": "列出授权工作区文档", "risk_level": "low"},
            {"name": "read_text_file", "description": "读取已授权文档正文", "risk_level": "low"},
        ],
        "policy_profile": "fintech",
    },
]


@admin_router.get("/onboarding/scenarios", dependencies=[Depends(require_admin_global)])
def onboarding_scenarios():
    """返回 L1–L5 五个控制级别模板（自带工具、建议画像与控制项）。"""
    return [
        {
            "key": s["key"], "name": s["name"],
            "level": s["level"], "level_name": s["level_name"],
            "description": s["description"], "controls": s["controls"],
            "tools": s["tools"], "policy_profile": s["policy_profile"],
        }
        for s in ONBOARDING_SCENARIOS
    ]


class OnboardingGenerateIn(BaseModel):
    scenario: str = "gov_query"
    use_demo_upstream: bool = False
    api_key: str = ""
    provider: str = "deepseek"
    model: str = "deepseek-chat"
    base_url: str = "https://api.deepseek.com/v1"
    tenant_id: Optional[str] = None


@admin_router.post("/onboarding/generate", dependencies=[Depends(require_admin_write)])
def onboarding_generate(
    body: OnboardingGenerateIn, request: Request, db: Session = Depends(get_db)
):
    """接入向导真实闭环：真实模型通道草稿 + 真实内置工具绑定 + 可运行 snippet。

    演示向导已移除：必须提供真实模型 API Key。生成时通道保持禁用，只有
    `/admin/onboarding/test` 真实调用上游成功后才启用。
    """
    from gateway.adapters.registry import available_providers
    from gateway.mcp.policy import PROFILE_TEMPLATES
    from gateway.seed import ensure_default_tools_in_session

    if body.use_demo_upstream:
        raise GatewayError(
            "演示上游向导已移除；请填写真实模型 API Key 并完成真实连通测试",
            400,
            "onboarding_demo_removed",
        )
    api_key = (body.api_key or "").strip()
    if (
        not api_key
        or "REPLACE_WITH_REAL_KEY" in api_key.upper()
        or api_key.lower().startswith(("your-", "sk-your"))
    ):
        raise GatewayError(
            "接入向导需要真实模型 API Key；不会创建演示通道",
            400,
            "onboarding_api_key_required",
        )
    provider = (body.provider or "").strip().lower()
    if provider not in available_providers():
        raise GatewayError(
            f"不支持的模型 provider：{provider or '空'}；可选：{', '.join(available_providers())}",
            400,
            "onboarding_provider_invalid",
        )
    model = (body.model or "").strip()
    base_url = (body.base_url or "").strip().rstrip("/")
    if not model or not base_url.startswith(("http://", "https://")):
        raise GatewayError(
            "请填写真实的 model 与 http(s) base_url",
            400,
            "onboarding_model_config_invalid",
        )

    tpl = next((s for s in ONBOARDING_SCENARIOS if s["key"] == body.scenario), None)
    if tpl is None:
        raise GatewayError("未知场景模板", 400, "bad_scenario")

    tenant = None
    if body.tenant_id:
        tenant = db.get(Tenant, body.tenant_id)
    else:
        tenant = (
            db.query(Tenant)
            .filter(Tenant.enabled.is_(True))
            .order_by(Tenant.created_at.asc())
            .first()
        )
    if tenant is None or not tenant.enabled:
        raise GatewayError(
            "接入向导需要启用中的租户；请先在租户管理创建/启用租户",
            400,
            "onboarding_tenant_required",
        )

    # 只绑定真实内置工具；缺失时补齐，绝不创建演示/占位工具。
    ensure_default_tools_in_session(db)
    real_tools = []
    for td in tpl["tools"]:
        tool = (
            db.query(ToolRegistry)
            .filter(ToolRegistry.name == td["name"])
            .first()
        )
        if tool is None or bool(getattr(tool, "is_demo", False)):
            raise GatewayError(
                f"场景所需真实内置工具不可用：{td['name']}；不会退回演示工具",
                500,
                "onboarding_tool_unavailable",
            )
        real_tools.append(tool)
    tool_names = [tool.name for tool in real_tools]

    # 真实模型通道草稿：先禁用，真实连通测试通过后启用。
    channel = ModelChannel(
        name=f"向导-{tpl['key']}-{uuid.uuid4().hex[:6]}",
        provider=provider,
        model=model,
        capabilities="chat",
        base_url=base_url,
        api_key=encrypt_token(api_key),
        weight=10,
        cost_input=0.0,
        cost_output=0.0,
        precision_score=80.0,
        is_demo=False,
        enabled=False,
    )
    db.add(channel)
    db.flush()

    # 复用同租户同名 Agent；新 Agent 必须绑定启用租户并只绑定真实工具。
    agent_name = tpl["name"] + "Agent"
    agent = (
        db.query(AgentRegistry)
        .filter(
            AgentRegistry.tenant_id == tenant.id,
            AgentRegistry.name == agent_name,
        )
        .first()
    )
    if agent is None:
        agent_id = "agent-" + uuid.uuid4().hex[:16]
        cred_plain = "agc-" + uuid.uuid4().hex
        agent = AgentRegistry(
            agent_id=agent_id, name=agent_name,
            capabilities=json.dumps(tool_names),
            callback_url="",
            auth_credential=encrypt_token(cred_plain),
            auth_hash=token_hash(cred_plain),
            heartbeat_interval=60, budget_limit=10.0, risk_level="low",
            status="online", bound_tools=json.dumps(tool_names),
            clearance="secret" if tpl["key"] == "classified_docs" else "internal",
            tenant_id=tenant.id,
        )
        db.add(agent)
        db.flush()
    else:
        agent_id = agent.agent_id
        cred_plain = None  # 已存在，不重新下发明文
        agent.capabilities = json.dumps(tool_names)
        agent.bound_tools = json.dumps(tool_names)
        agent.tenant_id = tenant.id
        agent.status = "online"

    tenant_key = decrypt_token(tenant.api_key or "")
    if not tenant_key:
        raise GatewayError(
            "无法读取当前租户 API Key，请先在租户管理重新生成",
            500,
            "onboarding_tenant_key_unavailable",
        )
    db.commit()

    profile = tpl["policy_profile"]
    ptpl = PROFILE_TEMPLATES[profile]
    policy = {
        "policy_profile": profile,
        "allowed_actions": ptpl["allowed_actions"],
        "amount_threshold": ptpl["amount_threshold"],
        "rate_limit": ptpl["rate_limit"],
    }
    snippet_tool = real_tools[0]
    action = (snippet_tool.default_action or "").strip()
    if not action:
        pol = (
            db.query(ToolPolicy)
            .filter(ToolPolicy.tool_id == snippet_tool.id, ToolPolicy.tenant_id.is_(None))
            .first()
        )
        action = (pol.allowed_actions.split(",")[0].strip() if pol and pol.allowed_actions else "query")
    sample_params = {
        "list_files": {"path": "."},
        "current_time": {},
        "calculator": {"expression": "1+1"},
        "search_files": {"query": "onboarding"},
        "search_news": {"keyword": "", "limit": 1},
        "read_text_file": {"path": "README.txt"},
        "write_text_file": {"path": "onboarding-demo.txt", "content": "hello", "append": False},
    }.get(snippet_tool.name, {})
    body_json = json.dumps(
        {"tool": snippet_tool.name, "action": action, "params": sample_params},
        ensure_ascii=False,
        separators=(",", ":"),
    )
    code_snippet = (
        f'curl -X POST {str(request.base_url).rstrip("/")}/v1/tools/call \\\n'
        '  -H "Content-Type: application/json" \\\n'
        f'  -H "X-API-Key: {tenant_key}" \\\n'
        f"  -d '{body_json}'"
    )
    return {
        "agent_id": agent_id,
        "agent_name": agent_name,
        "tenant_id": tenant.id,
        "channel_id": channel.id,
        "channel_name": channel.name,
        "channel_enabled": False,
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "credential": cred_plain,
        "tools": [
            {"name": t.name, "description": t.description, "risk_level": t.risk_level}
            for t in real_tools
        ],
        "policy": policy,
        "policy_note": "policy 为场景建议画像；实际授权仍以已配置的工具策略为准。",
        "code_snippet": code_snippet,
        "test_required": True,
        "next_step": "调用 /admin/onboarding/test（带 agent_id 与 channel_id）完成真实上游测试；通过后通道才会启用，随后可直接运行 code_snippet。",
    }


class OnboardingTestIn(BaseModel):
    agent_id: str
    channel_id: Optional[str] = None


@admin_router.post("/onboarding/test", dependencies=[Depends(require_admin)])
async def onboarding_test(body: OnboardingTestIn, db: Session = Depends(get_db)):
    """真实连通性检查：必须存在配置了真实 Key 的模型通道并实际调用上游。

    v1.4 不再返回「演示调用成功」之类的模拟结果。没有真实通道或上游失败时
    返回 ok=false 与真实错误原因，绝不伪造成功。
    """
    import time as _time

    from gateway.adapters import AdapterError, get_adapter
    from gateway.personal import _channel_state

    agent = db.query(AgentRegistry).filter(AgentRegistry.agent_id == body.agent_id).first()
    if not agent:
        raise GatewayError("Agent 不存在", 404, "agent_not_found")

    if body.channel_id:
        draft = db.get(ModelChannel, body.channel_id)
        if draft is None:
            raise GatewayError("指定通道不存在", 404, "channel_not_found")
        if bool(getattr(draft, "is_demo", False)):
            return {
                "ok": False,
                "stage": "model",
                "agent_id": agent.agent_id,
                "agent_name": agent.name,
                "channel_id": draft.id,
                "detail": "演示通道不能用于真实连通测试",
            }
        channels = [draft]
    else:
        channels = (
            db.query(ModelChannel)
            .filter(ModelChannel.enabled.is_(True))
            .order_by(ModelChannel.weight.desc())
            .all()
        )
    ready = []
    for ch in channels:
        try:
            state, reason = _channel_state(ch)
        except Exception:  # noqa: BLE001
            continue
        if state == "ready":
            ready.append(ch)
    if not ready:
        return {
            "ok": False,
            "stage": "model",
            "agent_id": agent.agent_id,
            "agent_name": agent.name,
            "channel_id": body.channel_id,
            "detail": "未找到可用的真实模型通道：请在「模型通道」填写真实 API Key 后重试。v1.4 不再用演示上游伪造成功。",
        }

    channel = ready[0]
    t0 = _time.perf_counter()
    try:
        adapter = get_adapter(channel)
        data = await adapter.chat({
            "model": channel.model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
            "temperature": 0,
            "stream": False,
        }, timeout=20.0)
    except AdapterError as exc:
        return {
            "ok": False, "stage": "model", "agent_id": agent.agent_id,
            "agent_name": agent.name, "provider": channel.provider,
            "model": channel.model,
            "channel_id": channel.id,
            "detail": f"真实上游调用失败：{exc}",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False, "stage": "model", "agent_id": agent.agent_id,
            "agent_name": agent.name, "provider": channel.provider,
            "model": channel.model,
            "channel_id": channel.id,
            "detail": f"真实上游调用异常：{exc}",
        }
    # 真实调用成功才启用向导创建的通道草稿；失败时保持禁用。
    channel.is_demo = False
    if body.channel_id:
        channel.enabled = True
    lat = (_time.perf_counter() - t0) * 1000
    usage = data.get("usage") if isinstance(data, dict) else {}
    usage = usage if isinstance(usage, dict) else {}
    tokens_in = int(usage.get("prompt_tokens") or 0)
    tokens_out = int(usage.get("completion_tokens") or 0)
    cost = tokens_in / 1000 * float(channel.cost_input or 0) + tokens_out / 1000 * float(channel.cost_output or 0)
    agent.today_calls = (agent.today_calls or 0) + 1
    agent.last_heartbeat_at = utcnow()
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, tenant_id=agent.tenant_id,
        channel_id=channel.id, provider=channel.provider, model=channel.model,
        path="/admin/onboarding/test", method="POST", status_code=200,
        latency_ms=lat, tokens_input=tokens_in, tokens_output=tokens_out,
        cost=round(cost, 6), decision="allow",
        tool_name=json.loads(agent.bound_tools or "[]")[0] if agent.bound_tools else None,
    ))
    db.commit()
    return {
        "ok": True, "stage": "model", "agent_id": agent.agent_id,
        "agent_name": agent.name, "provider": channel.provider,
        "model": channel.model, "latency_ms": round(lat, 1),
        "channel_id": channel.id, "channel_enabled": bool(channel.enabled),
        "detail": f"真实上游 {channel.provider}/{channel.model} 连通（{lat:.0f}ms）",
    }


# ======================================================================
# 新增：Copilot 策略闭环（plan→preview→apply→rollback→history）
# ======================================================================
class CopilotPlanIn(BaseModel):
    instruction: str


class CopilotApplyIn(BaseModel):
    plan_id: str
    confirmed: bool = False


# plan 缓存（内存，便携模式足够；专业模式可换 Redis）
_PLAN_CACHE: dict[str, dict] = {}


def _copilot_parse(instruction: str, db: Session):
    """把自然语言解析成计划；返回 dict（不写库）。"""
    text = (instruction or "").lower()

    # 目标 profile
    if "fintech" in text or "金融" in text or "高安全" in text or "只读模式" in text:
        target = "fintech"
    elif "standard" in text or "标准业务" in text or "电商" in text or "客服" in text:
        target = "standard"
    elif "basic" in text or "基础" in text or "放行" in text or "放开" in text:
        target = "basic"
    else:
        target = "standard"

    # 危险操作识别
    dangerous = False
    reasons = []
    # 删除/清空审计日志：动作词 + 对象词共现即判危险
    _DEL_WORDS = ("删除", "清空", "清理", "清掉", "清除", "drop", "delete", "clear", "erase")
    _AUDIT_WORDS = ("审计", "日志", "audit", "log")
    if any(k in text for k in _DEL_WORDS) and any(k in text for k in _AUDIT_WORDS):
        dangerous = True
        reasons.append("删除/清空审计日志")
    sec_off = ("关闭注入", "关掉注入", "停用注入", "关闭ssrf", "关闭ssrf", "关闭预算", "关掉预算",
               "关闭指纹", "关掉指纹", "disable inject", "disable ssrf", "disable budget",
               "disable fingerprint", "关闭安全检测", "关掉安全检测")
    if any(k in text for k in sec_off):
        dangerous = True
        reasons.append("关闭安全检测开关")

    all_tools = db.query(ToolRegistry).filter(ToolRegistry.enabled.is_(True)).all()
    known_names = {t.name: t for t in all_tools}
    picked = [known_names[n] for n in known_names if n in text]
    if not picked:
        picked = list(all_tools)

    all_agents = [a.name for a in db.query(AgentRegistry).all()]

    diff = []
    for tool in picked:
        pol = db.query(ToolPolicy).filter(
            ToolPolicy.tool_id == tool.id, ToolPolicy.tenant_id.is_(None)
        ).first()
        current = (pol.policy_profile if pol else "basic") or "basic"
        # fintech→basic 刚性降级危险
        if current == "fintech" and target == "basic":
            dangerous = True
            reasons.append(f"违规降级 fintech→basic（工具 {tool.name}）")
        diff.append({
            "tool": tool.name,
            "field": "policy_profile",
            "old_value": current,
            "new_value": target,
            "affects_agents": all_agents,
        })

    steps = [
        {"action": "set_profile", "target_profile": target,
         "tools": [t.name for t in picked]},
    ]
    return {
        "plan_id": uuid.uuid4().hex,
        "steps": steps,
        "diff": diff,
        "dangerous": dangerous,
        "dangerous_reasons": reasons,
    }


@admin_router.post("/copilot/plan", dependencies=[Depends(require_admin_global)])
def copilot_plan(body: CopilotPlanIn, db: Session = Depends(get_db)):
    """解析自然语言为计划，不写库。"""
    plan = _copilot_parse(body.instruction, db)
    _PLAN_CACHE[plan["plan_id"]] = {**plan, "instruction": body.instruction}
    return plan


@admin_router.post("/copilot/preview", dependencies=[Depends(require_admin_global)])
def copilot_preview(body: CopilotPlanIn, db: Session = Depends(get_db)):
    """影响预览：与 plan 同，返回当前值→新值与影响面。"""
    return _copilot_parse(body.instruction, db)


@admin_router.post("/copilot/apply", dependencies=[Depends(require_admin_write)])
def copilot_apply(body: CopilotApplyIn, db: Session = Depends(get_db)):
    """人工确认后落库；落库前生成回滚快照并写审计。"""
    plan = _PLAN_CACHE.get(body.plan_id)
    if not plan:
        raise GatewayError("计划不存在或已过期，请先 plan", 404, "plan_not_found")
    if not body.confirmed:
        raise GatewayError("必须显式 confirmed=true 才能落库", 403, "need_confirmation")
    if plan["dangerous"]:
        raise GatewayError(
            "刚性拦截：" + "；".join(plan["dangerous_reasons"]) + "，已拒绝",
            403, "rbac_forbidden",
        )

    from gateway.mcp.policy import PROFILE_TEMPLATES
    target = plan["steps"][0]["target_profile"]
    tool_names = plan["steps"][0]["tools"]
    tpl = PROFILE_TEMPLATES[target]

    applied: list[str] = []
    blocked: list[dict] = []
    snapshot_rows = []
    for tool_name in tool_names:
        tool = db.query(ToolRegistry).filter(ToolRegistry.name == tool_name).first()
        if tool is None:
            continue
        pol = db.query(ToolPolicy).filter(
            ToolPolicy.tool_id == tool.id, ToolPolicy.tenant_id.is_(None)
        ).first()
        old = {
            "policy_profile": (pol.policy_profile if pol else "basic") or "basic",
            "allowed_actions": pol.allowed_actions if pol else "query",
            "amount_threshold": pol.amount_threshold if pol else 0.0,
            "rate_limit": pol.rate_limit if pol else 60,
        }
        # 二次刚性：违规降级不落库
        _DOWNGRADE = {"fintech": {"basic", "standard"}, "standard": {"basic"}}
        if old["policy_profile"] in _DOWNGRADE and target in _DOWNGRADE[old["policy_profile"]]:
            blocked.append({"tool": tool.name,
                            "reason": f"违规降级 {old['policy_profile']}→{target}"})
            continue
        if pol is None:
            pol = ToolPolicy(tool_id=tool.id, tenant_id=None)
            db.add(pol)
            db.flush()
        snapshot_rows.append({
            "tool_id": tool.id, "tool_name": tool.name, "old": old,
        })
        pol.policy_profile = target
        pol.allowed_actions = tpl["allowed_actions"]
        pol.amount_threshold = tpl["amount_threshold"]
        pol.rate_limit = tpl["rate_limit"]
        applied.append(tool.name)

    rollback_id = "rb-" + uuid.uuid4().hex[:16]
    db.add(PolicySnapshot(
        rollback_id=rollback_id,
        instruction=plan.get("instruction", ""),
        snapshot=json.dumps(snapshot_rows, ensure_ascii=False),
        action="apply",
        applied_tools=json.dumps(applied, ensure_ascii=False),
        operator="admin",
    ))
    # Copilot 自身审计
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path="/admin/copilot/apply", method="POST",
        status_code=200, tool_name="copilot", tool_action=target, decision="allow",
    ))
    db.commit()
    _PLAN_CACHE.pop(body.plan_id, None)
    return {"applied": applied, "blocked": blocked, "rollback_id": rollback_id}


@admin_router.post("/copilot/rollback/{rollback_id}", dependencies=[Depends(require_admin_write)])
def copilot_rollback(rollback_id: str, db: Session = Depends(get_db)):
    """按快照恢复旧值。"""
    snap = db.query(PolicySnapshot).filter(PolicySnapshot.rollback_id == rollback_id).first()
    if not snap:
        raise GatewayError("快照不存在", 404, "snapshot_not_found")
    rows = json.loads(snap.snapshot or "[]")
    restored = []
    for r in rows:
        pol = db.query(ToolPolicy).filter(ToolPolicy.tool_id == r["tool_id"]).first()
        if pol is None:
            continue
        old = r["old"]
        pol.policy_profile = old["policy_profile"]
        pol.allowed_actions = old["allowed_actions"]
        pol.amount_threshold = old["amount_threshold"]
        pol.rate_limit = old["rate_limit"]
        restored.append(r["tool_name"])
    db.add(PolicySnapshot(
        rollback_id="rb-" + uuid.uuid4().hex[:16],
        instruction=f"rollback {rollback_id}",
        snapshot="[]", action="rollback",
        applied_tools=json.dumps(restored, ensure_ascii=False),
    ))
    db.add(AuditLog(
        request_id=uuid.uuid4().hex, path=f"/admin/copilot/rollback/{rollback_id}",
        method="POST", status_code=200, tool_name="copilot", tool_action="rollback", decision="allow",
    ))
    db.commit()
    return {"ok": True, "restored": restored, "from_rollback": rollback_id}


@admin_router.get("/copilot/history", dependencies=[Depends(require_admin_global)])
def copilot_history(limit: int = 20, db: Session = Depends(get_db)):
    """最近 N 次 apply/rollback。"""
    rows = (
        db.query(PolicySnapshot)
        .order_by(PolicySnapshot.created_at.desc())
        .limit(min(limit, 100))
        .all()
    )
    return [
        {
            "rollback_id": r.rollback_id,
            "action": r.action,
            "instruction": r.instruction,
            "applied_tools": json.loads(r.applied_tools or "[]"),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


# ======================================================================
# 新增：策略配置影响预览
# ======================================================================
@admin_router.get("/policy/impact", dependencies=[Depends(require_admin_global)])
def policy_impact(tool_name: str = "", new_profile: str = "basic", db: Session = Depends(get_db)):
    """预览切换 profile 对 Agent / 工具的影响。"""
    from gateway.mcp.policy import PROFILE_TEMPLATES

    if new_profile not in PROFILE_TEMPLATES:
        raise GatewayError("未知授权模板", 400, "bad_profile")
    if tool_name:
        tools = db.query(ToolRegistry).filter(ToolRegistry.name == tool_name).all()
    else:
        tools = db.query(ToolRegistry).filter(ToolRegistry.enabled.is_(True)).all()
    tpl = PROFILE_TEMPLATES[new_profile]
    proposed = {
        "policy_profile": new_profile,
        "allowed_actions": tpl["allowed_actions"],
        "amount_threshold": tpl["amount_threshold"],
        "rate_limit": tpl["rate_limit"],
    }
    affects_tools = []
    current = {}
    for tool in tools:
        affects_tools.append(tool.name)
        pol = db.query(ToolPolicy).filter(
            ToolPolicy.tool_id == tool.id, ToolPolicy.tenant_id.is_(None)
        ).first()
        current[tool.name] = {
            "policy_profile": (pol.policy_profile if pol else "basic") or "basic",
            "allowed_actions": pol.allowed_actions if pol else "query",
            "amount_threshold": pol.amount_threshold if pol else 0.0,
            "rate_limit": pol.rate_limit if pol else 60,
        }
    # 受影响 Agent：绑定了相关工具，或未绑定工具（全局策略影响所有）
    all_agents = db.query(AgentRegistry).all()
    affects_agents = []
    for a in all_agents:
        try:
            bound = set(json.loads(a.bound_tools or "[]"))
        except json.JSONDecodeError:
            bound = set()
        if not bound or bound & set(affects_tools):
            affects_agents.append(a.name)
    return {
        "affects_agents": affects_agents,
        "affects_tools": affects_tools,
        "current": current,
        "proposed": proposed,
    }


# ======================================================================
# A2A 任务生命周期治理（Tasks v1.0.0）
# ======================================================================
class TaskDispatchIn(BaseModel):
    skill: str
    title: str = ""
    tenant_id: Optional[str] = None
    created_by: Optional[str] = None
    app_id: Optional[str] = None
    parent_task_id: Optional[str] = None


class TaskTransitionIn(BaseModel):
    to: str
    note: str = ""


class TaskResumeIn(BaseModel):
    input: dict = {}


class TaskAuthorizeIn(BaseModel):
    approved: bool
    note: str = ""


def _task_to_dict(t) -> dict:
    return {
        "task_id": t.task_id,
        "skill": t.skill,
        "title": t.title,
        "target_agent_id": t.target_agent_id,
        "state": t.state,
        "parent_task_id": t.parent_task_id,
        "result_type": t.result_type,
        "wait_reason": t.wait_reason,
        "created_by": t.created_by,
        "tenant_id": t.tenant_id,
        "app_id": t.app_id,
        "inflight": t.inflight,
        "result_summary": t.result_summary,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
        "completed_at": t.completed_at.isoformat() if t.completed_at else None,
    }


@admin_router.post("/tasks/dispatch", dependencies=[Depends(require_admin_write)])
def admin_dispatch_task(body: TaskDispatchIn, db: Session = Depends(get_db)):
    """新建任务：按 skill 选在线 Agent 并立即进入 working（无候选则 rejected）。"""
    from gateway.tasks.dispatch import create_task
    t = create_task(
        db,
        skill=body.skill,
        title=body.title,
        created_by=body.created_by,
        tenant_id=body.tenant_id,
        app_id=body.app_id,
        parent_task_id=body.parent_task_id,
    )
    from gateway.tasks.store import timeline
    return {
        "task_id": t.task_id,
        "agent_id": t.target_agent_id,
        "state": t.state,
        "events": [
            {"from": e.from_state, "to": e.to_state, "note": e.note,
             "at": e.at.isoformat() if e.at else None}
            for e in timeline(db, t.task_id)
        ],
    }


@admin_router.get("/tasks", dependencies=[Depends(require_admin)])
def admin_list_tasks(
    state: Optional[str] = None,
    agent_id: Optional[str] = None,
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from gateway.tasks.store import list_tasks
    scope = _tenant_admin_scope(actor)
    rows = list_tasks(
        db, state=state, agent_id=agent_id, tenant_id=scope
    )
    return [_task_to_dict(t) for t in rows]


@admin_router.get("/tasks/{task_id}", dependencies=[Depends(require_admin)])
def admin_get_task(
    task_id: str,
    actor: dict = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from gateway.tasks.store import get, timeline
    scope = _tenant_admin_scope(actor)
    t = get(db, task_id)
    if t is None or (scope is not None and str(t.tenant_id or "") != scope):
        raise GatewayError("任务不存在", 404, "task_not_found")
    evs = timeline(db, task_id)
    return {
        **_task_to_dict(t),
        "timeline": [
            {"from": e.from_state, "to": e.to_state, "note": e.note,
             "at": e.at.isoformat() if e.at else None}
            for e in evs
        ],
    }


@admin_router.post("/tasks/{task_id}/transition", dependencies=[Depends(require_admin_write)])
def admin_task_transition(task_id: str, body: TaskTransitionIn, db: Session = Depends(get_db)):
    from gateway.tasks.dispatch import transition
    try:
        t = transition(db, task_id, body.to, note=body.note)
    except ValueError as exc:
        raise GatewayError(str(exc), 400, "illegal_transition") from exc
    return _task_to_dict(t)


@admin_router.post("/tasks/{task_id}/resume", dependencies=[Depends(require_admin_write)])
def admin_task_resume(task_id: str, body: TaskResumeIn, db: Session = Depends(get_db)):
    from gateway.tasks.dispatch import resume_task
    try:
        t = resume_task(db, task_id, body.input or {})
    except ValueError as exc:
        raise GatewayError(str(exc), 400, "resume_failed") from exc
    return _task_to_dict(t)


@admin_router.post("/tasks/{task_id}/authorize", dependencies=[Depends(require_admin_write)])
def admin_task_authorize(task_id: str, body: TaskAuthorizeIn, db: Session = Depends(get_db)):
    from gateway.tasks.dispatch import authorize_task
    try:
        t = authorize_task(db, task_id, body.approved, note=body.note)
    except ValueError as exc:
        raise GatewayError(str(exc), 400, "authorize_failed") from exc
    return _task_to_dict(t)
