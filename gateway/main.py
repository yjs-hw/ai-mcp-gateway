"""FastAPI 应用入口：统一 AI 接口 + 管理后台 + 监控。"""
import json
import logging

from fastapi import Depends, FastAPI, Header, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from gateway import __version__
from gateway.database import get_db, init_db
from gateway.errors import GatewayError
from gateway.models import ModelChannel, Tenant
from gateway.monitor import metrics
from gateway.pipeline import handle, handle_stream, handle_tool

logging.basicConfig(level=logging.INFO)

app = FastAPI(
    title="通用型 AI API 智能网关",
    version=__version__,
    description="多模型统一接入、智能调度、流量治理、安全防护、监控运营",
)


def _exposure_authorized(request: Request) -> bool:
    """指标/文档/模型目录的访问控制：管理员 Key、管理员会话或有效业务 Key。

    默认本机启动也要求凭证，避免公开端口映射后泄露运行指标与接口文档。
    """
    from gateway import auth_session
    from gateway.admin.routes import _resolve_actor
    from gateway.database import SessionLocal

    key = request.headers.get("X-Admin-Key", "")
    session = request.cookies.get(auth_session.SESSION_COOKIE)
    if key or session:
        db = SessionLocal()
        try:
            _resolve_actor(key, session, db)
            return True
        except Exception:  # noqa: BLE001
            pass
        finally:
            db.close()
    return False


def _exposure_guard(request: Request):
    """对 /metrics、/docs 等暴露面统一加鉴权；返回响应或 None。"""
    path = request.url.path
    if path in ("/metrics", "/metrics/prometheus", "/docs", "/openapi.json", "/redoc"):
        if not _exposure_authorized(request):
            return JSONResponse(
                status_code=401,
                content={"error": {
                    "message": "需要管理员凭证：请在 X-Admin-Key 或管理员登录会话中提供有效凭证",
                    "code": "admin_unauthorized",
                }},
            )
    return None


# 启动期授权/完整性状态（供 /health 等接口读取）
_LICENSE_OK: bool = True
_LICENSE_REASON: str = ""


@app.on_event("startup")
def on_startup() -> None:
    global _LICENSE_OK, _LICENSE_REASON
    # ---- 授权校验（Windows 生产强制；dev/Linux 自动放行）----
    from gateway.security.license import verify_license
    from gateway.security.machine_id import get_machine_id, is_dev_mode

    ok, reason = verify_license()
    _LICENSE_OK, _LICENSE_REASON = ok, reason
    if not ok:
        mid = get_machine_id()
        print("=" * 60)
        print("[授权校验失败] 本机机器码：%s" % mid)
        print("[授权校验失败] 请把机器码发给作者申请 license.dat，")
        print("[授权校验失败] 并放置到工程根目录（或设置 GATEWAY_LICENSE_PATH）。")
        print("=" * 60)
        if not is_dev_mode():
            # 生产 Windows：直接退出，不挂起半残服务
            raise SystemExit(1)

    # ---- 完整性基线（dev 模式下若基线缺失自动生成；生产缺失则首启通过，下次起生效）----
    try:
        from gateway.security.integrity import verify_integrity
        ok_integ, mismatches = verify_integrity()
        if not ok_integ:
            print("[完整性告警] %s" % mismatches)
    except Exception as e:  # noqa: BLE001
        logging.getLogger(__name__).warning("integrity check skipped: %s", e)

    # ---- 落盘加密硬要求（可选）：未装 SQLCipher 直接拒绝启动，避免静默明文落盘 ----
    try:
        from gateway.config import settings as _s
        if _s.require_encrypted_db:
            from gateway.security.db_crypt import has_sqlcipher

            if not has_sqlcipher():
                raise SystemExit(
                    "[安全] 已开启落盘加密要求（GATEWAY_REQUIRE_ENCRYPTED_DB=1），"
                    "但当前环境没有 SQLCipher 驱动。请安装 pysqlcipher3 并使用 "
                    "sqlite+pysqlcipher 连接串，或关闭该开关。"
                )
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        pass

    init_db()
    from gateway.seed import seed_default, ensure_default_tools

    seed_default()
    try:
        _added = ensure_default_tools()
        if _added:
            print("[初始化] 已补齐真实内置工具：%s" % "、".join(_added))
    except Exception as _e:  # noqa: BLE001
        print("[初始化] 真实内置工具补齐失败：%s" % _e)

    # ---- 敏感字段加密迁移（v1.2）：明文/旧版密文 -> 当前主密钥 v2 密文 ----
    try:
        from gateway.database import SessionLocal as _KmSession
        from gateway.security.keymgmt import migrate_secrets_on_startup

        _kmdb = _KmSession()
        _report = migrate_secrets_on_startup(_kmdb)
        _kmdb.close()
        if _report.get("updated"):
            print("[加密] 已升级敏感字段密文 %d 处（AES-256-GCM v2）" % _report["updated"])
        if _report.get("errors"):
            print("[加密] 迁移告警：%s" % _report["errors"][:3])
    except Exception as _e:  # noqa: BLE001
        print("[加密] 敏感字段迁移跳过：%s" % _e)

    # ---- 目标群体模式：恢复上次保存的预设（solo/micro/smb/classified/platform/campus）----
    try:
        from gateway.database import SessionLocal as _ProfSession
        from gateway.profiles import apply_profile_on_startup

        _pdb = _ProfSession()
        _prof = apply_profile_on_startup(_pdb)
        _pdb.close()
        if _prof:
            print("[模式] 已恢复目标群体模式：%s" % _prof.get("profile"))
    except Exception as _e:  # noqa: BLE001
        print("[模式] 恢复目标群体模式失败：%s" % _e)

    # ---- 主动健康探测任务（默认关闭，避免对上游产生额外调用）----
    try:
        from gateway.scheduler.probe import start_probe_task

        start_probe_task()
    except Exception as _e:  # noqa: BLE001
        print("[探测] 健康探测任务启动失败：%s" % _e)

    # ---- 恢复外部 MCP 工具路由（重启后无需重新 sync）----
    try:
        from gateway.database import SessionLocal as _SessionLocal
        from gateway.mcp.client import load_routes as _load_routes

        _mdb = _SessionLocal()
        _cnt = _load_routes(_mdb)
        _mdb.close()
        if _cnt:
            print("[初始化] 已恢复外部 MCP 工具路由 %d 个" % _cnt)
    except Exception as _e:  # noqa: BLE001
        print("[初始化] 外部 MCP 路由恢复失败：%s" % _e)

    # ---- 管理员密钥：首次启动自动生成随机密钥（开发/测试模式跳过）----
    try:
        from gateway.security.keygen import ensure_admin_key
        _admin_key, key_generated = ensure_admin_key()
        if key_generated:
            print("=" * 60)
            print("[安全] 已自动生成随机管理员密钥，保存在 admin_key.txt（不在此处显示明文）")
            print("=" * 60)
        from gateway.security.keygen import ensure_auditor_key
        _auditor_key, auditor_generated = ensure_auditor_key()
        if auditor_generated:
            print("=" * 60)
            print("[安全] 已自动生成随机审计员只读密钥，保存在 admin_auditor_key.txt（不在此处显示明文）")
            print("=" * 60)
    except Exception as e:  # noqa: BLE001
        logging.getLogger(__name__).warning("admin key setup skipped: %s", e)


@app.on_event("shutdown")
async def on_shutdown() -> None:
    try:
        from gateway.scheduler.probe import stop_probe_task

        await stop_probe_task()
    except Exception:  # noqa: BLE001
        pass


@app.exception_handler(GatewayError)
async def gateway_error_handler(_: Request, exc: GatewayError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": exc.error_code,
                "message": exc.message,
            }
        },
    )


# ----------------------------------------------------------------------
# 基础接口
# ----------------------------------------------------------------------
@app.get("/health")
def health():
    if not _LICENSE_OK:
        from gateway.security.machine_id import get_machine_id
        return JSONResponse(
            status_code=503,
            content={
                "status": "unlicensed",
                "reason": _LICENSE_REASON,
                "machine_id": get_machine_id(),
                "version": __version__,
            },
        )
    info = {"status": "ok", "version": __version__}
    try:
        import os as _os2
        from gateway.config import settings as _hsettings
        from gateway.profiles import active_profile_code, PROFILES, profile_payload
        from gateway.security.crypto import key_status

        ks = key_status()
        try:
            from gateway.database import SessionLocal as _ShSession

            _sh = _ShSession()
            _pcode = active_profile_code(_sh)
            _sh.close()
            _pp = profile_payload(_pcode)
            profile_info = {"code": _pcode, "name": _pp["name"], "icon": _pp["icon"]}
        except Exception:  # noqa: BLE001
            profile_info = {"code": active_profile_code(), "name": PROFILES[active_profile_code()]["name"]}
        info["profile"] = profile_info
        info["security"] = {
            "encryption": ks["algorithm"],
            "kdf": ks["kdf"],
            "key_id": ks["current_key_id"],
            "key_source": ks["source"],
            "oauth": bool(_hsettings.oauth_enabled),
            "tls": bool(_hsettings.tls_enabled)
            or (_os2.environ.get("GATEWAY_TLS", "").strip().lower() in ("1", "true", "yes", "on")),
        }
    except Exception:  # noqa: BLE001
        pass
    return info


@app.get("/metrics")
def get_metrics():
    return metrics.snapshot()


@app.get("/metrics/prometheus")
def get_metrics_prometheus():
    """Prometheus 文本格式导出（可被 Prometheus/抓取器直接采集）。"""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(metrics.to_prometheus(), media_type="text/plain; charset=utf-8")


# ----------------------------------------------------------------------
# 统一 AI 接口
# ----------------------------------------------------------------------
async def _parse_body(request: Request) -> tuple[str, dict]:
    raw = (await request.body()).decode("utf-8")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        raise GatewayError("请求体不是合法 JSON", 400, "bad_json") from None
    if not isinstance(payload, dict):
        raise GatewayError("请求体必须是 JSON 对象", 400, "bad_payload")
    return raw, payload


@app.post("/v1/chat/completions")
async def chat_completions(request: Request, db: Session = Depends(get_db)):
    raw, payload = await _parse_body(request)
    # SSE 流式透传：stream=true 时返回 StreamingResponse
    if payload.get("stream"):
        stream = await handle_stream(request, db, raw, payload, "chat")
        return StreamingResponse(
            stream.iterator,
            media_type="text/event-stream",
            headers=stream.headers,
        )
    return await handle(request, db, raw, payload, "chat")


@app.post("/v1/agents/run")
async def agents_run(request: Request, db: Session = Depends(get_db)):
    """v1.3 AI 原生能力：内置 Agent 执行环（模型规划 → 工具治理 → 结果回填）。"""
    from gateway.agent_loop import run_agent

    raw, payload = await _parse_body(request)
    return await run_agent(request, db, raw, payload)


@app.get("/v1/capabilities")
def capabilities(request: Request, db: Session = Depends(get_db)):
    """当前部署的目标群体模式与可用 AI 能力（需有效 Key）。"""
    from gateway.pipeline import _authenticate_request
    from gateway.profiles import active_profile_code, profile_payload

    tenant, app, agent = _authenticate_request(db, request.headers)
    code = active_profile_code(db)
    return {
        "profile": {"code": code, **{k: v for k, v in profile_payload(code, db).items()
                                      if k in ("name", "icon", "audience", "tagline")}},
        "features": {key: state["state"] for key, state in profile_payload(code, db)["features"].items()},
        "endpoints": {
            "chat": "/v1/chat/completions",
            "messages": "/v1/messages",
            "responses": "/v1/responses",
            "agent_loop": "/v1/agents/run",
            "tool_recommend": "/v1/tools/recommend",
            "tools_call": "/v1/tools/call",
            "feedback": "/v1/feedback",
        },
        "tenant": tenant.name,
    }


# ----------------------------------------------------------------------
# 市场兼容层：Anthropic Messages API / OpenAI Responses API
# ----------------------------------------------------------------------
def _require_protocol_compat() -> None:
    from gateway.config import settings

    if not settings.protocol_compat_enabled:
        raise GatewayError("协议兼容层未开启", 404, "protocol_disabled")


@app.post("/v1/messages")
async def anthropic_messages(request: Request, db: Session = Depends(get_db)):
    """Anthropic Messages API 兼容端点（Claude Code / Anthropic SDK）。"""
    _require_protocol_compat()
    raw, payload = await _parse_body(request)
    if payload.get("stream"):
        stream = await handle_stream(request, db, raw, payload, "messages")
        return StreamingResponse(
            stream.iterator,
            media_type="text/event-stream",
            headers=stream.headers,
        )
    return await handle(request, db, raw, payload, "messages")


@app.post("/v1/messages/count_tokens")
async def anthropic_count_tokens(request: Request, db: Session = Depends(get_db)):
    """Anthropic count_tokens 兼容端点：返回近似输入 token 数。"""
    _require_protocol_compat()
    _, payload = await _parse_body(request)
    # 与数据面一致：先认证（Token 计数不消耗上游成本，因此不做完整限流/审计）
    from gateway.pipeline import _authenticate_request

    _authenticate_request(db, request.headers)
    from gateway.protocols.messages import count_input_tokens

    return {"input_tokens": count_input_tokens(payload)}


@app.post("/v1/responses")
async def openai_responses(request: Request, db: Session = Depends(get_db)):
    """OpenAI Responses API 兼容端点（OpenAI Agents SDK / 新版 SDK）。"""
    _require_protocol_compat()
    raw, payload = await _parse_body(request)
    if payload.get("stream"):
        stream = await handle_stream(request, db, raw, payload, "responses")
        return StreamingResponse(
            stream.iterator,
            media_type="text/event-stream",
            headers=stream.headers,
        )
    return await handle(request, db, raw, payload, "responses")



@app.post("/v1/embeddings")
async def embeddings(request: Request, db: Session = Depends(get_db)):
    raw, payload = await _parse_body(request)
    return await handle(request, db, raw, payload, "embeddings")


@app.post("/v1/images/generations")
async def image_generations(request: Request, db: Session = Depends(get_db)):
    raw, payload = await _parse_body(request)
    return await handle(request, db, raw, payload, "images")


@app.post("/v1/moderations")
async def moderations(request: Request, db: Session = Depends(get_db)):
    """OpenAI Moderation 兼容端点：复用网关内建检测器，零上游成本。

    返回 OpenAI 形状的 results；类别对应网关四类检测器：
    prompt_injection / secrets / pii / blocklist。
    """
    _, payload = await _parse_body(request)
    from gateway.pipeline import _authenticate_request
    from gateway.security.detectors import detect_all

    _authenticate_request(db, request.headers)
    raw_input = payload.get("input")
    texts = [raw_input] if isinstance(raw_input, str) else list(raw_input or [])
    results = []
    for text in texts:
        detections = detect_all([str(text)])
        by_kind: dict[str, bool] = {
            "prompt_injection": False,
            "secrets": False,
            "pii": False,
            "blocklist": False,
        }
        max_score = 0.0
        for det in detections:
            kind = "prompt_injection" if det.detector == "prompt_inject" else det.detector
            if kind in by_kind:
                by_kind[kind] = True
            max_score = max(max_score, float(det.score))
        flagged = any(by_kind.values())
        results.append({
            "flagged": flagged,
            "categories": by_kind,
            "category_scores": {
                key: (round(max_score, 3) if hit else 0.0)
                for key, hit in by_kind.items()
            },
        })
    import uuid as _uuid

    return {
        "id": "modr-" + _uuid.uuid4().hex[:24],
        "model": "gateway-guard",
        "results": results,
    }


# ----------------------------------------------------------------------
# MCP 工具调用接口（工具级授权 + 高风险人工确认）
# ----------------------------------------------------------------------
@app.post("/v1/tools/call")
async def tools_call(request: Request, db: Session = Depends(get_db)):
    raw, payload = await _parse_body(request)
    return await handle_tool(request, db, raw, payload, auto_confirm=False)


@app.post("/v1/tools/confirm")
async def tools_confirm(request: Request, db: Session = Depends(get_db)):
    raw, payload = await _parse_body(request)
    return await handle_tool(request, db, raw, payload, auto_confirm=True)


@app.post("/v1/tools/recommend")
async def tools_recommend(request: Request, db: Session = Depends(get_db)):
    """语义工具推荐：用自然语言描述任务，返回最相关的已注册工具。"""
    from gateway.config import settings as _s
    from gateway.mcp.recommend import recommend_tools
    from gateway.pipeline import _authenticate_request

    _, payload = await _parse_body(request)
    tenant, app, agent = _authenticate_request(db, request.headers)
    if not _s.tool_recommend_enabled:
        raise GatewayError("语义工具推荐未开启", 404, "tool_recommend_disabled")
    allowed = None
    if agent is not None and getattr(agent, "bound_tools", ""):
        try:
            bound = json.loads(agent.bound_tools or "[]")
            if isinstance(bound, list) and bound:
                allowed = [str(x) for x in bound]
        except Exception:  # noqa: BLE001
            allowed = None
    query = str(payload.get("query") or "").strip()
    if not query:
        messages = payload.get("messages") or []
        for msg in reversed(messages):
            if isinstance(msg, dict) and msg.get("role") == "user" and isinstance(msg.get("content"), str):
                query = msg["content"]
                break
    try:
        limit = int(payload.get("limit") or 5)
    except (TypeError, ValueError):
        limit = 5
    return {
        "query": query,
        "tools": recommend_tools(db, query, limit=limit, allowed=allowed),
        "auto_load_rule": "score >= max(0.08, 55% of top score)",
    }


@app.post("/v1/feedback")
async def submit_feedback(request: Request, db: Session = Depends(get_db)):
    """反馈闭环：用户对请求评分（1–5），在线微调所用通道的精度评分（5% 步长）。"""
    from gateway.config import settings as _s
    from gateway.models import AuditLog, Feedback, ModelChannel
    from gateway.pipeline import _authenticate_request

    _, payload = await _parse_body(request)
    tenant, app, agent = _authenticate_request(db, request.headers)
    request_id = str(
        payload.get("request_id")
        or request.headers.get("X-Request-Id")
        or ""
    ).strip()
    if not request_id:
        raise GatewayError("feedback 需要 request_id（响应头 X-Request-Id 或响应体 request_id）", 400, "bad_payload")
    rating_raw = payload.get("rating")
    if rating_raw is None:
        thumb = str(payload.get("thumb") or "").lower()
        rating_raw = 5 if thumb in ("up", "good", "like") else (1 if thumb in ("down", "bad", "dislike") else None)
    try:
        rating = int(rating_raw)
    except (TypeError, ValueError):
        rating = 0
    if not (1 <= rating <= 5):
        raise GatewayError("rating 必须为 1–5 的整数", 400, "bad_rating")
    comment = str(payload.get("comment") or "")[:1000]

    audit = (
        db.query(AuditLog)
        .filter(AuditLog.request_id == request_id, AuditLog.tenant_id == tenant.id)
        .order_by(AuditLog.created_at.desc())
        .first()
    )
    channel_id = audit.channel_id if audit is not None else None
    fb = Feedback(
        request_id=request_id, tenant_id=tenant.id, channel_id=channel_id,
        rating=rating, comment=comment,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)

    adjusted = None
    if _s.feedback_enabled and channel_id:
        channel = db.get(ModelChannel, channel_id)
        if channel is not None:
            old = float(channel.precision_score or 80.0)
            target = rating * 20.0
            new = round(max(50.0, min(99.0, old * 0.95 + target * 0.05)), 2)
            if abs(new - old) >= 0.01:
                channel.precision_score = new
                db.commit()
            adjusted = {
                "channel_id": channel.id,
                "channel_name": channel.name,
                "precision_before": round(old, 2),
                "precision_after": new,
                "step": "5% online update",
            }
    try:
        from gateway.security.audit import record_audit

        record_audit(
            db, request_id=request_id, tenant_id=tenant.id,
            path="/v1/feedback", method=request.method,
            status_code=200, tool_name="feedback",
            tool_action="rating", decision="allow", operator=tenant.name,
            error_message=f"rating={rating}",
        )
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()

    return {
        "status": "ok",
        "feedback_id": fb.id,
        "request_id": request_id,
        "rating": rating,
        "channel_id": channel_id,
        "routing_adjusted": adjusted,
        "note": "反馈已记录；路由精度评分按 5% 步长在线微调，可在 /admin/feedback/summary 查看。" if adjusted else "反馈已记录。",
    }


@app.post("/mcp")
async def mcp_endpoint(request: Request, db: Session = Depends(get_db)):
    """标准 MCP Server 端点（JSON-RPC 2.0，Streamable HTTP 的 JSON 模式）。"""
    from fastapi.responses import JSONResponse, Response

    from gateway.mcp.server import handle_mcp

    result = await handle_mcp(request, db)
    if result is None:  # 通知类请求
        return Response(status_code=202)
    status_code = 200
    headers: dict[str, str] = {}
    if isinstance(result, dict) and isinstance(result.get("error"), dict):
        code = result["error"].get("code")
        base = str(request.base_url).rstrip("/")
        if code == -32001:
            status_code = 401
            headers["WWW-Authenticate"] = (
                f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'
            )
        elif code == -32003:
            status_code = 403
            headers["WWW-Authenticate"] = (
                'Bearer error="insufficient_scope", scope="mcp:tools"'
            )
    return JSONResponse(result, status_code=status_code, headers=headers)


# ----------------------------------------------------------------------
# MCP OAuth 2.0（机器客户端 client_credentials + 短期 HS256 JWT）
# ----------------------------------------------------------------------
@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
def oauth_protected_resource(request: Request):
    from gateway.security import oauth

    return oauth.protected_resource_metadata(str(request.base_url))


@app.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server(request: Request):
    from gateway.security import oauth

    return oauth.authorization_server_metadata(str(request.base_url))


@app.post("/oauth/token")
async def oauth_token(request: Request, db: Session = Depends(get_db)):
    """OAuth 2.0 Client Credentials：client_id=租户 ID 或租户 API Key。"""
    import base64
    import hmac as _hmac
    from urllib.parse import parse_qs

    from fastapi.responses import JSONResponse

    from gateway.config import settings as _s
    from gateway.security import oauth
    from gateway.security.auth import _find_tenant
    from gateway.security.crypto import decrypt_token

    if not _s.oauth_enabled:
        raise GatewayError("OAuth 令牌端点未开启", 404, "oauth_disabled")
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return JSONResponse(
                {"error": "invalid_request", "error_description": "请求体不是合法 JSON"},
                status_code=400,
            )
    else:
        raw = (await request.body()).decode("utf-8", "replace")
        body = {k: v[0] for k, v in parse_qs(raw).items()}

    grant = str(body.get("grant_type") or "").strip()
    if grant != "client_credentials":
        return JSONResponse(
            {"error": "unsupported_grant_type",
             "error_description": "仅支持 grant_type=client_credentials"},
            status_code=400,
        )
    client_id = str(body.get("client_id") or "").strip()
    client_secret = str(body.get("client_secret") or "").strip()
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("basic ") and (not client_id or not client_secret):
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            client_id, _, client_secret = decoded.partition(":")
        except Exception:  # noqa: BLE001
            client_id = client_secret = ""
    tenant = db.get(Tenant, client_id) if client_id else None
    if tenant is None and client_id:
        tenant = _find_tenant(db, client_id)
    if tenant is None or not tenant.enabled:
        return JSONResponse(
            {"error": "invalid_client", "error_description": "client_id 无效或租户已停用"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="ai-gateway-oauth"'},
        )
    secret_ok = _hmac.compare_digest(client_secret, decrypt_token(tenant.secret) or "") or (
        _hmac.compare_digest(client_secret, decrypt_token(tenant.api_key) or "")
    )
    if not client_secret or not secret_ok:
        return JSONResponse(
            {"error": "invalid_client", "error_description": "client_secret 无效"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="ai-gateway-oauth"'},
        )
    try:
        scope = oauth.normalize_scope(str(body.get("scope") or ""))
    except oauth.OAuthError as exc:
        return JSONResponse(
            {"error": exc.code, "error_description": exc.message}, status_code=400
        )
    token = oauth.issue_access_token(
        tenant.id, scope,
        extra={"tenant_name": tenant.name, "client_id": client_id},
    )
    return JSONResponse(
        token,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.post("/oauth/revoke")
async def oauth_revoke(request: Request):
    from fastapi.responses import JSONResponse

    from gateway.security import oauth

    try:
        body = await request.json()
        token = str(body.get("token") or "")
        if not token:
            raise oauth.OAuthError("invalid_request", "缺少 token", 400)
        await oauth.revoke_token(token)
        return {"revoked": True}
    except oauth.OAuthError as exc:
        return JSONResponse(
            {"error": exc.code, "error_description": exc.message},
            status_code=exc.status,
        )
    except Exception:  # noqa: BLE001
        return JSONResponse(
            {"error": "invalid_request", "error_description": "请求体不是合法 JSON"},
            status_code=400,
        )



def _authorize_models_access(request: Request, db: Session = Depends(get_db)):
    """模型目录需要管理员凭证或有效租户/Agent Key。"""
    from gateway import auth_session
    from gateway.admin.routes import _resolve_actor
    from gateway.pipeline import _authenticate_request

    key = request.headers.get("X-Admin-Key", "")
    session = request.cookies.get(auth_session.SESSION_COOKIE)
    if key or session:
        try:
            _resolve_actor(key, session, db)
            return
        except Exception:  # noqa: BLE001
            pass
    _authenticate_request(db, request.headers)


@app.get("/v1/models")
def list_models(
    request: Request,
    db: Session = Depends(get_db),
    _allowed: None = Depends(_authorize_models_access),
):
    """OpenAI 兼容模型目录：主模型 + 别名都列出，便于客户端发现。"""
    channels = db.query(ModelChannel).filter(ModelChannel.enabled.is_(True)).all()
    data = []
    seen: set[str] = set()
    for c in channels:
        created = int(c.created_at.timestamp()) if c.created_at else 0
        entry = {
            "id": c.model,
            "object": "model",
            "created": created,
            "owned_by": c.provider,
            "capabilities": c.capabilities,
            "root": c.model,
        }
        data.append(entry)
        seen.add(c.model)
        for alias in (c.aliases or "").split(","):
            alias = alias.strip()
            if not alias or alias in seen:
                continue
            data.append({
                "id": alias,
                "object": "model",
                "created": created,
                "owned_by": c.provider,
                "capabilities": c.capabilities,
                "root": c.model,
                "parent": c.model,
            })
            seen.add(alias)
    return {"object": "list", "data": data}


# 管理后台路由
from gateway.admin.routes import admin_router  # noqa: E402

app.include_router(admin_router)

# v1.5 管理运维：就绪清单、数据与隐私、隔离体检、模式影响预览
from gateway.admin.ops import ops_router  # noqa: E402

app.include_router(ops_router)

# v1.4 个人 MCP Harness：/v1/workspace、/v1/tools
from gateway.personal import personal_router  # noqa: E402

app.include_router(personal_router)

# 安全响应头：防点击劫持、MIME 嗅探、禁用缓存敏感接口
@app.middleware("http")
async def security_headers(request, call_next):
    from gateway import observability

    observability.reset()
    trace = observability.init_trace(request.headers)
    blocked = _exposure_guard(request)
    if blocked is not None:
        return blocked
    # 多副本模式同步：节流读取共享库最新 profile 快照并刷新本进程运行时设置
    try:
        from gateway.profiles import refresh_runtime_settings

        refresh_runtime_settings()
    except Exception:  # noqa: BLE001
        pass
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/admin"):
        response.headers["Cache-Control"] = "no-store"
    # 请求级可观测性头：request_id / provider / cost / traceparent
    for key, value in observability.response_headers(request).items():
        response.headers[key] = value
    response.headers.setdefault("traceparent", trace.get("traceparent", ""))
    if not response.headers.get("X-Request-Id"):
        import uuid as _uuid

        response.headers["X-Request-Id"] = _uuid.uuid4().hex
    return response


# 浏览器跨域：默认关闭，配置 CORS_ALLOW_ORIGINS 后开启（前后端分离接入必需）
from gateway.config import settings as _settings  # noqa: E402

_origins = [o.strip() for o in (_settings.cors_allow_origins or "").split(",") if o.strip()]
if _origins:
    from fastapi.middleware.cors import CORSMiddleware

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Request-Id", "X-Gateway-Provider", "X-Gateway-Model",
            "X-Gateway-Cache", "X-Gateway-Cost", "X-Gateway-Quota-Remaining",
            "traceparent",
        ],
    )


# 全局运行时配置（管理员可在线修改，无需重启）
from gateway.governance.a2a import get_default_delegation_max, set_default_delegation_max  # noqa: E402
from gateway.admin.routes import require_admin as _require_admin  # noqa: E402
from gateway.admin.routes import require_admin_write as _require_admin_write  # noqa: E402

@app.get("/admin/config")
def get_runtime_config(_actor: dict = Depends(_require_admin)):
    return {
        "default_delegation_max_amount": get_default_delegation_max(),
    }


@app.post("/admin/config")
def set_runtime_config(
    body: dict,
    _actor: dict = Depends(_require_admin_write),
):
    if "default_delegation_max_amount" in body:
        set_default_delegation_max(float(body["default_delegation_max_amount"]))
    return {"status": "ok", "config": {"default_delegation_max_amount": get_default_delegation_max()}}

# 管理后台静态页面（/admin-ui/ 直接打开）
from fastapi.staticfiles import StaticFiles  # noqa: E402
import os as _os  # noqa: E402
_admin_web = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "admin-web")
if _os.path.isdir(_admin_web):
    app.mount("/admin-ui", StaticFiles(directory=_admin_web, html=True), name="admin-ui")

# 终端用户版静态页（/ui/ 直接打开）
_user_web = _os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), "user-web")
if _os.path.isdir(_user_web):
    app.mount("/ui", StaticFiles(directory=_user_web, html=True), name="user-ui")


@app.get("/")
def landing_page():
    """入口页：企业版 / 用户版 二选一（EDITION=enterprise|user|both 控制显示）。"""
    from fastapi.responses import HTMLResponse

    from gateway.config import settings as _s

    edition = (getattr(_s, "edition", "both") or "both").strip().lower()
    cards = []
    if edition in ("both", "user"):
        cards.append("""
        <a class="card" href="/ui/">
          <div class="badge">终端用户版 · 个人 MCP Harness</div>
          <h2>我的 MCP 工作台</h2>
          <p>粘贴 Key 即用：Agent 自动选工具、真实调用轨迹、人工确认；一键复制 MCP 客户端配置。</p>
          <span class="go">进入我的工作台 →</span>
        </a>""")
    if edition in ("both", "enterprise"):
        cards.append("""
        <a class="card" href="/admin-ui/">
          <div class="badge">企业管理版</div>
          <h2>治理控制台</h2>
          <p>智能体、策略、模型通道、涉密控制、审计与成本归因。</p>
          <span class="go">进入 →</span>
        </a>""")
    html = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<title>MCP 感知 AI 网关</title><style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#0f172a;color:#e2e8f0;
 min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:24px;padding:32px}
h1{font-size:26px;letter-spacing:.5px}h1 span{color:#60a5fa}
p.lead{color:#94a3b8;font-size:14px;text-align:center;line-height:1.8;max-width:660px}
.chips{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;max-width:780px}
.chip{font-size:12px;color:#bfdbfe;background:#1e3a8a33;border:1px solid #1e40af;padding:4px 10px;border-radius:99px}
.chip.ai{color:#a7f3d0;background:#064e3b33;border-color:#047857}
.grid{display:flex;gap:18px;flex-wrap:wrap;justify-content:center}
.card{width:300px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:22px;text-decoration:none;color:#e2e8f0;transition:.15s}
.card:hover{border-color:#60a5fa;transform:translateY(-2px)}
.badge{display:inline-block;font-size:12px;color:#93c5fd;background:#1e3a8a33;border:1px solid #1e40af;padding:3px 10px;border-radius:99px;margin-bottom:10px}
.card h2{font-size:18px;margin-bottom:8px}.card p{font-size:13px;color:#94a3b8;line-height:1.7;min-height:44px}
.go{display:inline-block;margin-top:14px;color:#60a5fa;font-size:13px}
.modebar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;justify-content:center;font-size:13px;color:#94a3b8}
.modebar a{color:#93c5fd;text-decoration:none;border:1px solid #334155;border-radius:9px;padding:7px 13px;background:#1e293b}
.modebar a:hover{border-color:#60a5fa}
footer{color:#475569;font-size:12px;text-align:center;line-height:1.9}
footer a{color:#60a5fa;text-decoration:none}
</style></head><body>
<h1>MCP 感知 <span>AI</span> 网关</h1>
<p class="lead">不止是 API 反向代理：把多协议接入、MCP 工具治理、Agent 执行环、语义缓存、智能路由与成本护栏放进同一套治理平面。<br>六种目标群体模式，从个人开发者到涉密单位，一键选择合理的功能配比。</p>
<div class="chips">
  <span class="chip ai">Agent 执行环</span><span class="chip ai">语义工具推荐</span><span class="chip ai">语义缓存</span><span class="chip ai">五维智能路由</span><span class="chip ai">反馈 → 路由自学习</span>
  <span class="chip">MCP 工具治理</span><span class="chip">OpenAI Responses · Anthropic Messages</span><span class="chip">A2A 任务状态机</span><span class="chip">成本护栏</span><span class="chip">涉密模式 · 双人复核</span>
</div>
<div class="grid">__CARDS__</div>
<div class="modebar">🎯 六种目标群体模式：<a href="/admin-ui/modes.html">个人开发者 · 小微团队 · 中小企业 · 涉密/强合规 · 平台渠道 · 教学科研 →</a></div>
<footer>EDITION=__EDITION__ · v1.3 AI 原生 · 本地部署 · 20+ AI 能力 · <a href="/admin-ui/compat.html">协议接入说明</a> · <a href="/admin-ui/security.html">安全中心</a> · <a href="/admin-ui/modes.html">目标群体模式</a></footer>
</body></html>"""
    return HTMLResponse(html.replace("__CARDS__", "".join(cards)).replace("__EDITION__", edition))


# ----------------------------------------------------------------------
# 租户自服务策略接口（用 X-API-Key 鉴权，只读 + 收紧，不可放宽）
# ----------------------------------------------------------------------
from gateway.database import SessionLocal  # noqa: E402
from gateway.security.auth import authenticate  # noqa: E402
from gateway.mcp.policy import validate_custom_rule  # noqa: E402
from gateway.models import ToolPolicy, ToolRegistry  # noqa: E402
import json as _j  # noqa: E402


@app.get("/v1/policy/me")
def my_policy(x_api_key: str = Header(default="", alias="X-API-Key")):
    """租户查看自己绑定的工具策略与自定义规则（只读）。"""
    db = SessionLocal()
    try:
        tenant, _ = authenticate(db, x_api_key)
        # 返回该租户相关的策略（tenant_id 匹配 或 全局策略 tenant_id=None）
        policies = (
            db.query(ToolPolicy, ToolRegistry)
            .join(ToolRegistry, ToolPolicy.tool_id == ToolRegistry.id)
            .filter(
                (ToolPolicy.tenant_id == tenant.id) | (ToolPolicy.tenant_id.is_(None))
            )
            .all()
        )
        result = []
        for p, t in policies:
            result.append({
                "tool_name": t.name,
                "risk_level": t.risk_level,
                "policy_profile": p.policy_profile,
                "allowed_actions": p.allowed_actions,
                "amount_threshold": p.amount_threshold,
                "rate_limit": p.rate_limit,
                "custom_rules": _j.loads(p.custom_rules or "[]"),
                "strictness_mode": p.strictness_mode,
            })
        return {"tenant": tenant.name, "policies": result}
    finally:
        db.close()


@app.post("/v1/policy/me/rules")
def my_add_rule(
    body: dict,
    x_api_key: str = Header(default="", alias="X-API-Key"),
):
    """租户给自己加一条收紧规则。强制 tighten_only，不可放宽；硬底线不可破。"""
    db = SessionLocal()
    try:
        tenant, _ = authenticate(db, x_api_key)
        tool_name = body.get("tool_name", "")
        rule = body.get("rule", {})
        tool = db.query(ToolRegistry).filter(ToolRegistry.name == tool_name).first()
        if tool is None:
            from gateway.errors import GatewayError
            raise GatewayError(f"工具 {tool_name} 不存在", 404, "tool_not_found")
        # 只读写本租户专属策略行；全局策略（tenant_id=None）只读，不能把租户规则
        # 写进全局行影响其它租户。新建租户策略时复制全局基线的 profile/阈值，保持行为一致。
        policy = (
            db.query(ToolPolicy)
            .filter(
                ToolPolicy.tool_id == tool.id,
                ToolPolicy.tenant_id == tenant.id,
            )
            .first()
        )
        if policy is None:
            global_policy = (
                db.query(ToolPolicy)
                .filter(
                    ToolPolicy.tool_id == tool.id,
                    ToolPolicy.tenant_id.is_(None),
                )
                .first()
            )
            policy = ToolPolicy(
                tool_id=tool.id,
                tenant_id=tenant.id,
                policy_profile=(global_policy.policy_profile if global_policy else "standard"),
                allowed_actions=(global_policy.allowed_actions if global_policy else "query"),
                param_rules=(global_policy.param_rules if global_policy else "{}"),
                amount_threshold=(global_policy.amount_threshold if global_policy else 0.0),
                rate_limit=(global_policy.rate_limit if global_policy else 60),
                require_confirmation=bool(
                    getattr(global_policy, "require_confirmation", False)
                ) if global_policy else False,
                strictness_mode="tighten_only",
                custom_rules="[]",
            )
            db.add(policy)
            db.flush()
        # 强制 tighten_only：租户只能收紧，不能放宽
        ok, msg = validate_custom_rule(
            rule, policy.policy_profile or "standard", "tighten_only"
        )
        if not ok:
            from gateway.errors import GatewayError
            raise GatewayError(msg, 400, "custom_rule_rejected")
        rules = _j.loads(policy.custom_rules or "[]")
        rules.append(rule)
        policy.custom_rules = _j.dumps(rules, ensure_ascii=False)
        db.commit()
        try:
            from gateway.security.audit import record_audit

            record_audit(
                db, request_id=__import__("uuid").uuid4().hex,
                tenant_id=tenant.id, path="/v1/policy/me/rules", method="POST",
                status_code=200, tool_name=tool_name,
                tool_action=str(rule.get("action", "*")), decision="allow",
                error_message=f"tenant_custom_rule_added total={len(rules)}",
            )
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
        return {"status": "ok", "tool": tool_name, "total_rules": len(rules)}
    finally:
        db.close()
