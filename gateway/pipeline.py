"""网关请求处理主链路。

流水线：认证 -> 权限 -> 签名 -> 四级限流(可切分布式) -> 幂等 -> 脱敏
        -> 注入检测 -> 会话预算检查 -> 精确缓存 -> 语义缓存 -> 通道选择
        -> 熔断检查 -> 调用(动态超时 + 抖动重试) -> 降级切换 -> 预算计费/审计

升级能力：
- strategy=auto：任务意图预判 + 级联升配自动化路由（router 模块）
- 会话级预算熔断：Agent 死循环成本雪崩防护（budget 模块）
- 死循环指纹检测：连续相同调用熔断（fingerprint 模块）
- 动态自适应超时：按通道历史 P95 动态设定（adaptive_timeout 模块）
- 分布式限流：Redis+Lua 全局精准限流（distributed_ratelimit 模块）
- 工具来源可信度分级：低可信工具返回内容附加隔离标识
另提供 /v1/tools/call 工具调用治理链路：注册校验 -> 授权判定 -> 高风险人工确认。
"""
import json
import hashlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from gateway import observability
from gateway.adapters import BaseAdapter, get_adapter
from gateway.adapters.base import AdapterError
from gateway.config import settings
from gateway.db_offload import run_db
from gateway.errors import GatewayError
from gateway.governance import (
    circuit_breaker,
    rate_limiter,
    response_cache,
    retry_async,
)
from gateway.governance.adaptive_timeout import (
    dynamic_timeout,
    record_latency,
)
from gateway.governance.budget import (
    charge_budget,
    charge_budget_smart,
    check_budget,
    check_budget_smart,
    extract_session_id,
    extract_task_id,
)
from gateway.governance.distributed_ratelimit import distributed_rate_limiter
from gateway.governance.fingerprint import (
    check_fingerprint,
    compute_fingerprint,
)
from gateway.governance.semantic_cache import is_semantic_cacheable, semantic_cache
from gateway.mcp import (
    authorize,
    confirm_and_execute,
    execute_tool,
    get_registry,
    peek_confirm_token,
)
from gateway.mcp.registry import tool_registry
from gateway.monitor import calc_cost, metrics
from gateway.models import ModelChannel
from gateway.protocols.common import (
    estimate_tokens,
    messages_text,
    parse_sse_line,
    sse_data,
)
from gateway.router import (
    classify_task,
    parse_failed,
    select_for_task,
)
from gateway.scheduler import scheduler
from gateway.scheduler.health import update_observations
from gateway.security import (
    desensitize_payload,
    record_audit,
)
from gateway.security.audit_chain import AuditChain
from gateway.security.detectors import detect_all
from gateway.security.policy_engine import (
    BLOCK,
    Decision,
    DecisionEvent,
    evaluate_detections,
    redact_text,
)
from gateway.security.prompt_inject import (
    detect_injection,
    extract_user_texts,
    isolate_untrusted_content,
    trust_level,
)
from gateway.security.signature import verify_request
from gateway.security import tool_monitor
from gateway.security.crypto import decrypt_token
from gateway.store import kv_store

logger = logging.getLogger(__name__)

# 协议兼容端点 -> 内部能力/权限维度
_PROTOCOL_INTERFACES = {"messages", "responses"}


def _inner_interface(interface: str) -> str:
    """协议端点在权限、限流、通道能力上复用 chat 维度。"""
    return "chat" if interface in _PROTOCOL_INTERFACES else interface


def _channel_routable(channel) -> bool:
    """演示通道与占位 Key 通道不得进入真实模型路由。"""
    if bool(getattr(channel, "is_demo", False)):
        return False
    try:
        key = str(decrypt_token(getattr(channel, "api_key", "") or "") or "")
    except Exception:  # noqa: BLE001 - 密钥损坏的通道视为不可路由
        return False
    return "REPLACE_WITH_REAL_KEY" not in key.upper()


def _requested_max_cost(payload: dict, headers) -> Optional[float]:
    """请求级成本护栏：X-Max-Cost 头优先，其次请求体 max_cost（元）。"""
    raw = None
    try:
        raw = headers.get("X-Max-Cost")
    except Exception:  # noqa: BLE001
        raw = None
    try:
        body_value = payload.pop("max_cost", None)
    except Exception:  # noqa: BLE001
        body_value = None
    if raw in (None, ""):
        raw = body_value
    if raw in (None, ""):
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _max_output_tokens(payload: dict) -> int:
    raw = (
        payload.get("max_tokens")
        or payload.get("max_completion_tokens")
        or payload.get("max_output_tokens")
        or settings.max_cost_default_output_tokens
    )
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return int(settings.max_cost_default_output_tokens or 1024)


def _estimate_channel_cost(payload: dict, channel: Any) -> tuple[float, int, int]:
    """按 prompt 估算 token + max_tokens 估算该通道最坏成本（元）。"""
    tokens_in = estimate_tokens(messages_text(payload.get("messages") or []))
    tokens_out = _max_output_tokens(payload)
    cost = calc_cost(channel, tokens_in, tokens_out)
    return float(cost), tokens_in, tokens_out


def _apply_cost_guard(
    payload: dict, headers, channels: list
) -> tuple[list, Optional[float], dict]:
    """max_cost 护栏：过滤掉预估成本超限的通道；全部超限则 402。"""
    max_cost = _requested_max_cost(payload, headers)
    if max_cost is None or not settings.max_cost_guard_enabled:
        return channels, max_cost, {}
    estimates: dict[str, float] = {}
    affordable: list = []
    for channel in channels:
        est, _, _ = _estimate_channel_cost(payload, channel)
        estimates[channel.id] = round(est, 6)
        if est <= max_cost:
            affordable.append(channel)
    if not affordable:
        cheapest = min(estimates.values()) if estimates else 0.0
        raise GatewayError(
            f"预估成本 ¥{cheapest:.6f} 超过请求上限 max_cost=¥{max_cost:.6f}",
            402,
            "cost_limit_exceeded",
        )
    return affordable, max_cost, estimates


# ----------------------------------------------------------------------
# 请求级成本护栏
# ----------------------------------------------------------------------


def _split_aliases(raw: str | None) -> set[str]:
    return {part.strip() for part in str(raw or "").split(",") if part.strip()}


def _channels_for_model(channels: list, requested: str | None) -> tuple[list, bool]:
    """按模型名/别名筛选通道。

    市场网关的默认行为是“找不到模型返回 404”，而不是静默把 gpt-4o
    的请求路由到任意国产模型。strict_model_resolution=False 可恢复旧行为。
    """
    if not requested or requested == "auto":
        return channels, False
    exact = [
        c for c in channels
        if c.model == requested or requested in _split_aliases(getattr(c, "aliases", ""))
    ]
    if exact:
        return exact, False
    if settings.strict_model_resolution:
        raise GatewayError(
            f"模型 {requested} 不存在或未启用", 404, "model_not_found"
        )
    return channels, True


def _default_protocol_error(protocol: str, message: str, code: str = "upstream_error") -> str:
    """流式已开始后的错误帧：按协议各自的错误形状输出。"""
    if protocol in ("messages", "responses"):
        return (
            "event: error\ndata: "
            + json.dumps(
                {"type": "error", "error": {"type": code, "message": message}},
                ensure_ascii=False,
            )
            + "\n\n"
        )
    return sse_data({"error": {"code": code, "message": message}})



@dataclass
class Prepared:
    """请求前置处理产物（认证/限流/安全/预算通过后的上下文）。"""

    tenant: Any
    app: Any
    payload: dict
    request_id: str
    session_id: str
    strategy: str
    scenario: str
    mask_map: dict = None          # 占位符 -> 掩码映射（输入侧 PII redact）
    chain: AuditChain = None       # 防篡改哈希链审计
    agent: Any = None              # 通过智能体凭证认证时的 Agent 实体
    protocol: str = ""             # 原始协议："" / messages / responses
    idem_key: str = ""             # 幂等存储键（已绑定租户与请求体指纹）
    db_bind: Any = None            # 原请求会话的 engine，供流式独立会话复用
    sensitive_input: bool = False   # 输入含 PII/密钥/黑名单命中；不进入缓存


def _cache_scope(tenant, app, agent, interface: str, payload: dict) -> str:
    """缓存隔离维度：租户 + 应用 + Agent + 用户（哈希）+ 接口类型。

    v1.5：普通缓存和语义缓存共用这一前缀；禁止在跨租户/跨 Agent 之间复用。
    """
    user_raw = str(payload.get("user") or "")
    user_hash = hashlib.sha256(user_raw.encode("utf-8")).hexdigest()[:16] if user_raw else "-"
    return (
        f"t:{getattr(tenant, 'id', '') or '-'}"
        f"|app:{getattr(app, 'id', '') or '-'}"
        f"|agent:{getattr(agent, 'agent_id', '') or '-'}"
        f"|iface:{interface}"
        f"|user:{user_hash}"
    )


def _authenticate_request(db, headers):
    """统一入口：X-Agent-Key / X-API-Key / Authorization: Bearer 都认。

    这样 OpenAI SDK 只要改 base_url 和 api_key 就能接进来（SDK 默认发 Bearer）。
    """
    from gateway.security.auth import authenticate, authenticate_agent

    auth_header = headers.get("Authorization", "") or ""
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""

    agent_key = headers.get("X-Agent-Key", "") or _bearer_if_agent(db, bearer)
    if agent_key:
        tenant, agent = authenticate_agent(db, agent_key)
        if tenant is None or agent is None:
            raise GatewayError("智能体凭证无效或已停用", 401, "agent_unauthorized")
        return tenant, None, agent

    api_key = headers.get("X-API-Key", "") or bearer
    tenant, app = authenticate(db, api_key, headers.get("X-App-Key"))
    return tenant, app, None


def _bearer_if_agent(db, token: str) -> str:
    """Bearer 可能是智能体凭证，也可能是租户 Key：先按智能体探测，避免误报 401。"""
    if not token:
        return ""
    from gateway.security.auth import authenticate_agent

    tenant, agent = authenticate_agent(db, token)
    return token if agent is not None else ""


def _effective_policy() -> dict:
    """依据全局配置构造策略表：secrets/blocklist 默认 block，pii 默认 redact，
    注入处置由 policy_injection_strict 决定（收紧 block / 宽松 flag）。"""
    from gateway.config import settings as _s

    return {
        "secrets": _s.policy_secrets_action,
        "pii": _s.policy_pii_action,
        "prompt_inject": "block" if (_s.policy_injection_strict or _s.prompt_inject_policy == "block") else "flag",
        "blocklist": _s.policy_blocklist_action,
    }


def _redact_payload(payload: dict, mask_map: dict) -> dict:
    """对载荷中的文本字段执行占位符脱敏（发送上游前）。

    覆盖 Chat / Anthropic Messages / Responses 三种请求形状。
    """

    def _redact_str(value: str) -> str:
        text, _map = redact_text(value)
        mask_map.update(_map)
        return text

    def _redact_blocks(blocks) -> None:
        if not isinstance(blocks, list):
            return
        for part in blocks:
            if isinstance(part, dict):
                for key in ("text", "content"):
                    if isinstance(part.get(key), str):
                        part[key] = _redact_str(part[key])
                for key in ("input", "arguments"):
                    if isinstance(part.get(key), str):
                        part[key] = _redact_str(part[key])

    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = _redact_str(content)
            elif isinstance(content, list):
                _redact_blocks(content)
    if isinstance(payload.get("prompt"), str):
        payload["prompt"] = _redact_str(payload["prompt"])
    if isinstance(payload.get("system"), str):
        payload["system"] = _redact_str(payload["system"])
    elif isinstance(payload.get("system"), list):
        _redact_blocks(payload["system"])
    if isinstance(payload.get("instructions"), str):
        payload["instructions"] = _redact_str(payload["instructions"])
    raw_input = payload.get("input")
    if isinstance(raw_input, str):
        payload["input"] = _redact_str(raw_input)
    elif isinstance(raw_input, list):
        for item in raw_input:
            if isinstance(item, dict):
                if isinstance(item.get("content"), str):
                    item["content"] = _redact_str(item["content"])
                elif isinstance(item.get("content"), list):
                    _redact_blocks(item["content"])
                if isinstance(item.get("output"), str):
                    item["output"] = _redact_str(item["output"])
    return payload


class _IdempotentHit(Exception):
    """幂等键命中：提前返回已缓存结果。"""

    def __init__(self, data: dict) -> None:
        self.data = data


_IDEM_PROCESSING = {"__idem_state__": "processing"}
_IDEM_TTL = 600
_IDEM_LOCK_TTL = 60


def _idem_is_processing(value: Any) -> bool:
    return isinstance(value, dict) and value.get("__idem_state__") == "processing"


async def _idem_finish(request: Request, prepared: "Prepared", final: Any) -> None:
    """幂等请求成功完成：把最终响应原子替换占位键并清理请求状态。"""
    key = getattr(request.state, "idem_claimed_key", "")
    if not key or key != getattr(prepared, "idem_key", ""):
        return
    try:
        await kv_store.set(
            key,
            json.dumps(final, ensure_ascii=False, default=str),
            _IDEM_TTL,
        )
    except Exception:  # noqa: BLE001 - 幂等写回失败不应破坏已成功的响应
        logger.warning("idempotency result store failed", exc_info=True)
        try:
            await kv_store.delete(key)
        except Exception:  # noqa: BLE001
            pass
    finally:
        request.state.idem_claimed_key = ""


async def _idem_abort(request: Request) -> None:
    """失败/取消时释放处理中占位，避免调用方被锁到 TTL 到期。"""
    key = getattr(request.state, "idem_claimed_key", "")
    if not key:
        return
    try:
        await kv_store.delete(key)
    except Exception:  # noqa: BLE001
        logger.warning("idempotency placeholder cleanup failed", exc_info=True)
    finally:
        request.state.idem_claimed_key = ""


async def _idem_stream_wrap(
    request: Request, prepared: "Prepared", gen: AsyncIterator[str]
) -> AsyncIterator[str]:
    """收集流式完整 SSE 事件序列，正常结束后写入幂等缓存；失败则释放占位。"""
    events: list[str] = []
    failed = False
    try:
        async for event in gen:
            events.append(event)
            yield event
    except BaseException:
        failed = True
        raise
    finally:
        if failed or getattr(request.state, "idem_stream_failed", False):
            await _idem_abort(request)
        elif events:
            await _idem_finish(request, prepared, {"__idem_sse__": events})
        else:
            await _idem_abort(request)


def _apply_output_policy(data: dict, mask_map: dict, payload: dict) -> tuple[dict, Optional[DecisionEvent]]:
    """输出侧策略：还原占位符、二次脱敏、间接注入扫描、Schema 校验。"""
    from gateway.security.output_policy import apply_output_policy as _out

    text = None
    choices = data.get("choices")
    if isinstance(choices, list) and choices:
        msg = choices[0].get("message") or {}
        if isinstance(msg.get("content"), str):
            text = msg["content"]
    elif isinstance(data.get("content"), str):
        text = data["content"]
    schema = payload.get("response_format") or payload.get("schema")
    if isinstance(schema, dict) and "properties" in schema and "required" in schema:
        schema = {"required": schema.get("required", []),
                  "types": {
                      k: (v.get("type") if isinstance(v, dict) else None)
                      for k, v in (schema.get("properties") or {}).items()
                  }}
    elif isinstance(schema, dict) and "required" in schema and "types" in schema:
        pass
    else:
        schema = None
    processed, event = _out(text or "", mask_map, schema, data if isinstance(data, dict) else None)
    if text is not None and processed != text:
        if isinstance(choices, list) and choices:
            (choices[0].get("message") or {})["content"] = processed
        elif isinstance(data.get("content"), str):
            data["content"] = processed
    return data, event


async def _prepare(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    interface: str,
    path: str,
    stream: bool = False,
) -> Prepared:
    """认证 -> 权限 -> 签名 -> 限流 -> 幂等(检查) -> 脱敏 -> 注入 -> 预算检查。"""
    request_id = uuid.uuid4().hex
    headers = request.headers

    # 1. 身份认证（智能体 Key 或租户 Key）
    tenant, app, _agent_ctx = _authenticate_request(db, headers)
    if _agent_ctx is not None and _agent_ctx.budget_limit and _agent_ctx.budget_used >= _agent_ctx.budget_limit:
        raise GatewayError("智能体预算已耗尽，请联系管理员", 429, "agent_budget_exceeded")

    # 2. 应用权限校验（Messages/Responses 复用 chat 权限维度）
    inner_interface = _inner_interface(interface)
    if app is not None and inner_interface not in app.permissions.split(","):
        raise GatewayError("应用无权调用该接口", 403, "permission_denied")

    # 3. 签名校验（租户或全局开启时）
    if tenant.signature_required or settings.signature_required:
        await verify_request(
            decrypt_token(tenant.secret or ""),
            request.method,
            path,
            raw_body,
            headers.get("X-Timestamp"),
            headers.get("X-Nonce"),
            headers.get("X-Signature"),
        )

    # 4. 四级限流（Redis 可用时启用分布式全局限流）
    # 用户级桶使用认证身份（App/Agent/租户），不信任客户端可轮换的 payload.user
    if app is not None:
        user_id = f"app:{app.id}"
    elif _agent_ctx is not None:
        user_id = f"agent:{_agent_ctx.agent_id}"
    else:
        user_id = f"tenant:{tenant.id}"
    allowed, reason = rate_limiter.check(tenant, app, inner_interface, user_id)
    if not allowed:
        raise GatewayError(reason, 429, "rate_limited")
    if settings.global_rate_limit > 0 and settings.distributed_ratelimit_enabled:
        g_ok, _ = await distributed_rate_limiter.check(
            "global", settings.global_rate_limit
        )
        if not g_ok:
            raise GatewayError("触发全局限流", 429, "rate_limited")

    # 5. 幂等键（命中直接返回缓存结果；键绑定租户 + 请求体指纹，防止串单）
    import hashlib

    idem_store_key = ""
    idem_legacy_key = ""
    idem_header = headers.get("Idempotency-Key")
    if idem_header:
        body_digest = hashlib.sha256(
            (raw_body or "").encode("utf-8", "replace")
        ).hexdigest()[:32]
        primary_key = f"idem:{tenant.id}:{idem_header}:{body_digest}"
        if stream:
            # 流式结果保存为完整 SSE 事件序列，使用独立键，避免把非流 JSON
            # 当单帧 SSE 回放；同时仍读取旧版兼容键。
            idem_store_key = f"idem:sse:{tenant.id}:{idem_header}:{body_digest}"
            idem_legacy_key = primary_key
        else:
            idem_store_key = primary_key
        cached_idem = await kv_store.get(idem_store_key)
        if not cached_idem and idem_legacy_key:
            cached_idem = await kv_store.get(idem_legacy_key)
        if cached_idem:
            try:
                cached_value = json.loads(cached_idem)
            except (TypeError, ValueError):
                cached_value = None
            if _idem_is_processing(cached_value):
                raise GatewayError(
                    "相同 Idempotency-Key 的请求正在处理中，请稍后重试",
                    409,
                    "idempotency_in_progress",
                )
            if cached_value is not None:
                raise _IdempotentHit(cached_value)

    # 5.1 租户 token 配额（放在幂等判定之后：重放已完成的请求不应被配额误杀）
    if (
        settings.quota_enforced
        and getattr(tenant, "quota_limit", 0)
        and int(tenant.quota_limit) > 0
        and int(tenant.quota_used or 0) >= int(tenant.quota_limit)
    ):
        raise GatewayError(
            f"Token 配额已用尽（{tenant.quota_used}/{tenant.quota_limit}），请联系管理员调整",
            429,
            "quota_exceeded",
        )

    # 6. 双向策略执行链：可插拔检测器（Secrets/PII/注入/Blocklist）+ 策略引擎
    #    在脱敏前检测原始内容，PII 命中以占位符形式发送上游（输出侧按映射还原）
    mask_map: dict = {}
    sensitive_input = False
    chain = AuditChain(request_id, kv_store, db)
    if settings.security_bidirectional_enabled:
        texts = extract_user_texts(payload)
        detections = detect_all(texts)
        sensitive_input = any(
            getattr(d, "detector", "") in ("pii", "secrets", "blocklist")
            for d in detections
        )
        event = evaluate_detections(detections, _effective_policy(), stage="input")
        if event.final_action == BLOCK:
            inj = any(d.detector == "prompt_inject" for d in event.decisions)
            sec = any(d.detector == "secrets" for d in event.decisions)
            blk = any(d.detector == "blocklist" for d in event.decisions)
            rec = await chain.append(event)
            status, code, msg = 400, "blocked_by_policy", "请求命中安全拦截策略"
            if inj:
                code, msg = "prompt_injection_detected", (
                    f"检测到提示词注入：{'、'.join(d.rule for d in event.decisions if d.detector == 'prompt_inject')}"
                )
            elif sec:
                code, msg = "secret_detected", "检测到密钥/凭据泄露风险"
            elif blk:
                code, msg = "blocked_by_policy", "请求命中内容安全黑名单"
            if code == "prompt_injection_detected":
                status = 400
            elif code == "secret_detected":
                status = 403
            record_audit(
                db, request_id=request_id, tenant_id=tenant.id,
                app_id=app.id if app else None, path=request.url.path,
                method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=status, decision="deny", error_message=msg,
                decision_event=json.dumps(event.to_dict(), ensure_ascii=False),
                chain_hash=rec.link_hash,
            )
            raise GatewayError(msg, status, code)
        if event.final_action == "redact":
            payload = _redact_payload(payload, mask_map)
        await chain.append(event)
    else:
        # 兼容旧路径：注入检测（策略收紧/标记）
        if settings.prompt_inject_enabled:
            hits = detect_injection(extract_user_texts(payload))
            if hits and settings.prompt_inject_policy == "block":
                raise GatewayError(
                    f"检测到提示词注入：{'、'.join(hits)}", 400, "prompt_injection_detected"
                )
            await chain.append(
                DecisionEvent(stage="input", final_action="allow",
                              decisions=[] if not hits else [
                                  Decision("prompt_inject", h, 0.9, "flag") for h in hits
                              ])
            )

    # 6.1 敏感信息脱敏（兜底掩码：对占位符未覆盖的其余敏感项掩码）
    if tenant.desensitize_enabled:
        payload = desensitize_payload(payload)

    # 6.2 Agent 会话级预算检查（成本硬兜底）
    session_id = extract_session_id(payload, headers)
    if session_id:
        ok, used = await check_budget(session_id, tenant.id)
        if not ok:
            raise GatewayError(
                f"会话预算已超限（{used:.4f}元 ≥ {settings.session_budget_limit}元）",
                429,
                "session_budget_exceeded",
            )

    # 协议客户端可用 metadata.strategy / metadata.scenario 传路由偏好
    if isinstance(payload.get("metadata"), dict):
        for key in ("strategy", "scenario"):
            if key not in payload and payload["metadata"].get(key):
                payload[key] = payload["metadata"][key]

    strategy = str(payload.pop("strategy", "smart"))
    scenario = str(payload.pop("scenario", "balanced"))
    # 幂等占位放在全部前置校验之后、真正调用上游之前，保证并发同 key
    # 只有一个请求能进入上游；后续失败由 handle/handle_stream 释放。
    if idem_store_key:
        claimed = await kv_store.set_nx(
            idem_store_key,
            json.dumps(_IDEM_PROCESSING),
            _IDEM_LOCK_TTL,
        )
        if not claimed:
            try:
                cached_idem = await kv_store.get(idem_store_key)
                if not cached_idem and idem_legacy_key:
                    cached_idem = await kv_store.get(idem_legacy_key)
                cached_value = json.loads(cached_idem) if cached_idem else None
            except (TypeError, ValueError):
                cached_value = None
            if _idem_is_processing(cached_value):
                raise GatewayError(
                    "相同 Idempotency-Key 的请求正在处理中，请稍后重试",
                    409,
                    "idempotency_in_progress",
                )
            if cached_value is not None:
                raise _IdempotentHit(cached_value)
            raise GatewayError(
                "相同 Idempotency-Key 的请求正在处理中，请稍后重试",
                409,
                "idempotency_in_progress",
            )
        request.state.idem_claimed_key = idem_store_key
    return Prepared(
        tenant, app, payload, request_id, session_id, strategy, scenario,
        mask_map=mask_map, chain=chain, agent=_agent_ctx,
        protocol=interface if interface in _PROTOCOL_INTERFACES else "",
        idem_key=idem_store_key,
        db_bind=db.get_bind(),
        sensitive_input=sensitive_input or bool(mask_map),
    )


async def _event_summary(chain: Optional[AuditChain], out_event: Optional[DecisionEvent]) -> Optional[str]:
    """生成审计用决策事件摘要（含输入与输出阶段，不含原始敏感内容）。"""
    if chain is None:
        return None
    try:
        records = await chain.records()
    except Exception:
        return None
    return json.dumps(
        {"chain_links": len(records),
         "output": out_event.to_dict() if out_event else None},
        ensure_ascii=False,
    )


async def _record_stream_usage(
    request: Request,
    prepared: Prepared,
    channel: Any,
    latency: float,
    tokens_in: int,
    tokens_out: int,
    cost: float,
    ttft_ms: Optional[float],
    protocol: str = "",
) -> None:
    """流式计费落库：使用独立会话，避免响应阶段原请求会话已关闭。

    FastAPI 对 StreamingResponse 的依赖清理时机在不同版本间存在差异，
    这里不依赖请求会话是否仍打开：直接复用同一 engine 新建短会话。
    """
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy import update as _sa_update

    from gateway.models import AgentRegistry, Tenant

    bind = getattr(prepared, "db_bind", None)
    if bind is None:
        # 兜底：直接使用全局 SessionLocal（生产/未覆盖依赖时正确）
        from gateway.database import SessionLocal

        session = SessionLocal()
    else:
        session = sessionmaker(bind=bind, expire_on_commit=False)()

    try:
        tenant = session.get(Tenant, prepared.tenant.id)
        if tenant is not None:
            # 原子增量更新，避免多协程/多副本读改写丢失配额计数
            session.execute(
                _sa_update(Tenant)
                .where(Tenant.id == prepared.tenant.id)
                .values(quota_used=Tenant.quota_used + tokens_in + tokens_out)
            )
        if getattr(prepared, "agent", None) is not None:
            agent = session.get(AgentRegistry, prepared.agent.id)
            if agent is not None:
                agent.budget_used = round((agent.budget_used or 0) + cost, 6)
                agent.today_calls = (agent.today_calls or 0) + 1
        session.commit()
        metrics.record(
            channel.provider, True, latency, tokens_in, tokens_out, cost,
            ttft_ms=ttft_ms,
        )
        record_audit(
            session,
            request_id=prepared.request_id,
            tenant_id=prepared.tenant.id,
            app_id=prepared.app.id if prepared.app else None,
            channel_id=channel.id,
            provider=channel.provider,
            model=channel.model,
            path=request.url.path,
            method=request.method,
            client_ip=request.client.host if request.client else None,
            status_code=200,
            latency_ms=round(latency, 2),
            ttft_ms=round(ttft_ms, 2) if ttft_ms is not None else None,
            tokens_input=tokens_in,
            tokens_output=tokens_out,
            cost=cost,
            decision="allow",
        )
    finally:
        session.close()

    if prepared.session_id:
        await charge_budget(prepared.session_id, cost, prepared.tenant.id)
    if settings.otel_genai_enabled:
        observability.record_chat_span(
            provider=channel.provider,
            model=channel.model,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency,
            finish_reason="stream",
            agent_id=getattr(getattr(prepared, "agent", None), "agent_id", "") or "",
            protocol=protocol or prepared.protocol or "chat",
        )
    observability.set_request_meta(
        request,
        request_id=prepared.request_id,
        provider=channel.provider,
        model=channel.model,
        cost=cost,
        protocol=protocol or prepared.protocol or "chat",
    )


async def _record_usage(
    db: Session,
    request: Request,
    prepared: Prepared,
    channel: Any,
    latency: float,
    tokens_in: int,
    tokens_out: int,
    cost: float,
    extra: Optional[dict] = None,
    ttft_ms: Optional[float] = None,
    protocol: str = "",
) -> None:
    from sqlalchemy import update as _sa_update

    from gateway.models import Tenant

    delta = int(tokens_in or 0) + int(tokens_out or 0)
    if delta:
        stmt = (
            _sa_update(Tenant)
            .where(Tenant.id == prepared.tenant.id)
            .values(quota_used=Tenant.quota_used + delta)
            .execution_options(synchronize_session=False)
        )
        db.execute(stmt)
        prepared.tenant.quota_used = int(prepared.tenant.quota_used or 0) + delta
    if getattr(prepared, "agent", None) is not None:
        prepared.agent.budget_used = round((prepared.agent.budget_used or 0) + cost, 6)
        prepared.agent.today_calls = (prepared.agent.today_calls or 0) + 1
    db.commit()
    metrics.record(
        channel.provider, True, latency, tokens_in, tokens_out, cost,
        ttft_ms=ttft_ms,
    )
    record_audit(
        db,
        request_id=prepared.request_id,
        tenant_id=prepared.tenant.id,
        app_id=prepared.app.id if prepared.app else None,
        channel_id=channel.id,
        provider=channel.provider,
        model=channel.model,
        path=request.url.path,
        method=request.method,
        client_ip=request.client.host if request.client else None,
        status_code=200,
        latency_ms=round(latency, 2),
        ttft_ms=round(ttft_ms, 2) if ttft_ms is not None else None,
        tokens_input=tokens_in,
        tokens_output=tokens_out,
        cost=cost,
        **(extra or {}),
    )
    if prepared.session_id:
        await charge_budget(prepared.session_id, cost, prepared.tenant.id)

    # 可观测性：响应头 + OTel GenAI span
    remaining = max(0, int(prepared.tenant.quota_limit or 0) - int(prepared.tenant.quota_used or 0))
    observability.set_request_meta(
        request,
        request_id=prepared.request_id,
        provider=channel.provider,
        model=channel.model,
        quota_remaining=remaining,
        cost=cost,
        protocol=protocol or prepared.protocol or "chat",
    )
    if settings.otel_genai_enabled:
        observability.record_chat_span(
            provider=channel.provider,
            model=channel.model,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            latency_ms=latency,
            finish_reason="stream" if ttft_ms is not None else "stop",
            agent_id=getattr(getattr(prepared, "agent", None), "agent_id", "") or "",
            protocol=protocol or prepared.protocol or "chat",
        )


async def _load_response_state(tenant_id: str, response_id: str) -> Optional[dict]:
    raw = await kv_store.get(f"resp_state:{tenant_id}:{response_id}")
    if not raw:
        return None
    try:
        state = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return state if isinstance(state, dict) else None


async def _save_response_state(
    tenant_id: str,
    response_id: str,
    messages: list[dict],
    model: str = "",
) -> None:
    if not response_id:
        return
    keep = int(settings.response_state_max_messages or 40)
    state = {
        "messages": messages[-keep:],
        "model": model,
        "created": int(time.time()),
    }
    await kv_store.set(
        f"resp_state:{tenant_id}:{response_id}",
        json.dumps(state, ensure_ascii=False),
        int(settings.response_state_ttl or 3600),
    )


def _assistant_message_from_chat(data: dict) -> dict:
    """从上游 Chat 响应提取可作为下一轮历史的 assistant 消息。"""
    choices = data.get("choices") or []
    if not choices:
        return {"role": "assistant", "content": ""}
    message = (choices[0] or {}).get("message") or {}
    out: dict = {"role": "assistant", "content": message.get("content")}
    if message.get("tool_calls"):
        out["tool_calls"] = message["tool_calls"]
    return out


def _translate_to_chat(protocol: str, payload: dict) -> dict:
    if protocol == "messages":
        from gateway.protocols import messages_to_chat

        return messages_to_chat(payload)
    if protocol == "responses":
        from gateway.protocols import response_to_chat

        return response_to_chat(payload)
    return payload


def _translate_from_chat(protocol: str, data: dict, origin: dict) -> dict:
    if protocol == "messages":
        from gateway.protocols import chat_to_messages

        return chat_to_messages(data, origin)
    if protocol == "responses":
        from gateway.protocols import chat_to_response

        return chat_to_response(data, origin)
    return data


async def _handle_impl(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    interface: str,
) -> dict:
    try:
        prepared = await _prepare(request, db, raw_body, payload, interface, request.url.path)
    except _IdempotentHit as hit:
        observability.set_request_meta(request, request_id=uuid.uuid4().hex, cache="idempotent")
        return hit.data

    request_id = prepared.request_id
    tenant = prepared.tenant
    app = prepared.app
    payload = prepared.payload
    origin_payload = payload
    protocol = prepared.protocol

    # 协议兼容：先翻译成内部 Chat 载荷，后续治理链路完全复用
    if protocol:
        observability.set_request_meta(request, protocol=protocol)
        payload = _translate_to_chat(protocol, payload)
        for key in ("data_level", "agent_id"):
            if origin_payload.get(key) and key not in payload:
                payload[key] = origin_payload[key]
        # previous_response_id：把历史消息拼到当前对话之前
        if protocol == "responses" and origin_payload.get("previous_response_id"):
            state = await _load_response_state(
                tenant.id, str(origin_payload["previous_response_id"])
            )
            if state is None:
                raise GatewayError(
                    "previous_response_id 不存在或已过期", 404,
                    "previous_response_not_found",
                )
            payload["messages"] = list(state.get("messages") or []) + list(
                payload.get("messages") or []
            )
        interface = "chat"
        observability.set_request_meta(request, protocol=protocol)

    # 6.9 涉密控制：解析数据密级（未开启则为 None，后续判定全部跳过）
    from gateway import classified as _cls

    classified_on = _cls.is_enabled(db)
    data_level = _cls.declared_level(request, payload, db) if classified_on else None
    if classified_on:
        _cls.strip_payload_level(payload)
        # 智能体授权密级：复用认证层结果；自报 X-Agent-Id 必须附带匹配凭证。
        _agent = _cls.resolve_agent(
            db, request.headers, payload,
            authenticated_agent=prepared.agent, tenant_id=tenant.id,
        )
        if _agent is not None:
            _ok_agent, _why_agent = _cls.check_agent(_agent, data_level)
            if not _ok_agent:
                record_audit(
                    db, request_id=request_id, tenant_id=tenant.id,
                    app_id=app.id if app else None, path=request.url.path,
                    method=request.method,
                    client_ip=request.client.host if request.client else None,
                    status_code=403, decision="deny",
                    error_message=f"agent_clearance_denied: {_why_agent}",
                )
                raise GatewayError(f"涉密管控拒绝：{_why_agent}", 403, "agent_clearance_denied")
            payload.pop("agent_id", None)

    # 7. 智能缓存（高密级数据不读不写缓存，避免密级串道）
    cache_key = None
    cache_scope = _cache_scope(tenant, app, prepared.agent, interface, payload)
    cache_ns = cache_scope
    if classified_on:
        cache_ns = f"{cache_scope}:{_cls.cache_epoch(db)}:{data_level}"
    # 租户/Agent/敏感输入隔离：敏感数据、脱敏请求、写/工具类请求不进入缓存
    cache_ok = (
        (not classified_on or _cls.cache_allowed(data_level))
        and not prepared.sensitive_input
        and not prepared.mask_map
    )
    if cache_ok and response_cache.is_cacheable(payload):
        cache_key = response_cache.key_for(payload, scope=cache_ns)
        if protocol:
            cache_key = f"proto:{protocol}:{cache_key}"
        cached = await response_cache.get(cache_key)
        if cached is not None:
            metrics.record(None, True, 0.0, cache_hit=True)
            record_audit(
                db,
                request_id=request_id,
                tenant_id=tenant.id,
                app_id=app.id if app else None,
                path=request.url.path,
                method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=200,
                is_cache_hit=True,
            )
            observability.set_request_meta(request, 
                request_id=request_id, cache="hit",
                protocol=protocol or "chat",
            )
            result = _translate_from_chat(protocol, cached, origin_payload) if protocol else cached
            await _idem_finish(request, prepared, result)
            return result

    # 7.1 语义缓存（语义相似重复请求，零上游调用；协议端点不走语义缓存，
    #     避免把 Chat 形状的缓存直接返回给 Anthropic/Responses 客户端）
    if cache_ok and not protocol and is_semantic_cacheable(payload) and interface == "chat":
        sema_hit, sema_entry = await semantic_cache.search(payload, namespace=cache_ns)
        if sema_hit:
            src_channel = db.get(ModelChannel, sema_entry.get("channel_id", ""))
            if src_channel is not None:
                await semantic_cache.record(src_channel.id, True)
                src_channel.cache_hit_rate = await semantic_cache.hit_rate(src_channel.id)
                db.commit()
            metrics.record(None, True, 0.0, cache_hit=True)
            record_audit(
                db,
                request_id=request_id,
                tenant_id=tenant.id,
                app_id=app.id if app else None,
                path=request.url.path,
                method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=200,
                is_cache_hit=True,
            )
            result = sema_entry["data"]
            await _idem_finish(request, prepared, result)
            return result

    # 8. 候选通道（按能力匹配 + 模型/别名解析）
    requested_model = payload.get("model")
    channels = (
        db.query(ModelChannel)
        .filter(
            ModelChannel.enabled.is_(True),
            ModelChannel.capabilities.contains(interface),
            ModelChannel.is_demo.is_(False),
        )
        .all()
    )
    channels = [c for c in channels if _channel_routable(c)]
    channels, model_fallback = _channels_for_model(channels, requested_model)
    if model_fallback:
        observability.set_request_meta(request, fallback="true")

    # 8.1 涉密准入：禁外联 + 通道可承载密级
    if classified_on:
        channels, blocked = _cls.filter_channels(
            channels, data_level, settings.classified_block_external
        )
        if not channels:
            why = "；".join(f"{b['channel']}：{b['reason']}" for b in blocked[:4]) or "无满足密级的通道"
            record_audit(
                db,
                request_id=request_id,
                tenant_id=tenant.id,
                app_id=app.id if app else None,
                path=request.url.path,
                method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=403,
                decision="deny",
                error_message=f"classified_denied: level={data_level}; {why}",
            )
            raise GatewayError(
                f"涉密管控拒绝：本次数据密级为{_cls.label(data_level)}，"
                f"没有可用通道（{why}）",
                403,
                "classification_denied",
            )

    if not channels:
        raise GatewayError("没有可用的模型通道", 503, "no_channel")

    # 8.2 请求级成本护栏：max_cost 只保留预估成本可承受的通道
    channels, max_cost_guard, cost_estimates = _apply_cost_guard(
        payload, request.headers, channels
    )
    if cost_estimates:
        observability.set_request_meta(
            request, estimated_cost=min(cost_estimates.values())
        )

    strategy = prepared.strategy
    scenario = prepared.scenario

    # 9. 逐通道调用，失败则降级切换（auto 模式含级联升配）
    tried: set[str] = set()
    last_error: Exception | None = None
    cascaded: bool = False
    task = None
    while True:
        candidates = [
            c for c in channels if c.id not in tried and circuit_breaker.allow(c.id)
        ]
        if not candidates:
            break

        if strategy == "auto" and settings.routing_auto_enabled:
            if task is None:
                task = classify_task(payload)
            if cascaded and settings.cascade_enabled:
                # 级联升配：轻量模型失败/解析失败后升级旗舰模型
                channel = max(candidates, key=lambda c: c.precision_score)
            else:
                channel = select_for_task(candidates, task)
        else:
            channel = scheduler.select(
                candidates, strategy, scenario, key=requested_model or "default"
            )
        if channel is None:
            break
        tried.add(channel.id)
        try:
            _est_cost, _, _ = _estimate_channel_cost(payload, channel)
            observability.set_request_meta(request, estimated_cost=_est_cost)
        except Exception:  # noqa: BLE001
            pass
        adapter = get_adapter(channel)
        timeout = dynamic_timeout(channel)

        start = time.perf_counter()
        try:
            if interface == "chat":
                data = await retry_async(
                    lambda adapter=adapter, timeout=timeout: adapter.chat(payload, timeout),
                    settings.max_retries,
                )
            elif interface == "embeddings":
                data = await retry_async(
                    lambda adapter=adapter, timeout=timeout: adapter.embeddings(payload, timeout),
                    settings.max_retries,
                )
            else:
                data = await retry_async(
                    lambda adapter=adapter, timeout=timeout: adapter.image(payload, timeout),
                    settings.max_retries,
                )
            latency = (time.perf_counter() - start) * 1000

            # 级联升配触发条件：轻量模型结构化解析失败
            if (
                strategy == "auto"
                and task == "simple"
                and not cascaded
                and parse_failed(data)
                and settings.cascade_enabled
            ):
                cascaded = True
                continue  # 升配重试

            circuit_breaker.record_success(channel.id)
            update_observations(channel, True, latency)
            record_latency(channel.id, latency)
            tokens_in, tokens_out, _ = BaseAdapter.extract_usage(data)
            cost = calc_cost(channel, tokens_in, tokens_out)

            # 输出侧 Output Policy：占位符还原 + 二次脱敏 + 间接注入扫描 + Schema 校验
            out_event: Optional[DecisionEvent] = None
            out_chain_hash: Optional[str] = None
            if settings.security_output_policy_enabled:
                data, out_event = _apply_output_policy(data, prepared.mask_map, payload)
                if out_event is not None and prepared.chain is not None:
                    rec = await prepared.chain.append(out_event)
                    out_chain_hash = rec.link_hash

            await _record_usage(
                db, request, prepared, channel, latency, tokens_in, tokens_out, cost,
                extra={"decision": "allow",
                       "decision_event": await _event_summary(prepared.chain, out_event),
                       "chain_hash": out_chain_hash},
                protocol=protocol,
            )

            # 协议出口：把内部 Chat 响应翻译回客户端协议
            final = _translate_from_chat(protocol, data, origin_payload) if protocol else data

            if cache_key:
                await response_cache.set(cache_key, data)
            if cache_ok and not protocol and is_semantic_cacheable(payload) and interface == "chat":
                await semantic_cache.store(payload, data, channel_id=channel.id, namespace=cache_ns)
            # Responses API 服务端会话状态：保存「历史 + 本轮 assistant」
            if (
                protocol == "responses"
                and origin_payload.get("store", True) is not False
                and isinstance(final, dict)
            ):
                history = list(payload.get("messages") or []) + [
                    _assistant_message_from_chat(data)
                ]
                await _save_response_state(
                    tenant.id, str(final.get("id") or ""), history,
                    model=str(final.get("model") or ""),
                )
            await semantic_cache.record(channel.id, False)
            channel.cache_hit_rate = await semantic_cache.hit_rate(channel.id)
            db.commit()
            if cascaded and not protocol:
                final = dict(final)
                final["cascaded"] = True
            await _idem_finish(request, prepared, final)
            observability.set_request_meta(request, request_id=request_id, cache="miss")
            return final

        except AdapterError as exc:
            latency = (time.perf_counter() - start) * 1000
            circuit_breaker.record_failure(channel.id)
            update_observations(channel, False, latency)
            record_latency(channel.id, latency)
            db.commit()
            metrics.record(channel.provider, False, latency)
            record_audit(
                db,
                request_id=request_id,
                tenant_id=tenant.id,
                app_id=app.id if app else None,
                channel_id=channel.id,
                provider=channel.provider,
                model=channel.model,
                path=request.url.path,
                method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=exc.status_code,
                latency_ms=round(latency, 2),
                error_message=str(exc),
            )
            last_error = exc
            # 级联升配：简单任务轻量通道失败 -> 升级旗舰模型重试
            if (
                strategy == "auto"
                and task == "simple"
                and not cascaded
                and settings.cascade_enabled
            ):
                cascaded = True
                continue
            continue

    # 10. 三级降级最后一级：返回缓存结果
    if cache_key:
        stale = await response_cache.get(cache_key)
        if stale is not None:
            stale = dict(stale)
            stale["degraded"] = True
            result = _translate_from_chat(protocol, stale, origin_payload) if protocol else stale
            await _idem_finish(request, prepared, result)
            return result

    raise GatewayError(
        f"所有模型通道均不可用：{last_error}", 503, "all_channels_failed"
    )


async def handle(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    interface: str,
) -> dict:
    """非流入口：异常时释放幂等占位，避免失败请求把同 key 锁到 TTL。"""
    try:
        return await _handle_impl(request, db, raw_body, payload, interface)
    except Exception:
        await _idem_abort(request)
        raise


# ----------------------------------------------------------------------
# SSE 流式链路
# ----------------------------------------------------------------------
@dataclass
class StreamResult:
    """流式响应：迭代器 + 在发送响应头之前就能确定的元数据。"""

    iterator: AsyncIterator[str]
    headers: dict = field(default_factory=dict)
    status_code: int = 200


def _usage_estimate(chat_payload: dict, text: str, tool_args: str = "") -> tuple[int, int]:
    tokens_in = estimate_tokens(messages_text(chat_payload.get("messages") or []))
    tokens_out = estimate_tokens((text or "") + (tool_args or ""))
    return tokens_in, tokens_out


def _release_stream_tx(db: Session) -> None:
    """在流式响应开始前释放请求事务，并保留已加载对象。

    新版 FastAPI 会把依赖会话保持到流结束；AuditChain.flush() 留下的写事务
    会与流结束后的独立计费会话争抢 SQLite 写锁。这里提交事务以释放锁，
    同时关闭提交后过期，保证流生成器在依赖会话关闭后仍能读取 prepared 字段。
    """
    try:
        db.expire_on_commit = False
        db.commit()
    except Exception:  # noqa: BLE001
        logger.warning("failed to release streaming request transaction", exc_info=True)
        db.rollback()


class _StreamOutputMasker:
    """流式输出策略：占位符还原 + PII/密钥二次脱敏，保留 64 字符尾部防止模式跨 chunk 截断。"""

    def __init__(self, mask_map: dict, enabled: bool) -> None:
        self.enabled = bool(enabled)
        self.mask_map = mask_map or {}
        self.carry = ""
        self.tail = 64

    def _mask(self, text: str) -> str:
        from gateway.security.output_policy import mask_sensitive, restore_placeholders

        return mask_sensitive(restore_placeholders(text, self.mask_map))

    def feed(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        pending = self.carry + text
        if len(pending) <= self.tail:
            self.carry = pending
            return ""
        cut = len(pending) - self.tail
        out = self._mask(pending[:cut])
        self.carry = pending[cut:]
        return out

    def flush(self) -> str:
        if not self.enabled:
            return ""
        out = self._mask(self.carry)
        self.carry = ""
        return out


async def _replay_stream_events(protocol: str, hit_data: dict, origin: dict):
    """把非流式幂等缓存结果翻译成协议合法的 SSE 事件流（不再只发一个裸 data 帧）。"""
    data = hit_data if isinstance(hit_data, dict) else {}
    text = ""
    if protocol == "messages":
        blocks = data.get("content") or []
        if isinstance(blocks, list):
            text = "".join(
                str(b.get("text") or "") for b in blocks
                if isinstance(b, dict) and b.get("type") == "text"
            )
    else:
        text = str(data.get("output_text") or "")
        if not text:
            for item in data.get("output") or []:
                if not isinstance(item, dict):
                    continue
                for part in item.get("content") or []:
                    if isinstance(part, dict) and part.get("type") in ("output_text", "text"):
                        text += str(part.get("text") or "")
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    in_tok = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
    out_tok = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
    chunk = {
        "id": data.get("id") or "chatcmpl-replay",
        "object": "chat.completion.chunk",
        "model": data.get("model") or "",
        "choices": [{
            "index": 0,
            "delta": {"role": "assistant", "content": text},
            "finish_reason": "stop" if text else None,
        }],
        "usage": {"prompt_tokens": in_tok, "completion_tokens": out_tok},
    }
    if protocol == "messages":
        from gateway.protocols import MessagesStreamTranslator

        translator = MessagesStreamTranslator(origin, input_tokens=in_tok)
    else:
        from gateway.protocols import ResponsesStreamTranslator

        translator = ResponsesStreamTranslator(origin, input_tokens=in_tok)
    for ev in translator.start():
        yield ev
    for ev in translator.feed(chunk):
        yield ev
    if not text:
        # 空内容时补充一个空文本块，保证事件序列完整
        for ev in translator.feed({
            "choices": [{"index": 0, "delta": {"content": ""}, "finish_reason": "stop"}],
            "usage": chunk["usage"],
        }):
            yield ev
    for ev in translator.finish():
        yield ev


async def _handle_stream_impl(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    interface: str = "chat",
) -> StreamResult:
    """SSE 流式链路：前置治理在返回响应头之前完成。

    与旧实现的区别（市场兼容性关键）：
    - 认证/限流/策略/配额/模型解析失败会返回真实 HTTP 4xx，而不是 200 + 错误帧；
    - 首 token 前上游失败自动切换下一通道；
    - 解析 usage 并计入租户配额、会话预算、审计与指标；
    - 正确使用 SSE 双换行分帧；支持 Messages/Responses 事件族翻译。
    """
    try:
        prepared = await _prepare(
            request, db, raw_body, payload, interface, request.url.path, stream=True
        )
    except _IdempotentHit as hit:
        _release_stream_tx(db)
        protocol = interface if interface in _PROTOCOL_INTERFACES else ""
        # 异常变量在 except 结束时被清除；先取出 payload，供稍后执行的生成器使用。
        hit_data = hit.data

        origin_for_replay = dict(payload or {})

        async def _cached() -> AsyncIterator[str]:
            if isinstance(hit_data, dict) and isinstance(hit_data.get("__idem_sse__"), list):
                for event in hit_data["__idem_sse__"]:
                    yield str(event)
                return
            if protocol in ("messages", "responses"):
                try:
                    async for ev in _replay_stream_events(protocol, hit_data, origin_for_replay):
                        yield ev
                    return
                except Exception:  # noqa: BLE001 - 回退到单帧，至少不中断响应
                    pass
            yield sse_data(hit_data)
            yield "data: [DONE]\n\n"

        return StreamResult(_cached(), {})

    origin_payload = payload
    protocol = prepared.protocol
    if protocol:
        payload = _translate_to_chat(protocol, payload)
        for key in ("data_level", "agent_id"):
            if origin_payload.get(key) and key not in payload:
                payload[key] = origin_payload[key]
        if protocol == "responses" and origin_payload.get("previous_response_id"):
            state = await _load_response_state(
                prepared.tenant.id, str(origin_payload["previous_response_id"])
            )
            if state is None:
                raise GatewayError(
                    "previous_response_id 不存在或已过期", 404,
                    "previous_response_not_found",
                )
            payload["messages"] = list(state.get("messages") or []) + list(
                payload.get("messages") or []
            )

    chat_payload = payload

    # 6.9 涉密控制（流式与非流式共用同一门禁，避免 stream:true 绕过）
    from gateway import classified as _cls_stream

    classified_on = _cls_stream.is_enabled(db)
    if classified_on:
        data_level = _cls_stream.declared_level(request, chat_payload, db)
        _cls_stream.strip_payload_level(chat_payload)
        _agent_stream = _cls_stream.resolve_agent(
            db, request.headers, chat_payload,
            authenticated_agent=prepared.agent, tenant_id=prepared.tenant.id,
        )
        if _agent_stream is not None:
            _ok_agent_stream, _why_agent_stream = _cls_stream.check_agent(
                _agent_stream, data_level
            )
            if not _ok_agent_stream:
                record_audit(
                    db, request_id=prepared.request_id, tenant_id=prepared.tenant.id,
                    app_id=prepared.app.id if prepared.app else None,
                    path=request.url.path, method=request.method,
                    client_ip=request.client.host if request.client else None,
                    status_code=403, decision="deny",
                    error_message=f"agent_clearance_denied: {_why_agent_stream}",
                )
                raise GatewayError(
                    f"涉密管控拒绝：{_why_agent_stream}", 403, "agent_clearance_denied"
                )
            chat_payload.pop("agent_id", None)

    requested_model = chat_payload.get("model")
    channels = (
        db.query(ModelChannel)
        .filter(
            ModelChannel.enabled.is_(True),
            ModelChannel.capabilities.contains("chat"),
            ModelChannel.is_demo.is_(False),
        )
        .all()
    )
    channels = [c for c in channels if _channel_routable(c)]
    if classified_on:
        channels, blocked = _cls_stream.filter_channels(
            channels, data_level, settings.classified_block_external
        )
        if not channels:
            why = "；".join(f"{b['channel']}：{b['reason']}" for b in blocked[:4]) or "无满足密级的通道"
            record_audit(
                db, request_id=prepared.request_id, tenant_id=prepared.tenant.id,
                app_id=prepared.app.id if prepared.app else None,
                path=request.url.path, method=request.method,
                client_ip=request.client.host if request.client else None,
                status_code=403, decision="deny",
                error_message=f"classified_denied: level={data_level}; {why}",
            )
            raise GatewayError(
                f"涉密管控拒绝：本次数据密级为{_cls_stream.label(data_level)}，"
                f"没有可用通道（{why}）",
                403,
                "classification_denied",
            )
    channels, model_fallback = _channels_for_model(channels, requested_model)
    if model_fallback:
        observability.set_request_meta(request, fallback="true")
    if not channels:
        raise GatewayError("没有可用的模型通道", 503, "no_channel")

    channels, _max_cost_guard, _cost_estimates = _apply_cost_guard(
        chat_payload, request.headers, channels
    )

    candidates = [c for c in channels if circuit_breaker.allow(c.id)]
    if not candidates:
        raise GatewayError("所有模型通道均已熔断", 503, "all_channels_open")

    strategy = prepared.strategy
    if strategy == "auto":
        strategy = "smart"
    primary = scheduler.select(
        candidates, strategy, prepared.scenario, key=requested_model or "default"
    )
    if primary is None:
        raise GatewayError("调度无可用通道", 503, "no_channel")
    ordered = [primary] + [c for c in candidates if c.id != primary.id]

    trace = observability.current_trace()
    remaining = max(
        0, int(prepared.tenant.quota_limit or 0) - int(prepared.tenant.quota_used or 0)
    )
    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "X-Request-Id": prepared.request_id,
        "X-Gateway-Provider": primary.provider,
        "X-Gateway-Model": primary.model,
        "X-Gateway-Cache": "bypass",
        "X-Gateway-Protocol": protocol or "chat",
        "X-Gateway-Quota-Remaining": str(remaining),
        "traceparent": trace.get("traceparent", ""),
    }
    try:
        _primary_est, _, _ = _estimate_channel_cost(chat_payload, primary)
        headers["X-Gateway-Estimated-Cost"] = f"{_primary_est:.6f}"
    except Exception:  # noqa: BLE001
        pass

    async def _run() -> AsyncIterator[str]:
        start = time.perf_counter()
        ttft_ms: Optional[float] = None
        usage_in: Optional[int] = None
        usage_out: Optional[int] = None
        text_parts: list[str] = []
        tool_parts: dict[int, dict] = {}
        out_masker = _StreamOutputMasker(
            prepared.mask_map, settings.security_output_policy_enabled
        )
        channel = None
        opened = None

        # 首 token 前允许换通道：解决“选了坏通道就直接 200 空流”的问题
        for candidate in ordered:
            adapter = get_adapter(candidate)
            timeout = dynamic_timeout(candidate)
            body = chat_payload
            if settings.stream_include_usage:
                body = dict(chat_payload)
                options = dict(body.get("stream_options") or {})
                options.setdefault("include_usage", True)
                body["stream_options"] = options
            try:
                gen = adapter.chat_stream(body, timeout)
                first_item = await anext(gen)
                if first_item.get("event") == "error":
                    raise AdapterError(
                        str(first_item.get("data")),
                        int(first_item.get("status_code", 502)),
                    )
                channel = candidate
                opened = (gen, first_item, timeout)
                break
            except StopAsyncIteration:
                channel = candidate
                opened = (gen, None, timeout)
                break
            except AdapterError as exc:
                latency = (time.perf_counter() - start) * 1000
                circuit_breaker.record_failure(candidate.id)
                update_observations(candidate, False, latency)
                record_latency(candidate.id, latency)
                metrics.record(candidate.provider, False, latency)
                try:
                    db.commit()
                    record_audit(
                        db,
                        request_id=prepared.request_id,
                        tenant_id=prepared.tenant.id,
                        app_id=prepared.app.id if prepared.app else None,
                        channel_id=candidate.id,
                        provider=candidate.provider,
                        model=candidate.model,
                        path=request.url.path,
                        method=request.method,
                        client_ip=request.client.host if request.client else None,
                        status_code=exc.status_code,
                        latency_ms=round(latency, 2),
                        error_message=str(exc),
                    )
                except Exception:  # noqa: BLE001
                    pass
                if not settings.stream_fallback_enabled:
                    break
                continue
            except Exception as exc:  # noqa: BLE001
                circuit_breaker.record_failure(candidate.id)
                if not settings.stream_fallback_enabled:
                    yield _default_protocol_error(protocol, str(exc))
                    return
                continue

        if opened is None or channel is None:
            yield _default_protocol_error(
                protocol, "所有模型通道均不可用", "all_channels_failed"
            )
            return

        gen, first_item, timeout = opened
        translator = None
        if protocol == "messages":
            from gateway.protocols import MessagesStreamTranslator

            translator = MessagesStreamTranslator(
                origin_payload,
                input_tokens=estimate_tokens(
                    messages_text(chat_payload.get("messages") or [])
                ),
            )
        elif protocol == "responses":
            from gateway.protocols import ResponsesStreamTranslator

            translator = ResponsesStreamTranslator(
                origin_payload,
                input_tokens=estimate_tokens(
                    messages_text(chat_payload.get("messages") or [])
                ),
            )

        try:
            if translator is not None:
                for event in translator.start():
                    yield event

            async def _items():
                if first_item is not None:
                    yield first_item
                async for item in gen:
                    yield item

            async for item in _items():
                event = item.get("event")
                if event == "chunk":
                    if ttft_ms is None:
                        ttft_ms = item.get("ttft_ms")
                    raw = item.get("data")
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", "replace")
                    chunk = parse_sse_line(str(raw or ""))
                    if not chunk:
                        continue
                    usage = chunk.get("usage") or {}
                    if isinstance(usage, dict):
                        if usage.get("prompt_tokens") is not None:
                            usage_in = int(usage.get("prompt_tokens") or 0)
                        if usage.get("completion_tokens") is not None:
                            usage_out = int(usage.get("completion_tokens") or 0)
                    choices = chunk.get("choices") or []
                    if choices:
                        choice = choices[0] or {}
                        delta = choice.get("delta") or {}
                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            if out_masker.enabled:
                                masked_chunk = out_masker.feed(content)
                                delta["content"] = masked_chunk
                                if masked_chunk:
                                    text_parts.append(masked_chunk)
                            else:
                                text_parts.append(content)
                        for tool_call in delta.get("tool_calls") or []:
                            idx = int(tool_call.get("index", 0) or 0)
                            state = tool_parts.setdefault(
                                idx, {"id": "", "name": "", "arguments": ""}
                            )
                            if tool_call.get("id"):
                                state["id"] = str(tool_call["id"])
                            fn = tool_call.get("function") or {}
                            if fn.get("name"):
                                state["name"] = str(fn["name"])
                            if fn.get("arguments"):
                                raw_args = str(fn["arguments"])
                                if out_masker.enabled:
                                    from gateway.security.output_policy import (
                                        mask_sensitive,
                                        restore_placeholders,
                                    )

                                    raw_args = mask_sensitive(
                                        restore_placeholders(raw_args, prepared.mask_map)
                                    )
                                    fn["arguments"] = raw_args
                                state["arguments"] += raw_args
                    if translator is not None:
                        for out_event in translator.feed(chunk):
                            yield out_event
                    else:
                        # Chat 端点：归一化 SSE 帧（双换行），并保留上游 chunk
                        yield sse_data(chunk)
                elif event == "done":
                    if ttft_ms is None:
                        ttft_ms = item.get("ttft_ms")
                    break
                elif event == "error":
                    raise AdapterError(
                        str(item.get("data")),
                        int(item.get("status_code", 502)),
                    )

            if out_masker.enabled:
                tail = out_masker.flush()
                if tail:
                    text_parts.append(tail)
                    tail_chunk = {
                        "id": "chatcmpl-stream-tail",
                        "object": "chat.completion.chunk",
                        "choices": [{
                            "index": 0,
                            "delta": {"content": tail},
                            "finish_reason": None,
                        }],
                    }
                    if translator is not None:
                        for out_event in translator.feed(tail_chunk):
                            yield out_event
                    else:
                        yield sse_data(tail_chunk)

            if translator is not None:
                for out_event in translator.finish():
                    yield out_event
            else:
                yield "data: [DONE]\n\n"

            # 输出侧间接注入扫描：记录到决策链（不阻断已发送的流）
            if settings.security_output_policy_enabled and prepared.chain is not None:
                try:
                    from gateway.security.output_policy import scan_output_injection
                    from gateway.security.policy_engine import DecisionEvent

                    _out_hits = scan_output_injection("".join(text_parts))
                    if _out_hits:
                        await prepared.chain.append(DecisionEvent(
                            stage="output", final_action="flag", decisions=_out_hits,
                        ))
                except Exception:  # noqa: BLE001
                    logger.debug("stream output injection scan failed", exc_info=True)

            if ttft_ms is None:
                ttft_ms = (time.perf_counter() - start) * 1000
            latency = (time.perf_counter() - start) * 1000
            if usage_in is None or usage_out is None:
                if translator is not None:
                    est_in, est_out = translator.usage
                    usage_in = est_in if usage_in is None else usage_in
                    usage_out = est_out if usage_out is None else usage_out
                elif settings.stream_usage_estimate:
                    est_in, est_out = _usage_estimate(
                        chat_payload,
                        "".join(text_parts),
                        "".join(s["arguments"] for s in tool_parts.values()),
                    )
                    usage_in = est_in if usage_in is None else usage_in
                    usage_out = est_out if usage_out is None else usage_out
                else:
                    usage_in = usage_in or 0
                    usage_out = usage_out or 0
            cost = calc_cost(channel, int(usage_in or 0), int(usage_out or 0))

            circuit_breaker.record_success(channel.id)
            update_observations(channel, True, latency)
            record_latency(channel.id, latency)
            try:
                await _record_stream_usage(
                    request, prepared, channel, latency,
                    int(usage_in or 0), int(usage_out or 0), cost,
                    ttft_ms=ttft_ms, protocol=protocol,
                )
            except Exception:  # noqa: BLE001 - 计费失败不影响已发送的流
                logger.exception("stream usage accounting failed")

            # Responses 流式会话状态：保存历史，支持下一轮 previous_response_id
            if (
                protocol == "responses"
                and origin_payload.get("store", True) is not False
                and translator is not None
            ):
                assistant: dict = {"role": "assistant", "content": "".join(text_parts) or None}
                calls = []
                for idx in sorted(tool_parts):
                    state = tool_parts[idx]
                    calls.append({
                        "id": state.get("id") or f"call_{idx}",
                        "type": "function",
                        "function": {
                            "name": state["name"],
                            "arguments": state["arguments"] or "{}",
                        },
                    })
                if calls:
                    assistant["tool_calls"] = calls
                history = list(chat_payload.get("messages") or []) + [assistant]
                try:
                    await _save_response_state(
                        prepared.tenant.id,
                        str(getattr(translator, "response_id", "")),
                        history,
                        model=str(getattr(translator, "model", "") or ""),
                    )
                except Exception:  # noqa: BLE001
                    pass

        except AdapterError as exc:
            request.state.idem_stream_failed = True
            circuit_breaker.record_failure(channel.id)
            update_observations(
                channel, False, (time.perf_counter() - start) * 1000
            )
            metrics.record(
                channel.provider, False, (time.perf_counter() - start) * 1000
            )
            yield _default_protocol_error(protocol, str(exc))
        except Exception as exc:  # noqa: BLE001
            request.state.idem_stream_failed = True
            yield _default_protocol_error(protocol, f"流式转发异常：{exc}")

    _release_stream_tx(db)
    return StreamResult(_idem_stream_wrap(request, prepared, _run()), headers)


async def handle_stream(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    interface: str = "chat",
) -> StreamResult:
    """流入口：返回响应前的异常也释放幂等占位；流内异常由包装器释放。"""
    try:
        return await _handle_stream_impl(request, db, raw_body, payload, interface)
    except Exception:
        await _idem_abort(request)
        raise


# ----------------------------------------------------------------------
# MCP 工具调用治理链路
# ----------------------------------------------------------------------
async def _handle_tool_impl(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    auto_confirm: bool = False,
) -> dict:
    """Agent 工具调用：鉴权 -> 注入检测 -> 注册校验 -> 授权判定 -> 指纹
    -> 预算 -> 执行(可信度隔离) -> 审计。

    auto_confirm=True 时要求携带 confirm_token，完成高风险操作的人工确认放行。
    """
    request_id = uuid.uuid4().hex
    headers = request.headers
    path = request.url.path
    client_ip = request.client.host if request.client else None

    # 1. 身份认证
    tenant, app, _agent_ctx = await run_db(db, _authenticate_request, db, headers)
    if _agent_ctx is not None and _agent_ctx.budget_limit and _agent_ctx.budget_used >= _agent_ctx.budget_limit:
        raise GatewayError("智能体预算已耗尽，请联系管理员", 429, "agent_budget_exceeded")

    # 2. 应用权限校验（工具接口需 tools 权限）
    if app is not None and "tools" not in app.permissions.split(","):
        raise GatewayError("应用无权调用工具接口", 403, "permission_denied")

    # 3. 签名校验
    if tenant.signature_required or settings.signature_required:
        await verify_request(
            decrypt_token(tenant.secret or ""),
            request.method,
            path,
            raw_body,
            headers.get("X-Timestamp"),
            headers.get("X-Nonce"),
            headers.get("X-Signature"),
        )

    # 4. 限流（tools 接口级）
    if app is not None:
        user_id = f"app:{app.id}"
    elif _agent_ctx is not None:
        user_id = f"agent:{_agent_ctx.agent_id}"
    else:
        user_id = f"tenant:{tenant.id}"
    allowed, reason = rate_limiter.check(tenant, app, "tools", user_id)
    if not allowed:
        raise GatewayError(reason, 429, "rate_limited")

    # 5. 提示词注入检测（规则库 + 语义分类器；针对工具名、动作与参数文本）
    semantic_flagged = False
    semantic_reason = ""
    if settings.prompt_inject_enabled:
        probe = [
            str(payload.get("tool", "")),
            str(payload.get("action", "")),
            *(str(v) for v in (payload.get("params") or {}).values()),
        ]
        hits = detect_injection(probe)
        if hits and settings.prompt_inject_policy == "block":
            raise GatewayError(
                f"检测到提示词注入：{'、'.join(hits)}", 400, "prompt_injection_detected"
            )
        if settings.semantic_inject_enabled:
            from gateway.governance import semantic_inject as _semantic_inject

            _verdict = _semantic_inject.classify("\n".join(probe))
            if _verdict.is_suspicious:
                semantic_flagged = True
                semantic_reason = _verdict.reason
                if _verdict.should_block and (
                    settings.policy_injection_strict or settings.prompt_inject_policy == "block"
                ):
                    raise GatewayError(
                        f"检测到语义级提示词注入：{_verdict.reason}",
                        400, "prompt_injection_detected",
                    )

    # 6. 工具注册校验（MCP 无状态路由：优先 Mcp-Method/Mcp-Name 头，回退 body.tool）
    from gateway.mcp.stateless import extract_stateless_context
    _sctx = extract_stateless_context(dict(headers), payload)
    tool_name = str(_sctx.tool_name or payload.get("tool", ""))
    action = str(payload.get("action") or (_sctx.method.split("/")[-1] if "/" in _sctx.method else "query") or "query")
    params = payload.get("params") or {}
    task_id = extract_task_id(payload, dict(headers), _sctx)
    if not tool_name:
        raise GatewayError("缺少工具名称", 400, "tool_required")
    tool = await run_db(db, get_registry(db).get, db, tool_name)
    if tool is None:
        await run_db(db, record_audit, 
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=404,
            tool_name=tool_name, tool_action=action, decision="deny",
            error_message="tool not registered",
            task_id=task_id or None,
        )
        raise GatewayError("工具未注册：请到工具页注册，或让 AI 助手帮你创建", 404, "tool_not_registered")

    # 6.005 演示/占位工具默认禁止真实执行（仅显式 ALLOW_DEMO_MODE=true 时放行）
    if bool(getattr(tool, "is_demo", False)) and not bool(
        getattr(settings, "allow_demo_mode", False)
    ):
        await run_db(db, record_audit,
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=403,
            tool_name=tool_name, tool_action=action, decision="deny",
            error_message="demo_tool_disabled",
        )
        raise GatewayError("演示/占位工具已禁用，请接入真实工具", 403, "tool_demo_disabled")

    # 6.0051 运行时行为监控：critical 画像在隔离 TTL 内拒绝再次执行，
    # 不等到执行后才给出“建议降权”。TTL 到期后放行一次探测以验证是否恢复。
    if settings.security_tool_monitor_enabled and tool_monitor.is_quarantined(
        f"{tenant.id}:{tool.name}"
    ):
        await run_db(db, record_audit,
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=403,
            tool_name=tool_name, tool_action=action, decision="deny",
            error_message="tool_monitor_quarantined",
        )
        raise GatewayError(
            "工具运行时行为异常（critical），已被隔离；请人工复核后再重试",
            403,
            "tool_quarantined",
        )

    # 6.01 应用层句柄：续调用必须属于当前租户且工具一致
    incoming_handle_id = str(
        headers.get("Mcp-Handle-Id") or headers.get("X-Mcp-Handle-Id")
        or payload.get("handle_id") or ""
    ).strip()
    handle_entry = None
    if incoming_handle_id:
        from gateway.mcp import handles as _handle_mod

        handle_entry = await _handle_mod.get_handle_async(incoming_handle_id, tenant_id=tenant.id)
        if handle_entry is None:
            raise GatewayError("句柄不存在或已过期", 400, "invalid_handle")
        if handle_entry.tenant_id != tenant.id or handle_entry.tool_name != tool.name:
            raise GatewayError("句柄不属于当前租户或工具", 403, "invalid_handle")
        if handle_entry.status != "active":
            raise GatewayError("句柄已终结，不能继续调用", 400, "handle_inactive")

    # 6.02 Agent 绑定工具白名单：绑定不仅用于展示/推荐，也必须在执行入口强制校验。
    if _agent_ctx is not None:
        try:
            _bound_raw = json.loads(getattr(_agent_ctx, "bound_tools", "") or "[]")
        except Exception:  # noqa: BLE001
            _bound_raw = []
        if isinstance(_bound_raw, list) and _bound_raw:
            _bound = {str(x) for x in _bound_raw}
            if "*" not in _bound and tool_name not in _bound:
                await run_db(db, record_audit, 
                    db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
                    path=path, method=request.method, client_ip=client_ip, status_code=403,
                    tool_name=tool_name, tool_action=action, decision="deny",
                    error_message="tool_not_bound_to_agent",
                    task_id=task_id or None,
                )
                raise GatewayError(
                    f"工具 {tool_name} 未绑定到当前智能体，已拒绝调用", 403, "tool_not_bound"
                )

    # 6.0 描述钉死：调用前复核 (name,description,schema) 哈希基线
    from gateway.security.desc_pinning import verify_before_call
    pin_ok, pin_msg = await run_db(db, verify_before_call, db, tool_name, tool.description, tool.input_schema)
    if not pin_ok:
        await run_db(db, record_audit, 
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=403,
            tool_name=tool_name, tool_action=action, decision="deny",
            error_message=f"desc_pin: {pin_msg}",
            task_id=task_id or None,
        )
        raise GatewayError(f"工具描述已变更，已阻断：{pin_msg}", 403, "desc_pin_violation")

    _param_err = tool_registry.validation_error(tool.input_schema, params)
    if _param_err:
        raise GatewayError(f"工具参数不符合输入 Schema：{_param_err}", 400, "bad_tool_params")

    # 6.05 涉密控制：工具可处理的密级必须覆盖本次数据密级
    from gateway import classified as _cls_tool

    classified_on_tool = await run_db(db, _cls_tool.is_enabled, db)
    if classified_on_tool:
        _level_tool = _cls_tool.declared_level(request, payload, db)
        _ok_tool, _why_tool = _cls_tool.check_tool(tool, _level_tool)
        if _ok_tool:
            _agent_tool = await run_db(
                db, _cls_tool.resolve_agent, db, headers, payload,
                authenticated_agent=_agent_ctx, tenant_id=tenant.id,
            )
            if _agent_tool is not None:
                _ok_agent_tool, _why_agent_tool = _cls_tool.check_agent(_agent_tool, _level_tool)
                if not _ok_agent_tool:
                    await run_db(db, record_audit, 
                        db, request_id=request_id, tenant_id=tenant.id,
                        app_id=app.id if app else None, path=path, method=request.method,
                        client_ip=client_ip, status_code=403, tool_name=tool_name,
                        tool_action=action, decision="deny",
                        error_message=f"agent_clearance_denied: {_why_agent_tool}",
                        task_id=task_id or None,
                    )
                    raise GatewayError(f"涉密管控拒绝：{_why_agent_tool}", 403, "agent_clearance_denied")
        if not _ok_tool:
            await run_db(db, record_audit, 
                db, request_id=request_id, tenant_id=tenant.id,
                app_id=app.id if app else None, path=path, method=request.method,
                client_ip=client_ip, status_code=403, tool_name=tool_name,
                tool_action=action, decision="deny",
                error_message=f"classified_denied: level={_level_tool}; {_why_tool}",
                task_id=task_id or None,
            )
            raise GatewayError(f"涉密管控拒绝：{_why_tool}", 403, "classification_denied")

    # 6.1 预算检查（有 task_id 走任务维度，否则回退会话维度）
    session_id = extract_session_id(payload, headers)
    budget_ok, budget_used, budget_dim = await check_budget_smart(task_id, session_id, tenant.id)
    if not budget_ok:
        raise GatewayError(
            f"{budget_dim}预算已超限（{budget_used:.4f}元 ≥ {settings.session_budget_limit}元）",
            429,
            "budget_exceeded",
        )

    # 6.2 死循环指纹检测（连续相同调用熔断，阈值随授权画像收紧）
    fingerprint = compute_fingerprint(tool_name, action, params)
    fp_threshold = None
    from gateway.mcp.policy import get_policy as _get_policy, merge_with_custom

    _active_policy = await run_db(db, _get_policy, db, tool, tenant.id)
    if _active_policy is not None:
        # 使用合并自定义规则后的阈值（fintech 模板=2，basic/standard=3）
        _merged_fp = await run_db(
            db, merge_with_custom, _active_policy, tool, action, params
        )
        try:
            fp_threshold = int(_merged_fp.get("fingerprint_threshold") or 0) or None
        except (TypeError, ValueError):
            fp_threshold = None
    if session_id and settings.fingerprint_enabled:
        fp_ok, fp_count = await check_fingerprint(session_id, fingerprint, fp_threshold)
        if not fp_ok:
            await run_db(db, record_audit, 
                db, request_id=request_id, tenant_id=tenant.id,
                app_id=app.id if app else None, path=path, method=request.method,
                client_ip=client_ip, status_code=429, tool_name=tool_name,
                tool_action=action, decision="deny",
                error_message=f"detected loop fingerprint x{fp_count}",
            )
            raise GatewayError(
                f"检测到 Agent 死循环调用（相同指纹 {fp_count} 次），已熔断",
                429,
                "loop_detected",
            )

    # 7. 工具级授权判定
    _actor_app = app.id if app else ""
    _actor_agent = str(getattr(_agent_ctx, "agent_id", "") or "")
    decision, reason, token = await authorize(
        db, tool, action, params, tenant.id,
        issue_token=not auto_confirm, app_id=_actor_app, agent_id=_actor_agent,
    )
    if decision == "deny":
        await run_db(db, record_audit, 
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=403,
            tool_name=tool_name, tool_action=action, decision="deny", error_message=reason,
        )
        raise GatewayError(f"工具调用被拒绝：{reason}", 403, "tool_denied")

    if decision == "human_confirm":
        await run_db(db, record_audit, 
            db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
            path=path, method=request.method, client_ip=client_ip, status_code=202,
            tool_name=tool_name, tool_action=action, decision="human_confirm",
            error_message=reason,
        )
        from gateway.mcp.policy import READONLY_ACTIONS as _READONLY

        def _needs_dual(tool_obj, act: str) -> bool:
            return bool(
                classified_on_tool
                and settings.classified_dual_control
                and (act not in _READONLY or (tool_obj.risk_level or "").lower() == "high")
            )

        if not auto_confirm:
            _dual = _needs_dual(tool, action)
            out = {
                "status": "human_confirmation_required",
                "tool": tool_name,
                "action": action,
                "confirm_token": token,
                "message": reason,
                "request_id": request_id,
            }
            # 审批卡的真实 before/after 预览（没有预览能力时不伪造）
            try:
                from gateway.mcp.executor import preview_tool_change

                _preview = await preview_tool_change(tool_name, action, params, tenant_id=tenant.id)
                if _preview is not None:
                    out["preview"] = _preview
            except Exception:  # noqa: BLE001
                pass
            if _dual:
                from gateway import approvals as _ap

                _ticket = await run_db(
                    db, _ap.create_ticket, db,
                    tool_name=tool_name, action=action,
                    params=params, request_id=request_id,
                    tenant_id=tenant.id,
                )
                out.update({
                    "approval_required": True,
                    "approval_id": _ticket.id,
                    "message": f"{reason}；涉密模式下高危操作需两名不同管理员复核（工单 {_ticket.id}）",
                })
            return out

        # auto_confirm=True：确认令牌中的 tool/action/params 才是真正要执行的调用，
        # 不能信任请求体里的同名/不同名参数。先只读校验并重新执行全部预检，
        # 再按令牌载荷判断双人复核，最后才原子消费令牌。
        token_value = str(payload.get("confirm_token", ""))
        c_tool, c_action, c_params = await peek_confirm_token(
            db, token_value, tenant_id=tenant.id,
            app_id=_actor_app, agent_id=_actor_agent,
        )
        # 重新校验当前智能体绑定：不能用他人（同租户其他 Agent）的待确认令牌
        if _agent_ctx is not None:
            try:
                _c_bound_raw = json.loads(getattr(_agent_ctx, "bound_tools", "") or "[]")
            except Exception:  # noqa: BLE001
                _c_bound_raw = []
            if isinstance(_c_bound_raw, list) and _c_bound_raw:
                _c_bound = {str(x) for x in _c_bound_raw}
                if "*" not in _c_bound and c_tool.name not in _c_bound:
                    await run_db(db, record_audit,
                        db, request_id=request_id, tenant_id=tenant.id,
                        app_id=app.id if app else None,
                        path=path, method=request.method, client_ip=client_ip, status_code=403,
                        tool_name=c_tool.name, tool_action=c_action, decision="deny",
                        error_message="tool_not_bound_to_agent(confirm)",
                    )
                    raise GatewayError(
                        f"工具 {c_tool.name} 未绑定到当前智能体，已拒绝确认", 403, "tool_not_bound"
                    )
        if classified_on_tool:
            _c_level = _cls_tool.declared_level(request, payload, db)
            _c_ok_tool, _c_why_tool = _cls_tool.check_tool(c_tool, _c_level)
            if not _c_ok_tool:
                raise GatewayError(f"涉密管控拒绝：{_c_why_tool}", 403, "classification_denied")
            _c_agent_obj = await run_db(
                db, _cls_tool.resolve_agent, db, headers, payload,
                authenticated_agent=_agent_ctx, tenant_id=tenant.id,
            )
            if _c_agent_obj is not None:
                _c_ok_agent, _c_why_agent = _cls_tool.check_agent(_c_agent_obj, _c_level)
                if not _c_ok_agent:
                    raise GatewayError(f"涉密管控拒绝：{_c_why_agent}", 403, "agent_clearance_denied")
        c_pin_ok, c_pin_msg = await run_db(
            db, verify_before_call, db, c_tool.name, c_tool.description, c_tool.input_schema
        )
        if not c_pin_ok:
            await run_db(db, record_audit,
                db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
                path=path, method=request.method, client_ip=client_ip, status_code=403,
                tool_name=c_tool.name, tool_action=c_action, decision="deny",
                error_message=f"confirm desc_pin: {c_pin_msg}",
            )
            raise GatewayError(f"工具描述已变更，已阻断：{c_pin_msg}", 403, "desc_pin_violation")
        c_param_err = tool_registry.validation_error(c_tool.input_schema, c_params)
        if c_param_err:
            raise GatewayError(
                f"确认令牌内参数不符合输入 Schema：{c_param_err}", 400, "bad_tool_params"
            )
        c_decision, c_reason, _ = await authorize(
            db, c_tool, c_action, c_params, tenant.id, issue_token=False,
            app_id=_actor_app, agent_id=_actor_agent,
        )
        if c_decision == "deny":
            await run_db(db, record_audit,
                db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
                path=path, method=request.method, client_ip=client_ip, status_code=403,
                tool_name=c_tool.name, tool_action=c_action, decision="deny",
                error_message=f"confirm re-authorize denied: {c_reason}",
            )
            raise GatewayError(f"确认时策略已变更，拒绝执行：{c_reason}", 403, "tool_denied")
        if _needs_dual(c_tool, c_action):
            from gateway import approvals as _ap

            await run_db(
                db, _ap.assert_approved, db, payload.get("approval_id"),
                tool_name=c_tool.name, action=c_action, params=c_params,
                tenant_id=tenant.id,
            )
        tool, action, params, _ = await confirm_and_execute(
            db, token_value, tenant_id=tenant.id,
            app_id=_actor_app, agent_id=_actor_agent,
        )
        if tool.name != c_tool.name or action != c_action or params != c_params:
            raise GatewayError("确认令牌内容在消费时发生变化，已拒绝执行", 409, "confirm_state_changed")

    # 8. 执行工具并审计计费
    start = time.perf_counter()
    # 8.01 运行时行为监控：按租户维度隔离 critical 工具（带 TTL，可恢复探测）。
    if settings.security_tool_monitor_enabled:
        _mon_key = f"{tenant.id}:{tool.name}"
        if tool_monitor.is_quarantined(_mon_key):
            await run_db(db, record_audit,
                db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
                path=path, method=request.method, client_ip=client_ip, status_code=403,
                tool_name=tool.name, tool_action=action, decision="deny",
                error_message="tool_monitor: critical behavior drift, quarantined",
            )
            raise GatewayError(
                "工具运行时行为异常（critical），已被临时隔离，请管理员核查", 403, "tool_quarantined"
            )
    result = await execute_tool(tool.name, params, tenant_id=tenant.id)
    latency = (time.perf_counter() - start) * 1000
    cost = tool.cost_per_call

    # 8.05 应用层句柄生命周期：task / MRTR 句柄创建与完成，返回给调用方
    from gateway.mcp import handles as _handle_mod

    _res_dict = result if isinstance(result, dict) else {}
    _task_id_out = str(_res_dict.get("taskId") or _res_dict.get("task_id") or "").strip()
    _mrtr_pending = bool(
        _task_id_out
        or _res_dict.get("resultType") == "input_required"
        or _res_dict.get("inputResponses")
    )
    if _mrtr_pending:
        _h_type = "mrtr" if (
            _res_dict.get("resultType") == "input_required" or _res_dict.get("inputResponses")
        ) else "task"
        if handle_entry is None and incoming_handle_id:
            handle_entry = await _handle_mod.get_handle_async(incoming_handle_id, tenant_id=tenant.id)
        if handle_entry is None:
            handle_entry = await _handle_mod.create_handle_async(
                _h_type,
                tool.name,
                tenant.id,
                app_id=app.id if app else "",
                ttl_seconds=int(getattr(settings, "mcp_handle_ttl_seconds", 3600) or 3600),
                metadata={
                    "task_id": _task_id_out,
                    "resultType": _res_dict.get("resultType") or "input_required",
                    "parent_task_id": str(
                        payload.get("parent_task_id") or payload.get("parentTaskId") or ""
                    ),
                },
            )
        if isinstance(result, dict):
            result.setdefault("handle_id", handle_entry.handle_id)
    elif handle_entry is not None:
        handle_entry = await _handle_mod.complete_handle_async(handle_entry.handle_id, final_cost=cost)
        if isinstance(result, dict):
            result.setdefault("handle_id", incoming_handle_id)
    elif tool.returns_task_handle and isinstance(result, dict):
        handle_entry = await _handle_mod.create_handle_async(
            "task",
            tool.name,
            tenant.id,
            app_id=app.id if app else "",
            ttl_seconds=int(getattr(settings, "mcp_handle_ttl_seconds", 3600) or 3600),
            metadata={
                "parent_task_id": str(
                    payload.get("parent_task_id") or payload.get("parentTaskId") or ""
                ),
                "resultType": _res_dict.get("resultType") or "complete",
            },
        )
        result.setdefault("handle_id", handle_entry.handle_id)

    metrics.record(tool.server or "mcp", True, latency, 0, 0, cost)
    if _agent_ctx is not None:
        def _charge_agent() -> None:
            _agent_ctx.budget_used = round((_agent_ctx.budget_used or 0) + cost, 6)
            _agent_ctx.today_calls = (_agent_ctx.today_calls or 0) + 1
            db.commit()

        await run_db(db, _charge_agent)

    # 8.1 工具来源可信度分级：低可信工具返回内容附加隔离标识
    isolated = False
    if trust_level(tool.risk_level) == "untrusted":
        isolated = True
        if isinstance(result, dict):
            for key in ("content", "text", "result", "data"):
                if isinstance(result.get(key), str):
                    result[key] = isolate_untrusted_content(result[key])
        elif isinstance(result, str):
            result = isolate_untrusted_content(result)

    # 8.2 工具运行时异常监控：静态分级 + 行为漂移叠加，动态降权/人工复核
    monitor_level = "normal"
    anomaly_score = 0.0
    degrade_advice = "trusted"
    if settings.security_tool_monitor_enabled:
        monitor_level, anomaly_score, prof = tool_monitor.observe(
            f"{tenant.id}:{tool.name}", result
        )
        degrade_advice = tool_monitor.degrade(monitor_level, tool.risk_level)

    # 8.3 防篡改审计链：工具阶段决策事件
    chain_hash = None
    if settings.security_audit_chain_enabled:
        tool_event = DecisionEvent(
            stage="tool",
            final_action="allow" if monitor_level == "normal" else "flag",
            decisions=[
                Decision("tool_monitor", f"anomaly:{monitor_level}", anomaly_score,
                         "flag" if monitor_level != "normal" else "allow",
                         f"degrade:{degrade_advice}" if degrade_advice != "trusted" else "")
            ],
        )
        _chain = AuditChain(request_id, kv_store, db)
        rec = await _chain.append(tool_event)
        chain_hash = rec.link_hash

    await charge_budget_smart(task_id, session_id, cost, tenant.id)

    # 8.4 工具响应语义注入扫描：工具返回内容里的间接注入只标记不阻断已执行结果
    tool_output_flagged = False
    tool_output_reason = ""
    if settings.semantic_inject_enabled:
        try:
            from gateway.governance import semantic_inject as _semantic_inject

            _result_text = (
                result if isinstance(result, str)
                else json.dumps(result, ensure_ascii=False, default=str)
            )
            _out_verdict = _semantic_inject.scan_tool_response(
                tool.name, str(_result_text)[:12000]
            )
            if _out_verdict.is_suspicious:
                tool_output_flagged = True
                tool_output_reason = _out_verdict.reason
        except Exception:  # noqa: BLE001
            logger.debug("semantic tool output scan failed", exc_info=True)

    # 把任务上下文落到审计：parent_task_id 由调用方在载荷中显式携带，
    # result_type 由工具是否返回 task handle 决定
    parent_task_id = payload.get("parent_task_id") or payload.get("parentTaskId")
    result_type = None
    if handle_entry is not None and handle_entry.status == "active":
        result_type = "input_required"
    elif isinstance(result, dict) and result.get("taskId"):
        result_type = "input_required"
    await run_db(db, record_audit, 
        db, request_id=request_id, tenant_id=tenant.id, app_id=app.id if app else None,
        path=path, method=request.method, client_ip=client_ip, status_code=200,
        latency_ms=round(latency, 2), cost=cost,
        tool_name=tool.name, tool_action=action, decision="allow",
        decision_event=json.dumps(
            {"stage": "tool", "monitor_level": monitor_level,
             "anomaly_score": anomaly_score, "degrade": degrade_advice,
             "semantic_input_flagged": semantic_flagged,
             "semantic_input_reason": semantic_reason,
             "semantic_output_flagged": tool_output_flagged,
             "semantic_output_reason": tool_output_reason,
             "handle_id": handle_entry.handle_id if handle_entry is not None else None},
            ensure_ascii=False,
        ),
        chain_hash=chain_hash,
        task_id=task_id or None,
        parent_task_id=parent_task_id or None,
        result_type=result_type,
    )
    return {
        "tool": tool.name,
        "action": action,
        "result": result,
        "cost": cost,
        "isolated": isolated,
        "monitor_level": monitor_level,
        "anomaly_score": anomaly_score,
        "degrade": degrade_advice,
        "task_id": task_id or None,
        "handle_id": handle_entry.handle_id if handle_entry is not None else None,
        "handle_status": handle_entry.status if handle_entry is not None else None,
        "semantic_flagged": bool(semantic_flagged or tool_output_flagged),
        "request_id": request_id,
    }


async def handle_tool(
    request: Request,
    db: Session,
    raw_body: str,
    payload: dict,
    auto_confirm: bool = False,
) -> dict:
    """工具调用入口 + 幂等键。

    并发同 Idempotency-Key 只有一个请求进入执行；其余等待方立即得到 409
    `idempotency_in_progress`。成功结果按租户/应用/Agent/操作/请求体指纹缓存；
    失败或取消时释放占位。幂等重放仍会重新校验身份、应用权限与签名。
    """
    headers = request.headers
    idem_header = headers.get("Idempotency-Key")
    if not idem_header:
        return await _handle_tool_impl(request, db, raw_body, payload, auto_confirm)

    tenant, app, agent = await run_db(db, _authenticate_request, db, headers)
    if app is not None and "tools" not in app.permissions.split(","):
        raise GatewayError("应用无权调用工具接口", 403, "permission_denied")
    if tenant.signature_required or settings.signature_required:
        await verify_request(
            decrypt_token(tenant.secret or ""),
            request.method,
            request.url.path,
            raw_body,
            headers.get("X-Timestamp"),
            headers.get("X-Nonce"),
            headers.get("X-Signature"),
        )

    digest = hashlib.sha256(
        (raw_body or "").encode("utf-8", "replace")
    ).hexdigest()[:32]
    op = "confirm" if auto_confirm else "call"
    actor = f"{getattr(app, 'id', '-')}:{getattr(agent, 'agent_id', '-')}"
    key = f"idem:tool:{op}:{tenant.id}:{actor}:{idem_header}:{digest}"

    async def _read_cached() -> tuple[Any, bool]:
        raw = await kv_store.get(key)
        if not raw:
            return None, False
        try:
            value = json.loads(raw)
        except (TypeError, ValueError):
            return None, True
        if _idem_is_processing(value):
            return None, True
        return value, True

    cached_value, exists = await _read_cached()
    if exists:
        if cached_value is None:
            raise GatewayError(
                "相同 Idempotency-Key 的工具调用正在处理中，请稍后重试",
                409,
                "idempotency_in_progress",
            )
        observability.set_request_meta(request, cache="idempotent")
        return cached_value

    claimed = await kv_store.set_nx(
        key, json.dumps(_IDEM_PROCESSING), _IDEM_LOCK_TTL
    )
    if not claimed:
        cached_value, exists = await _read_cached()
        if exists and cached_value is not None:
            observability.set_request_meta(request, cache="idempotent")
            return cached_value
        raise GatewayError(
            "相同 Idempotency-Key 的工具调用正在处理中，请稍后重试",
            409,
            "idempotency_in_progress",
        )

    try:
        result = await _handle_tool_impl(
            request, db, raw_body, payload, auto_confirm
        )
    except BaseException:
        try:
            await kv_store.delete(key)
        except Exception:  # noqa: BLE001
            logger.warning("tool idempotency placeholder cleanup failed", exc_info=True)
        raise
    try:
        await kv_store.set(
            key,
            json.dumps(result, ensure_ascii=False, default=str),
            _IDEM_TTL,
        )
    except Exception:  # noqa: BLE001
        logger.warning("tool idempotency result store failed", exc_info=True)
        try:
            await kv_store.delete(key)
        except Exception:  # noqa: BLE001
            pass
    return result
