"""请求级可观测性：W3C traceparent、响应元数据与 OTel GenAI span。

市场对齐点（2025-2026）：
- 网关必须能接入客户已有 APM（Datadog / Langfuse / Grafana / Jaeger），
  而不是逼客户再看一套自研大盘；
- 传播 W3C traceparent，并把网关内部 request_id / provider / cost
  通过响应头回传，便于业务侧排障与对账；
- span 属性遵循 OTel GenAI semconv：gen_ai.provider.name、
  gen_ai.operation.name、gen_ai.request.model、gen_ai.usage.*、
  gen_ai.response.finish_reasons、gen_ai.agent.id/name。
"""
from __future__ import annotations

import re
import secrets
from contextvars import ContextVar
from typing import Optional

_TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)

# 每次请求的响应元数据：request_id/trace_id/provider/model/cost/cache 等
_META: ContextVar[Optional[dict]] = ContextVar("gateway_response_meta", default=None)

# 当前请求的追踪上下文
_TRACE: ContextVar[Optional[dict]] = ContextVar("gateway_trace_context", default=None)

# 需要回传给业务侧的元数据键 -> 响应头名
_HEADER_MAP = {
    "request_id": "X-Request-Id",
    "provider": "X-Gateway-Provider",
    "model": "X-Gateway-Model",
    "channel": "X-Gateway-Channel",
    "cache": "X-Gateway-Cache",
    "cost": "X-Gateway-Cost",
    "estimated_cost": "X-Gateway-Estimated-Cost",
    "quota_remaining": "X-Gateway-Quota-Remaining",
    "protocol": "X-Gateway-Protocol",
    "fallback": "X-Gateway-Model-Fallback",
}


def reset() -> None:
    _META.set({})
    _TRACE.set({})


def set_meta(**fields) -> None:
    meta = dict(_META.get() or {})
    meta.update({k: v for k, v in fields.items() if v is not None})
    _META.set(meta)


def set_request_meta(request, **fields) -> None:
    """同时写入 ContextVar 与 request.state。

    FastAPI/Starlette 的 call_next 在子任务中执行端点，子任务里修改的
    ContextVar 不会传回中间件；request.state 挂在同一个 Request 对象上，
    中间件因此能在响应发出前读到 provider/cost/protocol 等元数据。
    """
    set_meta(**fields)
    if request is None:
        return
    try:
        meta = dict(getattr(request.state, "gw_meta", {}) or {})
        meta.update({k: v for k, v in fields.items() if v is not None})
        request.state.gw_meta = meta
    except Exception:  # noqa: BLE001
        pass


def get_meta(request=None) -> dict:
    meta = dict(_META.get() or {})
    if request is not None:
        try:
            meta.update(getattr(request.state, "gw_meta", {}) or {})
        except Exception:  # noqa: BLE001
            pass
    return meta


def response_headers(request=None) -> dict[str, str]:
    """把当前请求元数据转成回传响应头。"""
    meta = get_meta(request)
    headers: dict[str, str] = {}
    for key, header in _HEADER_MAP.items():
        value = meta.get(key)
        if value is None:
            continue
        if key == "cost":
            headers[header] = f"{float(value):.6f}"
        else:
            headers[header] = str(value)
    trace = _TRACE.get() or {}
    if trace.get("traceparent"):
        headers["traceparent"] = trace["traceparent"]
    return headers


def parse_traceparent(value: str) -> Optional[dict]:
    if not value:
        return None
    match = _TRACEPARENT_RE.match(value.strip().lower())
    if not match:
        return None
    version, trace_id, parent_id, flags = match.groups()
    if version == "ff" or set(trace_id) == {"0"} or set(parent_id) == {"0"}:
        return None
    return {
        "version": version,
        "trace_id": trace_id,
        "parent_span_id": parent_id,
        "flags": flags,
    }


def init_trace(headers) -> dict:
    """读取入站 traceparent；没有就新起一条链路。"""
    incoming = None
    try:
        incoming = headers.get("traceparent")
    except Exception:  # noqa: BLE001
        incoming = None
    parsed = parse_traceparent(incoming or "")
    trace_id = parsed["trace_id"] if parsed else secrets.token_hex(16)
    parent = parsed["parent_span_id"] if parsed else ""
    span_id = secrets.token_hex(8)
    trace = {
        "trace_id": trace_id,
        "parent_span_id": parent,
        "span_id": span_id,
        "traceparent": f"00-{trace_id}-{span_id}-01",
    }
    _TRACE.set(trace)
    return trace


def current_trace() -> dict:
    trace = _TRACE.get() or {}
    if not trace:
        return init_trace({})
    return dict(trace)


def traceparent_for_upstream() -> str:
    """出站传播：上游继续同一条 trace。"""
    trace = _TRACE.get() or {}
    return trace.get("traceparent", "")


# ----------------------------------------------------------------------
# OTel GenAI span
# ----------------------------------------------------------------------
def record_chat_span(
    *,
    provider: str,
    model: str,
    operation: str = "chat",
    tokens_in: int = 0,
    tokens_out: int = 0,
    latency_ms: float = 0.0,
    finish_reason: str = "",
    agent_id: str = "",
    protocol: str = "chat",
    status: str = "OK",
    extra: Optional[dict] = None,
) -> None:
    """记录一次模型调用的 GenAI 标准 span（进程内缓冲，可被导出）。"""
    try:
        from gateway.monitor import otel_exporter

        trace = current_trace()
        span = otel_exporter.start_span(
            f"{operation} {model}".strip(),
            model=model,
            system=provider or "gateway",
            parent=trace.get("parent_span_id", ""),
            trace_id=trace.get("trace_id", ""),
        )
        attrs = {
            # semconv 新版用 provider.name；system 保留兼容旧采集器
            "gen_ai.provider.name": provider,
            "gen_ai.system": provider,
            "gen_ai.operation.name": operation,
            "gen_ai.request.model": model,
            "gen_ai.response.model": model,
            "gen_ai.usage.input_tokens": int(tokens_in),
            "gen_ai.usage.output_tokens": int(tokens_out),
            "gen_ai.response.finish_reasons": [finish_reason or "stop"],
            "gen_ai.gateway.protocol": protocol,
            "gen_ai.gateway.latency_ms": round(latency_ms, 2),
        }
        if agent_id:
            attrs["gen_ai.agent.id"] = agent_id
            attrs["gen_ai.agent.name"] = agent_id
        if extra:
            attrs.update(extra)
        otel_exporter.end_span(span, status=status, extra_attrs=attrs)
    except Exception:  # noqa: BLE001 - 可观测性不能影响主链路
        pass


def record_tool_span(
    *,
    tool_name: str,
    latency_ms: float,
    cost: float = 0.0,
    decision: str = "allow",
    status: str = "OK",
) -> None:
    try:
        from gateway.monitor import otel_exporter

        trace = current_trace()
        span = otel_exporter.start_span(
            f"execute_tool {tool_name}".strip(),
            model="",
            system="gateway",
            parent=trace.get("parent_span_id", ""),
            trace_id=trace.get("trace_id", ""),
        )
        otel_exporter.record_tool_call(
            span, tool_name, latency_ms,
            cost=cost, decision=decision,
        )
        otel_exporter.end_span(span, status=status)
    except Exception:  # noqa: BLE001
        pass
