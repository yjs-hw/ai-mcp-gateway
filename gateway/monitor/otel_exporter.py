"""OpenTelemetry GenAI 语义规范 exporter（轻量实现）。

按 OTel GenAI 语义约定输出标准 span 与 attribute：
- gen_ai.system、gen_ai.operation.name、gen_ai.request.model
- gen_ai.usage.input_tokens、gen_ai.usage.output_tokens
- gen_ai.tool.name、gen_ai.prompt.injected 等

本实现为兼容层：将网关已有决策事件转成标准 span 字典，可导出到 stdout 或后续接 OTLP。
哈希链审计仍保留为合规层，本 exporter 只消费脱敏后的指标与事件元数据。
"""
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class GenAISpan:
    trace_id: str
    span_id: str
    parent_span_id: str = ""
    name: str = ""
    start_time: float = 0.0
    end_time: float = 0.0
    attributes: dict = field(default_factory=dict)
    status: str = "OK"


# 内存 span 缓冲区（便携模式兜底；专业模式可接 OTLP exporter）
# 上限避免长时间运行内存无限增长；达到上限时丢弃最旧的 span。
_SPANS: list[GenAISpan] = []
_MAX_SPANS = 5000


def start_span(
    name: str,
    model: str = "",
    system: str = "gateway",
    parent: str = "",
    trace_id: str = "",
) -> GenAISpan:
    span = GenAISpan(
        trace_id=(trace_id or uuid.uuid4().hex[:16])[:32],
        span_id=uuid.uuid4().hex[:16],
        parent_span_id=parent,
        name=name,
        start_time=time.time(),
    )
    span.attributes.update({
        "gen_ai.system": system,
        "gen_ai.provider.name": system,
        "gen_ai.operation.name": name,
        "gen_ai.request.model": model,
    })
    if len(_SPANS) >= _MAX_SPANS:
        del _SPANS[: len(_SPANS) - _MAX_SPANS + 1]
    _SPANS.append(span)
    return span


def end_span(span: GenAISpan, status: str = "OK", extra_attrs: Optional[dict] = None) -> GenAISpan:
    span.end_time = time.time()
    span.status = status
    if extra_attrs:
        span.attributes.update(extra_attrs)
    return span


def record_tool_call(span: GenAISpan, tool_name: str, latency_ms: float,
                      tokens_in: int = 0, tokens_out: int = 0, cost: float = 0.0,
                      decision: str = "allow") -> None:
    """记录一次工具调用的 GenAI 标准属性。"""
    span.attributes.update({
        "gen_ai.tool.name": tool_name,
        "gen_ai.tool.latency_ms": round(latency_ms, 2),
        "gen_ai.usage.input_tokens": tokens_in,
        "gen_ai.usage.output_tokens": tokens_out,
        "gen_ai.cost": round(cost, 6),
        "gen_ai.policy.decision": decision,
    })


def record_injection_check(span: GenAISpan, blocked: bool, detector: str = "rule") -> None:
    """记录提示词注入检测结果。"""
    span.attributes.update({
        "gen_ai.prompt.injected": blocked,
        "gen_ai.prompt.detector": detector,
    })


def flush() -> list[dict]:
    """导出全部 span 为字典列表（模拟 OTLP 导出），并清空缓冲区。"""
    out = [
        {
            "trace_id": s.trace_id,
            "span_id": s.span_id,
            "parent_span_id": s.parent_span_id,
            "name": s.name,
            "start": s.start_time,
            "end": s.end_time,
            "duration_ms": round((s.end_time - s.start_time) * 1000, 2),
            "status": s.status,
            "attributes": s.attributes,
        }
        for s in _SPANS
    ]
    _SPANS.clear()
    return out


def peek(limit: int = 50) -> list[dict]:
    """只读查看最近 span（不消费缓冲区），供 /admin/otel/spans 诊断。"""
    spans = _SPANS[-max(1, int(limit or 50)):]
    return [
        {
            "trace_id": s.trace_id,
            "span_id": s.span_id,
            "name": s.name,
            "duration_ms": round((s.end_time - s.start_time) * 1000, 2),
            "status": s.status,
            "attributes": dict(s.attributes),
        }
        for s in spans
    ]


def span_count() -> int:
    return len(_SPANS)
