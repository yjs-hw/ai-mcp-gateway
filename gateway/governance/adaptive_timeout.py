"""动态自适应超时（隔离舱机制之一）。

摒弃硬编码超时：基于通道历史调用的 P95 耗时动态设定阈值，并附加
安全冗余系数；一旦超时，网关强制中断协程回收资源，防止慢上游拖垮
整条调用链（级联雪崩）。
"""
import threading
from typing import Optional

from gateway.config import settings

# 通道历史耗时样本（进程内，非持久化；每通道保留最近 N 条）
_MAX_SAMPLES = 200
_LOCK = threading.Lock()
_SAMPLES: dict[str, list[float]] = {}


def record_latency(channel_id: str, latency_ms: float) -> None:
    with _LOCK:
        bucket = _SAMPLES.setdefault(channel_id, [])
        bucket.append(latency_ms)
        if len(bucket) > _MAX_SAMPLES:
            del bucket[: len(bucket) - _MAX_SAMPLES]


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(0.95 * (len(ordered) - 1))
    return ordered[idx]


def dynamic_timeout(channel, fallback: Optional[float] = None) -> float:
    """按通道历史 P95 动态计算超时（秒）：P95 * 安全冗余，保底下限。

    fallback 为未启用自适应或样本不足时的兜底值。
    """
    if not settings.adaptive_timeout_enabled:
        return fallback if fallback is not None else settings.upstream_timeout
    with _LOCK:
        samples = list(_SAMPLES.get(getattr(channel, "id", ""), []))
    if len(samples) >= 5:
        p95_ms = _p95(samples)
        timeout_ms = max(
            settings.timeout_min_ms, p95_ms * settings.timeout_safety_factor
        )
        return timeout_ms / 1000.0
    # 样本不足：用通道观测时延作为先验
    base_ms = float(getattr(channel, "latency_ms", 0) or 0)
    if base_ms > 0:
        return max(settings.timeout_min_ms, base_ms * settings.timeout_safety_factor) / 1000.0
    return fallback if fallback is not None else settings.upstream_timeout
