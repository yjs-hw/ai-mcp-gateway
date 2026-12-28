"""动态健康检测：周期性探测各模型通道，更新观测指标。

真实环境可通过后台任务对每个通道发起一次轻量探测请求，
依据响应时延与成败更新 latency_ms / error_rate / 连续失败计数。
错误率采用 EMA（指数滑动平均）平滑，突发劣化时快速反映且不抖动。
"""
import logging
import time

from gateway.config import settings

logger = logging.getLogger("gateway.health")


def _ema(alpha: float, new: float, old: float) -> float:
    return alpha * new + (1 - alpha) * old


async def probe_channel(adapter) -> tuple[bool, float]:
    """对单个通道发起最小探测，返回 (是否健康, 时延毫秒)。"""
    payload = {
        "model": adapter.model,
        "messages": [{"role": "user", "content": "ping"}],
        "max_tokens": 1,
        "stream": False,
    }
    start = time.perf_counter()
    try:
        await adapter.chat(payload, timeout=10.0)
        latency = (time.perf_counter() - start) * 1000
        return True, latency
    except Exception as exc:  # noqa: BLE001
        logger.warning("通道探测失败 %s: %s", adapter.provider, exc)
        return False, (time.perf_counter() - start) * 1000


def update_observations(channel, ok: bool, latency_ms: float) -> None:
    """依据探测结果更新通道的运行时指标（EMA 指数滑动平均）。"""
    alpha = settings.ema_alpha
    if ok:
        channel.consecutive_failures = 0
        channel.latency_ms = round(_ema(alpha, latency_ms, channel.latency_ms), 2)
        channel.success_count += 1
        channel.error_rate = round(_ema(alpha, 0.0, channel.error_rate), 4)
    else:
        channel.consecutive_failures += 1
        channel.fail_count += 1
        channel.error_rate = round(_ema(alpha, 1.0, channel.error_rate), 4)
    if channel.error_rate < 1e-4 and channel.fail_count > 0:
        channel.error_rate = 0.0


def smoothed_error_rate(channel) -> float:
    """供调度使用的 EMA 平滑错误率（带下限钳制）。"""
    return max(0.0, min(1.0, float(getattr(channel, "error_rate", 0.0) or 0.0)))
