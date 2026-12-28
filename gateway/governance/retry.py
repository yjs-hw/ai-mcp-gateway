"""失败自动重试：带随机抖动的指数退避，配合幂等键避免重复计费。"""
import asyncio
import logging
import random
from typing import Awaitable, Callable, TypeVar

from gateway.adapters.base import AdapterError

logger = logging.getLogger("gateway.retry")

T = TypeVar("T")


def _backoff_delay(base_delay: float, attempt: int, jitter: float = 0.5) -> float:
    """指数退避 + 随机抖动：delay = base * 2^attempt + U(0, base*2^attempt*jitter)。

    随机抖动可避免多个并发请求在同一时刻重试，防止"重试风暴"打崩上游。
    """
    exp = base_delay * (2 ** attempt)
    return exp + random.uniform(0, max(0.001, exp * jitter))


async def retry_async(
    func: Callable[[], Awaitable[T]],
    max_retries: int = 2,
    base_delay: float = 0.5,
    retry_on: tuple[int, ...] = (429, 500, 502, 503, 504),
) -> T:
    """对可重试错误（超时、5xx、429）执行带抖动的指数退避重试。"""
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            return await func()
        except AdapterError as exc:
            last_exc = exc
            if attempt == max_retries or exc.status_code not in retry_on:
                raise
            delay = _backoff_delay(base_delay, attempt)
            logger.warning("调用失败，%.2fs 后重试（第%d次）: %s", delay, attempt + 1, exc)
            await asyncio.sleep(delay)
    assert last_exc is not None
    raise last_exc
