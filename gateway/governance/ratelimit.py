"""多级限流：令牌桶（允许突发）+ 漏桶（恒定平滑）。

实现租户级、应用级、接口级、用户级四级流量控制。
"""
import threading
import time
from dataclasses import dataclass


@dataclass
class TokenBucket:
    """令牌桶：按固定速率补充令牌，桶容量决定突发上限。"""

    capacity: float
    refill_rate: float  # 令牌 / 秒

    def __post_init__(self) -> None:
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def allow(self, cost: float = 1.0) -> bool:
        with self.lock:
            now = time.monotonic()
            self.tokens = min(
                self.capacity, self.tokens + (now - self.updated) * self.refill_rate
            )
            self.updated = now
            if self.tokens >= cost:
                self.tokens -= cost
                return True
            return False


class RateLimiter:
    """四级限流器。"""

    # 接口级默认限额（请求/分钟）
    INTERFACE_LIMITS: dict[str, int] = {
        "chat": 120,
        "embeddings": 120,
        "images": 30,
    }
    USER_LEVEL_DEFAULT = 60

    def __init__(self) -> None:
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def _bucket(self, key: str, per_minute: int) -> TokenBucket:
        with self._lock:
            # 限制空闲桶数量，防止用随机 user/session 标识把内存撑爆
            if len(self._buckets) > 4096:
                cutoff = time.monotonic() - 300.0
                for old_key in [
                    k for k, b in self._buckets.items() if b.updated < cutoff
                ]:
                    self._buckets.pop(old_key, None)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(
                    capacity=float(per_minute),
                    refill_rate=per_minute / 60.0,
                )
                self._buckets[key] = bucket
            return bucket

    def check(
        self,
        tenant,
        app,
        interface: str,
        user_id: str = "default",
    ) -> tuple[bool, str]:
        """逐级检查，任一级别超限即拒绝。"""
        # 1. 租户级
        if not self._bucket(f"tenant:{tenant.id}", tenant.rate_limit).allow():
            return False, "触发租户级限流"
        # 2. 应用级
        if app is not None:
            if not self._bucket(f"app:{app.id}", app.rate_limit).allow():
                return False, "触发应用级限流"
        # 3. 接口级
        iface_limit = self.INTERFACE_LIMITS.get(interface, 120)
        # 接口桶按租户隔离，避免一个租户打满 chat 桶导致所有租户 429
        if not self._bucket(f"iface:{tenant.id}:{interface}", iface_limit).allow():
            return False, "触发接口级限流"
        # 4. 用户级
        if not self._bucket(f"user:{tenant.id}:{user_id}", self.USER_LEVEL_DEFAULT).allow():
            return False, "触发用户级限流"
        return True, ""
