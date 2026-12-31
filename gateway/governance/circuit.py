"""分级熔断：三级降级策略（备用模型 -> 轻量模型 -> 缓存结果）。

熔断器状态机：CLOSED -> OPEN -> HALF_OPEN -> CLOSED/OPEN。
"""
import threading
import time
from enum import Enum


class State(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class _Stat:
    __slots__ = ("state", "failures", "opened_at", "probe_inflight")

    def __init__(self) -> None:
        self.state = State.CLOSED
        self.failures = 0
        self.opened_at = 0.0
        self.probe_inflight = 0


class CircuitBreaker:
    FAILURE_THRESHOLD = 5       # 连续失败次数阈值
    OPEN_DURATION = 30.0        # 熔断打开持续时间（秒）

    def __init__(self) -> None:
        self._stats: dict[str, _Stat] = {}
        self._lock = threading.Lock()

    def _stat(self, channel_id: str) -> _Stat:
        stat = self._stats.get(channel_id)
        if stat is None:
            stat = _Stat()
            self._stats[channel_id] = stat
        return stat

    def allow(self, channel_id: str) -> bool:
        """判断通道当前是否可被调度。"""
        with self._lock:
            stat = self._stat(channel_id)
            if stat.state == State.CLOSED:
                return True
            if stat.state == State.OPEN:
                if time.monotonic() - stat.opened_at >= self.OPEN_DURATION:
                    stat.state = State.HALF_OPEN
                    stat.probe_inflight = 1
                    return True  # 只放行一个半开探测请求
                return False
            # HALF_OPEN：探测在途时其余流量继续熔断，避免雪崩式涌入未恢复上游
            if stat.probe_inflight <= 0:
                stat.probe_inflight = 1
                return True
            return False

    def record_success(self, channel_id: str) -> None:
        with self._lock:
            stat = self._stat(channel_id)
            stat.state = State.CLOSED
            stat.failures = 0
            stat.probe_inflight = 0

    def record_failure(self, channel_id: str) -> None:
        with self._lock:
            stat = self._stat(channel_id)
            stat.failures += 1
            if stat.state == State.HALF_OPEN or stat.failures >= self.FAILURE_THRESHOLD:
                stat.state = State.OPEN
                stat.opened_at = time.monotonic()
            stat.probe_inflight = 0
