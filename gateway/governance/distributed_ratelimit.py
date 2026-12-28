"""Redis+Lua 分布式滑动窗口限流。

单机 TokenBucket 限流在多个网关副本下各自计数，全局限制会失效
（N 副本实际放行量约为单机限额的 N 倍）。本模块基于 Redis 有序集合
实现滑动窗口计数，整个限流判定在 Lua 脚本内原子完成，确保多副本下
全局阈值精准一致。
"""
import time
import uuid

from gateway.config import settings
from gateway.store import kv_store

# 滑动窗口限流 Lua 脚本：
#   KEYS[1] = 计数键
#   ARGV[1] = 窗口内限额
#   ARGV[2] = 窗口时长（毫秒）
#   ARGV[3] = 当前时间（毫秒）
#   ARGV[4] = 请求唯一 token（避免同毫秒内 member 冲突导致计数漏计）
# 返回 [1, 当前计数] 表示放行，[0, 当前计数] 表示拒绝。
# 注意：PEXPIRE 单位是毫秒，必须给整个窗口时长（另加 1 秒余量防边界竞态），
# 否则计数键提前过期会导致多副本超发。
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local token = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window_ms)
local count = redis.call('ZCARD', key)
if count < limit then
  redis.call('ZADD', key, now, token)
  redis.call('PEXPIRE', key, window_ms + 1000)
  return {1, count + 1}
end
return {0, count}
"""


class DistributedRateLimiter:
    """基于 Redis+Lua 的全局滑动窗口限流（多副本共享存储）。"""

    def __init__(self, store=None) -> None:
        self._script = _SLIDING_WINDOW_LUA
        self._store = store  # 测试可注入共享存储；默认使用全局 kv_store

    async def check(self, key: str, limit_per_sec: int, window_ms: int | None = None) -> tuple[bool, int]:
        """判定一次请求是否放行。返回 (是否放行, 当前窗口计数)。"""
        if limit_per_sec <= 0:
            return True, 0
        window_ms = window_ms or settings.dist_window_ms
        now_ms = int(time.time() * 1000)
        store = self._store if self._store is not None else kv_store
        result = await store.eval(
            self._script,
            [f"gwrl:{key}"],
            [str(limit_per_sec), str(window_ms), str(now_ms),
             f"{now_ms}-{uuid.uuid4().hex[:16]}"],
        )
        allowed = bool(result[0])
        count = int(result[1])
        return allowed, count


distributed_rate_limiter = DistributedRateLimiter()
