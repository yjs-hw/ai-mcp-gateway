"""键值存储抽象：配置了 Redis 则使用 Redis，否则退化为进程内存储。

为限流计数、结果缓存、nonce 防重放、幂等键提供统一的异步接口。
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

try:
    import redis.asyncio as aioredis
except ImportError:  # pragma: no cover
    aioredis = None


class MemoryBackend:
    """进程内 TTL 存储（单实例 / 测试用）。"""

    def __init__(self) -> None:
        self._data: dict[str, tuple[Any, Optional[float]]] = {}
        self._hashes: dict[str, dict[str, str]] = {}
        self._sets: dict[str, set[str]] = {}
        self._lists: dict[str, list[str]] = {}
        self._streams: dict[str, list[tuple[str, dict]]] = {}
        self._stream_seq: int = 0
        self._lock = asyncio.Lock()

    def _live(self, key: str) -> Optional[tuple[Any, Optional[float]]]:
        item = self._data.get(key)
        if item is None:
            return None
        _, expire_at = item
        if expire_at is not None and expire_at < time.time():
            self._data.pop(key, None)
            return None
        return item

    async def get(self, key: str) -> Any:
        item = self._live(key)
        return None if item is None else item[0]

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        async with self._lock:
            expire_at = time.time() + ttl if ttl else None
            self._data[key] = (value, expire_at)

    async def set_nx(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """原子“不存在才写入”，用于 nonce / 幂等占位。"""
        async with self._lock:
            if self._live(key) is not None:
                return False
            expire_at = time.time() + ttl if ttl else None
            self._data[key] = (value, expire_at)
            return True

    async def pop(self, key: str) -> Any:
        """原子读取并删除（单次消费令牌）。"""
        async with self._lock:
            item = self._live(key)
            if item is None:
                return None
            self._data.pop(key, None)
            return item[0]

    async def incr(self, key: str, ttl: Optional[int] = None) -> int:
        async with self._lock:
            item = self._live(key)
            value = 1 if item is None else int(item[0]) + 1
            # 首次创建时设置 TTL，已有键保留原过期时间
            expire_at = (time.time() + ttl) if (ttl and item is None) else (
                item[1] if item else None
            )
            self._data[key] = (value, expire_at)
            return value

    async def exists(self, key: str) -> bool:
        return self._live(key) is not None

    async def delete(self, key: str) -> None:
        self._data.pop(key, None)

    async def clear_prefix(self, prefix: str) -> int:
        """删除所有以 prefix 开头的缓存键（用于数据与隐私页清空缓存）。"""
        async with self._lock:
            keys = [k for k in list(self._data) if k.startswith(prefix)]
            for k in keys:
                self._data.pop(k, None)
            return len(keys)

    async def incrbyfloat(self, key: str, amount: float, ttl: Optional[int] = None) -> float:
        async with self._lock:
            item = self._live(key)
            value = amount if item is None else float(item[0]) + amount
            expire_at = (time.time() + ttl) if (ttl and item is None) else (
                item[1] if item else None
            )
            self._data[key] = (value, expire_at)
            return value

    async def eval(self, script: str, keys: list[str], args: list[str]) -> Any:
        """内存近似实现滑动窗口限流（与 Lua 脚本同语义，供无 Redis 环境使用）。"""
        limit = int(args[0])
        window_ms = int(args[1])
        now = float(args[2])
        window_sec = max(1, window_ms // 1000)
        bucket = keys[0]
        item = self._live(f"rl:{bucket}")
        window_start, count = (0, 0) if item is None else (float(item[0]), int(item[1]))
        if now - window_start >= window_sec * 1000:
            window_start, count = now, 0
        if count < limit:
            count += 1
            self._data[f"rl:{bucket}"] = ((window_start, count), now + window_sec)
            return [1, count]
        return [0, count]

    async def hset(self, key: str, field: str, value: str) -> None:
        async with self._lock:
            self._hashes.setdefault(key, {})[field] = value

    async def hget(self, key: str, field: str) -> Optional[str]:
        return self._hashes.get(key, {}).get(field)

    async def publish(self, channel: str, message: str) -> int:
        return 0

    # ---- 多副本任务一致性扩展（集合 / 列表 / 哈希遍历 / Streams 内存近似） ----
    async def hkeys(self, key: str) -> list[str]:
        return list(self._hashes.get(key, {}).keys())

    async def hgetall(self, key: str) -> dict[str, str]:
        return dict(self._hashes.get(key, {}))

    async def sadd(self, key: str, *values: str) -> int:
        async with self._lock:
            s = self._sets.setdefault(key, set())
            added = 0
            for v in values:
                if v not in s:
                    s.add(v)
                    added += 1
            return added

    async def smembers(self, key: str) -> set[str]:
        return set(self._sets.get(key, set()))

    async def srem(self, key: str, *values: str) -> int:
        async with self._lock:
            s = self._sets.get(key)
            if not s:
                return 0
            removed = 0
            for v in values:
                if v in s:
                    s.discard(v)
                    removed += 1
            return removed

    async def rpush(self, key: str, value: str) -> int:
        async with self._lock:
            self._lists.setdefault(key, []).append(value)
            return len(self._lists[key])

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        lst = self._lists.get(key, [])
        if end < 0:
            end = len(lst) + end
        return list(lst[start:end + 1])

    async def xadd(self, stream: str, fields: dict) -> str:
        async with self._lock:
            self._stream_seq += 1
            sid = f"{int(time.time() * 1000)}-{self._stream_seq}"
            self._streams.setdefault(stream, []).append((sid, dict(fields)))
            return sid

    async def xlen(self, stream: str) -> int:
        return len(self._streams.get(stream, []))

    async def xread(self, streams: dict[str, str], count: int = 100) -> list:
        """内存近似：从指定 id 之后读取 count 条。streams={stream_key: last_id}。"""
        out = []
        for skey, last_id in streams.items():
            items = self._streams.get(skey, [])
            # 找 last_id 的位置；last_id="0" 表示从头开始
            start_idx = 0
            if last_id and last_id != "0":
                for i, (sid, _) in enumerate(items):
                    if sid > last_id:
                        start_idx = i
                        break
                else:
                    start_idx = len(items)
            slice_ = items[start_idx:start_idx + count]
            if slice_:
                out.append((skey, slice_))
        return out


class RedisBackend:
    """Redis 异步后端（多实例共享）。"""

    def __init__(self, url: str) -> None:
        self._redis = aioredis.from_url(url, decode_responses=True)

    @classmethod
    def from_client(cls, client) -> "RedisBackend":
        """从已有 Redis 客户端构造（测试注入 fakeredis 等场景）。"""
        obj = cls.__new__(cls)
        obj._redis = client
        return obj

    async def get(self, key: str) -> Any:
        return await self._redis.get(key)

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        await self._redis.set(key, value, ex=ttl)

    async def set_nx(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        return bool(await self._redis.set(key, value, ex=ttl, nx=True))

    async def pop(self, key: str) -> Any:
        # Lua 原子 GET+DEL，避免两个副本同时消费同一确认令牌。
        script = (
            "local v = redis.call('GET', KEYS[1]); "
            "if v then redis.call('DEL', KEYS[1]) end; return v"
        )
        return await self._redis.eval(script, 1, key)

    async def incr(self, key: str, ttl: Optional[int] = None) -> int:
        # 仅首次创建 key 时设置过期时间；后续 INCR 不重置 TTL，
        # 与 MemoryBackend 的固定窗口语义保持一致（避免持续流量下窗口永不归零）。
        if ttl:
            await self._redis.set(key, 0, nx=True, ex=ttl)
        return int(await self._redis.incr(key))

    async def incrbyfloat(self, key: str, amount: float, ttl: Optional[int] = None) -> float:
        if ttl:
            await self._redis.set(key, 0, nx=True, ex=ttl)
        return float(await self._redis.incrbyfloat(key, amount))

    async def exists(self, key: str) -> bool:
        return bool(await self._redis.exists(key))

    async def delete(self, key: str) -> None:
        await self._redis.delete(key)

    async def clear_prefix(self, prefix: str) -> int:
        keys = [k async for k in self._redis.scan_iter(match=prefix + "*")]
        total = 0
        for i in range(0, len(keys), 100):
            total += int(await self._redis.delete(*keys[i:i + 100]))
        return total

    async def eval(self, script: str, keys: list[str], args: list[str]) -> Any:
        return await self._redis.eval(script, len(keys), *keys, *args)

    async def hset(self, key: str, field: str, value: str) -> None:
        await self._redis.hset(key, field, value)

    async def hget(self, key: str, field: str) -> Optional[str]:
        return await self._redis.hget(key, field)

    async def publish(self, channel: str, message: str) -> int:
        return await self._redis.publish(channel, message)

    # ---- 多副本任务一致性扩展 ----
    async def hkeys(self, key: str) -> list[str]:
        return list(await self._redis.hkeys(key))

    async def hgetall(self, key: str) -> dict[str, str]:
        return await self._redis.hgetall(key)

    async def sadd(self, key: str, *values: str) -> int:
        return int(await self._redis.sadd(key, *values))

    async def smembers(self, key: str) -> set[str]:
        return set(await self._redis.smembers(key))

    async def srem(self, key: str, *values: str) -> int:
        return int(await self._redis.srem(key, *values))

    async def rpush(self, key: str, value: str) -> int:
        return int(await self._redis.rpush(key, value))

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        return list(await self._redis.lrange(key, start, end))

    async def xadd(self, stream: str, fields: dict) -> str:
        return await self._redis.xadd(stream, fields)

    async def xlen(self, stream: str) -> int:
        return int(await self._redis.xlen(stream))

    async def xread(self, streams: dict[str, str], count: int = 100) -> list:
        return await self._redis.xread(streams, count=count, block=0)


class KVStore:
    """统一门面。"""

    def __init__(self) -> None:
        from gateway.config import settings

        if settings.redis_url and aioredis is not None:
            self.backend = RedisBackend(settings.redis_url)
        else:
            self.backend = MemoryBackend()

    async def get(self, key: str) -> Any:
        return await self.backend.get(key)

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        await self.backend.set(key, value, ttl)

    async def set_nx(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        return await self.backend.set_nx(key, value, ttl)

    async def pop(self, key: str) -> Any:
        return await self.backend.pop(key)

    async def incr(self, key: str, ttl: Optional[int] = None) -> int:
        return await self.backend.incr(key, ttl)

    async def incrbyfloat(self, key: str, amount: float, ttl: Optional[int] = None) -> float:
        return await self.backend.incrbyfloat(key, amount, ttl)

    async def exists(self, key: str) -> bool:
        return await self.backend.exists(key)

    async def delete(self, key: str) -> None:
        await self.backend.delete(key)

    async def clear_prefix(self, prefix: str) -> int:
        return await self.backend.clear_prefix(prefix)

    async def eval(self, script: str, keys: list[str], args: list[str]) -> Any:
        return await self.backend.eval(script, keys, args)

    async def hset(self, key: str, field: str, value: str) -> None:
        await self.backend.hset(key, field, value)

    async def hget(self, key: str, field: str) -> Optional[str]:
        return await self.backend.hget(key, field)

    async def publish(self, channel: str, message: str) -> int:
        return await self.backend.publish(channel, message)

    async def hkeys(self, key: str) -> list[str]:
        return await self.backend.hkeys(key)

    async def hgetall(self, key: str) -> dict[str, str]:
        return await self.backend.hgetall(key)

    async def sadd(self, key: str, *values: str) -> int:
        return await self.backend.sadd(key, *values)

    async def smembers(self, key: str) -> set[str]:
        return await self.backend.smembers(key)

    async def srem(self, key: str, *values: str) -> int:
        return await self.backend.srem(key, *values)

    async def rpush(self, key: str, value: str) -> int:
        return await self.backend.rpush(key, value)

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        return await self.backend.lrange(key, start, end)

    async def xadd(self, stream: str, fields: dict) -> str:
        return await self.backend.xadd(stream, fields)

    async def xlen(self, stream: str) -> int:
        return await self.backend.xlen(stream)

    async def xread(self, streams: dict[str, str], count: int = 100) -> list:
        return await self.backend.xread(streams, count=count)


kv_store = KVStore()
