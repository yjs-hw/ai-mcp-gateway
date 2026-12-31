"""死循环指纹检测（隔离舱机制之一）。

Agent 在工具调用链中若反复携带完全相同参数的调用，通常意味着陷入
逻辑死循环（如反复重试同一失败操作），会持续消耗算力与成本。网关对
调用请求计算参数指纹，在同一会话内连续 N 次（默认 3 次）出现相同
指纹时判定死循环，直接熔断并告警。
"""
import hashlib
import json

from gateway.config import settings
from gateway.store import kv_store

_FINGERPRINT_TTL = 120  # 指纹计数窗口（秒）


def _key(session_id: str, fingerprint: str) -> str:
    return f"fp:{session_id}:{fingerprint}"


def compute_fingerprint(tool: str, action: str, params: dict) -> str:
    """对工具调用生成参数指纹（规范化 JSON 后 SHA-256）。"""
    canonical = json.dumps(
        {"tool": tool, "action": action, "params": params},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def check_fingerprint(
    session_id: str,
    fingerprint: str,
    threshold: int | None = None,
) -> tuple[bool, int]:
    """记录一次指纹出现，返回 (是否允许继续, 相同指纹出现次数)。

    threshold 为该策略画像允许的连续次数上限；未传入时使用全局默认
    settings.fingerprint_same_count（极高安全画像 fintech 可收紧为 1 次）。
    """
    limit = threshold or settings.fingerprint_same_count
    if not settings.fingerprint_enabled or not session_id:
        return True, 1
    last_key = f"fp:last:{session_id}"
    last_fp = await kv_store.get(last_key)
    if last_fp == fingerprint:
        count = await kv_store.incr(_key(session_id, fingerprint), ttl=_FINGERPRINT_TTL)
    else:
        # 只有与上一次调用指纹相同才算“连续”；A→B→A 会从 1 重新计数
        await kv_store.set(last_key, fingerprint, ttl=_FINGERPRINT_TTL * 2)
        await kv_store.set(_key(session_id, fingerprint), "1", ttl=_FINGERPRINT_TTL)
        count = 1
    if count >= limit:
        return False, count
    return True, count


async def reset_fingerprint(session_id: str, fingerprint: str) -> None:
    await kv_store.delete(_key(session_id, fingerprint))
