"""智能缓存：按请求内容特征去重，缓存高频重复请求结果。

仅对幂等、确定性的请求（temperature=0 或显式开启）缓存，
避免把随机性响应错误复用。
"""
import hashlib
import json
from typing import Any, Optional

from gateway.config import settings
from gateway.store import kv_store


class ResponseCache:
    @staticmethod
    def _canonical(payload: dict) -> str:
        """剔除易变字段后做稳定序列化。"""
        body = {k: v for k, v in payload.items() if k not in ("stream", "user", "request_id")}
        return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def key_for(self, payload: dict, scope: str = "") -> str:
        """生成缓存键。scope 必须包含租户/应用/Agent 等隔离维度。

        v1.5：仅对 payload 取哈希会在多租户/多 Agent 下串缓存；这里把
        scope 一并纳入摘要，调用方不能省略（见 pipeline._cache_scope）。
        """
        material = (scope + "\n" if scope else "") + self._canonical(payload)
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
        return f"cache:{digest}"

    @staticmethod
    def is_cacheable(payload: dict) -> bool:
        if not settings.cache_enabled:
            return False
        if payload.get("stream"):
            return False
        # 带工具定义的请求可能在响应中生成 tool_calls；不跨请求复用。
        if payload.get("tools") or payload.get("tool_choice"):
            return False
        # 显式要求缓存，或温度为 0 的确定性请求
        if payload.get("use_cache"):
            return True
        raw = payload.get("temperature", 1.0)
        if raw is None or raw == "":
            raw = 0.0
        try:
            return float(raw) == 0.0
        except (TypeError, ValueError):
            return False

    async def get(self, key: str) -> Optional[Any]:
        raw = await kv_store.get(key)
        return json.loads(raw) if raw else None

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        await kv_store.set(key, json.dumps(value, ensure_ascii=False), ttl or settings.cache_ttl)
