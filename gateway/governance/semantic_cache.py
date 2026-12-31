"""语义缓存：面向语义相似重复请求的缓存引擎，与调度联动降本。

内置轻量模式：以字符 n-gram 特征哈希生成定长向量，计算余弦相似度判定
语义相近请求，零外部依赖；命中直接返回缓存响应（零上游调用），未命中由
调度器打分选通道执行，并将结果写回缓存。缓存命中率同时作为通道观测指标，
参与五维调度打分。

可选嵌入后端：配置 SEMANTIC_CACHE_EMBED_URL（OpenAI 兼容 /embeddings 接口）
后，向量改由外部嵌入服务生成，可显著提升深度同义改写（换词、句式变换）的
识别能力；嵌入服务不可用时自动回退到内置轻量特征，保证主链路不中断。
"""
import hashlib
import json
import logging
import math
import re
from typing import Optional

from gateway.config import settings
from gateway.store import kv_store

logger = logging.getLogger(__name__)

_DIM = 128
_INDEX_PREFIX = "semacache:index"
_VALUE_PREFIX = "semacache:v:"

# 进程内索引：记录所有缓存键（值存 kv_store；键过期后 get 返回 None 自动清理）
_INDEX: list[str] = []

# 嵌入向量进程内小缓存：避免相同文本反复调用嵌入服务
_EMBED_CACHE: dict[str, list[float]] = {}
_EMBED_CACHE_MAX = 1024


def _feature_hash(text: str, dim: int = _DIM) -> list[float]:
    """字符 n-gram 特征哈希：将文本映射为定长稀疏向量（L2 归一化）。"""
    vec = [0.0] * dim
    grams = set()
    norm_text = "".join(text.split()).lower()
    for n in (1, 2, 3):
        for i in range(max(1, len(norm_text) - n + 1)):
            grams.add(norm_text[i : i + n])
    for gram in grams:
        h = int(hashlib.md5(gram.encode("utf-8"), usedforsecurity=False).hexdigest()[:8], 16)
        idx = h % dim
        sign = 1.0 if h & 0x80000000 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=False))


def embedding_enabled() -> bool:
    """是否启用外部嵌入后端（配置了兼容 /embeddings 的接口地址）。"""
    return bool(settings.semantic_cache_embed_url)


async def _embed(text: str) -> list[float]:
    """调用外部嵌入服务获取文本向量（OpenAI 兼容 /embeddings 协议）。"""
    if text in _EMBED_CACHE:
        return _EMBED_CACHE[text]

    url = settings.semantic_cache_embed_url.rstrip("/") + "/embeddings"
    if settings.ssrf_protection_enabled:
        from gateway.security.ssrf import SsrfBlocked, assert_url_allowed

        try:
            assert_url_allowed(url)
        except SsrfBlocked as exc:
            # 不把目标地址写入日志/告警
            raise ValueError("嵌入服务地址被 SSRF 防护拦截") from exc
    headers = {"Content-Type": "application/json"}
    if settings.semantic_cache_embed_api_key:
        headers["Authorization"] = f"Bearer {settings.semantic_cache_embed_api_key}"
    payload = {
        "model": settings.semantic_cache_embed_model or "text-embedding-3-small",
        "input": [text],
    }
    try:
        from gateway.security.pinned_http import pinned_async_client

        async with pinned_async_client(
            timeout=settings.semantic_cache_embed_timeout, follow_redirects=False
        ) as client:
            resp = await client.post(url, headers=headers, json=payload)
        if 300 <= resp.status_code < 400:
            raise ValueError("嵌入服务返回重定向，安全策略不跟随")
        resp.raise_for_status()
        data = resp.json()
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001 - 不把底层 URL/网络细节写入日志
        raise ValueError("嵌入服务请求失败") from exc
    vec = data["data"][0]["embedding"]
    if len(_EMBED_CACHE) >= _EMBED_CACHE_MAX:
        _EMBED_CACHE.pop(next(iter(_EMBED_CACHE)))
    _EMBED_CACHE[text] = vec
    return vec


async def _vectorize(prompt: str) -> list[float]:
    """按配置选择向量来源：嵌入后端优先，失败回退轻量特征。"""
    if embedding_enabled():
        try:
            return await _embed(prompt)
        except Exception as exc:  # noqa: BLE001
            logger.warning("[semantic-cache] 嵌入服务不可用，回退内置特征：%s", exc)
    return _feature_hash(prompt)


def _text_key(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_prompt(payload: dict) -> str:
    """提取请求的语义主体（用户消息或 prompt 文本）。"""
    messages = payload.get("messages")
    if isinstance(messages, list):
        parts = []
        for msg in messages:
            content = msg.get("content")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text":
                        parts.append(str(part.get("text", "")))
        if parts:
            return " | ".join(parts)
    prompt = payload.get("prompt")
    if isinstance(prompt, str):
        return prompt
    return ""


def _temperature_is_zero(payload: dict) -> bool:
    raw = payload.get("temperature", 1.0)
    if raw is None or raw == "":
        raw = 0.0
    try:
        return float(raw) == 0.0
    except (TypeError, ValueError):
        return False


def _semantic_scope(payload: dict, namespace: str) -> str:
    """语义缓存隔离域：调用方 namespace + model + system/格式/采样参数指纹。

    防止同一句话问不同模型、不同 system prompt 或不同 response_format 时互相串答。
    """
    model = str(payload.get("model") or "")
    systems: list[str] = []
    messages = payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict) and msg.get("role") == "system":
                content = msg.get("content")
                if isinstance(content, str):
                    systems.append(content)
                elif isinstance(content, list):
                    systems.extend(
                        str(p.get("text", "")) for p in content
                        if isinstance(p, dict) and p.get("type") == "text"
                    )
    sys_text = "\n".join(systems) or str(payload.get("system") or "")
    extra = {
        "model": model,
        "system": sys_text,
        "response_format": payload.get("response_format"),
        "temperature": payload.get("temperature", 1.0),
        "top_p": payload.get("top_p"),
        "max_tokens": payload.get("max_tokens"),
        "tools_none": not (payload.get("tools") or payload.get("tool_choice")),
    }
    digest = _text_key(json.dumps(extra, sort_keys=True, ensure_ascii=False, default=str))[:24]
    return f"{namespace}|sem:{digest}"


def _numeric_entities(text: str) -> set[str]:
    """订单号/ID/金额等数字实体：近似问句里数字不同时不得共享缓存答案。"""
    return set(re.findall(r"\d+", text or ""))


def is_semantic_cacheable(payload: dict) -> bool:
    """语义缓存仅对确定性请求生效，避免随机响应被错误复用。"""
    if not settings.semantic_cache_enabled:
        return False
    if payload.get("stream"):
        return False
    # 带工具定义的请求可能在响应中生成 tool_calls；不跨请求复用。
    if payload.get("tools") or payload.get("tool_choice"):
        return False
    if payload.get("use_cache"):
        return True
    return _temperature_is_zero(payload)


class SemanticCache:
    def __init__(self) -> None:
        self._index: set[str] = set(_INDEX)

    async def search(self, payload: dict, namespace: str = "") -> tuple[bool, Optional[dict]]:
        """按语义相似度检索缓存。返回 (是否命中, 响应数据)。"""
        prompt = _extract_prompt(payload)
        if not prompt:
            return False, None
        scope = _semantic_scope(payload, namespace)
        prompt_entities = _numeric_entities(prompt)
        vec = await _vectorize(prompt)
        best_sim = 0.0
        best_key: Optional[str] = None
        best_entry: Optional[dict] = None
        stale: list[str] = []
        prefix = f"{scope}:"
        for key in self._index:
            if not key.startswith(prefix):
                continue
            raw = await kv_store.get(f"{_VALUE_PREFIX}{key}")
            if raw is None:
                stale.append(key)
                continue
            entry = json.loads(raw)
            if not isinstance(entry, dict):
                stale.append(key)
                continue
            if _numeric_entities(str(entry.get("prompt") or "")) != prompt_entities:
                continue
            cand = entry.get("vec") or []
            if len(cand) != len(vec):
                # 轻量特征与嵌入向量维度不同，跳过不可比条目
                continue
            sim = _cosine(vec, cand)
            if sim > best_sim:
                best_sim = sim
                best_key = key
                best_entry = entry
        for key in stale:
            self._index.discard(key)
        if best_key is not None and best_entry is not None and best_sim >= settings.semantic_cache_threshold:
            return True, best_entry
        return False, None

    async def store(self, payload: dict, data: dict, channel_id: Optional[str] = None,
                    namespace: str = "") -> None:
        """写入语义缓存：语义主体 -> 响应数据 + 向量 + 来源通道。"""
        prompt = _extract_prompt(payload)
        if not prompt:
            return
        scope = _semantic_scope(payload, namespace)
        key = _text_key(prompt)
        key = f"{scope}:{key}"
        entry = {
            "vec": await _vectorize(prompt),
            "data": data,
            "channel_id": channel_id,
            "prompt": prompt,
        }
        await kv_store.set(
            f"{_VALUE_PREFIX}{key}",
            json.dumps(entry, ensure_ascii=False),
            settings.semantic_cache_ttl,
        )
        if key not in self._index:
            self._index.add(key)

    def clear(self) -> None:
        """清空索引（涉密等级/模式变化时调用；旧值按 TTL 自然过期）。"""
        self._index.clear()

    async def hit_rate(self, channel_id: str) -> float:
        """通道历史语义缓存命中率（滑动加权），用于调度打分。"""
        hits = int(await kv_store.get(f"semahit:{channel_id}") or 0)
        total = int(await kv_store.get(f"semacall:{channel_id}") or 0)
        if total == 0:
            return 0.0
        return round(hits / total, 4)

    async def record(self, channel_id: str, hit: bool) -> None:
        if hit:
            await kv_store.incr(f"semahit:{channel_id}", ttl=None)
        await kv_store.incr(f"semacall:{channel_id}", ttl=None)


semantic_cache = SemanticCache()
