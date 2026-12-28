"""语义工具推荐：根据自然语言任务描述，从已注册工具中排序推荐。

不依赖外部模型：复用语义缓存的字符 n-gram 特征向量（或配置的嵌入后端
不可用时的轻量向量），对「查询 × 工具名+描述+参数名」做余弦相似度排序，
并叠加关键词命中加权。它是 Agent 执行环「自动选工具」的基础，也是网关
相比传统 API 网关的 AI 原生能力之一。
"""
from __future__ import annotations

import json
import re
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from gateway.governance.semantic_cache import _cosine, _feature_hash
from gateway.models import ToolRegistry

_WORD_RE = re.compile(r"[A-Za-z0-9_\u4e00-\u9fff]{2,}")


def _tool_text(tool: ToolRegistry) -> str:
    names = ""
    try:
        schema = json.loads(tool.input_schema or "{}")
        props = schema.get("properties") if isinstance(schema, dict) else {}
        names = " ".join(str(k) for k in (props or {}).keys())
    except Exception:  # noqa: BLE001
        pass
    return " ".join([
        tool.name or "", tool.description or "", names,
        " ".join(str(x) for x in ("local" if (tool.server or "local") == "local" else tool.server,)),
    ])


def recommend_tools(
    db: Session,
    query: str,
    limit: int = 5,
    allowed: Optional[Iterable[str]] = None,
    min_score: float = 0.01,
) -> list[dict]:
    """返回按语义相似度排序的工具列表（最多 limit 个）。"""
    query = (query or "").strip()
    if not query:
        return []
    try:
        limit = max(1, min(int(limit or 5), 20))
    except (TypeError, ValueError):
        limit = 5
    allowed_set = set(allowed) if allowed else None
    tools = (
        db.query(ToolRegistry)
        .filter(ToolRegistry.enabled.is_(True), ToolRegistry.is_demo.is_(False))
        .all()
    )
    if allowed_set is not None:
        tools = [t for t in tools if t.name in allowed_set]

    qv = _feature_hash(query)
    q_tokens = {w.lower() for w in _WORD_RE.findall(query)}
    ranked: list[dict] = []
    for tool in tools:
        text = _tool_text(tool)
        try:
            sim = float(_cosine(qv, _feature_hash(text)))
        except Exception:  # noqa: BLE001
            sim = 0.0
        t_tokens = {w.lower() for w in _WORD_RE.findall(text)}
        overlap = len(q_tokens & t_tokens) / max(1, len(q_tokens))
        score = round(sim + 0.25 * overlap, 4)
        if score < min_score:
            continue
        ranked.append({
            "name": tool.name,
            "description": tool.description or "",
            "risk_level": tool.risk_level or "low",
            "server": tool.server or "local",
            "score": score,
            "similarity": round(sim, 4),
            "keyword_overlap": round(overlap, 4),
        })
    ranked.sort(key=lambda x: (-x["score"], x["name"]))
    return ranked[:limit]


def recommend_for_payload(
    db: Session,
    payload: dict,
    limit: int = 5,
    allowed: Optional[Iterable[str]] = None,
) -> list[dict]:
    """从 OpenAI 风格 messages 中提取最后一条用户文本并推荐工具。"""
    messages = payload.get("messages") or []
    query = ""
    for msg in reversed(messages):
        if not isinstance(msg, dict):
            continue
        if msg.get("role") not in ("user", "system"):
            continue
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            query = content
            break
        if isinstance(content, list):
            texts = [
                str(p.get("text") or "") for p in content
                if isinstance(p, dict) and p.get("type") in ("text", "input_text")
            ]
            if any(t.strip() for t in texts):
                query = "\n".join(texts)
                break
    return recommend_tools(db, query, limit=limit, allowed=allowed)
