"""协议翻译公共工具：ID、SSE 编码、Token 估算、内容块解析。"""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any, Iterable, Optional

_CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def new_id(prefix: str) -> str:
    """生成带前缀的随机 ID（resp_/msg_/fc_/toolu_ 等）。"""
    return f"{prefix}_{uuid.uuid4().hex[:24]}"


def now_ts() -> int:
    return int(time.time())


def estimate_tokens(text: str) -> int:
    """轻量 Token 估算：中文按字、英文按词，避免引入 tokenizer 依赖。

    仅用于上游未回传 usage 的兜底计量与 count_tokens 兼容端点；
    精度不追求与厂商 tokenizer 完全一致，但量级稳定、可审计。
    """
    if not text:
        return 0
    cjk = len(_CJK_RE.findall(text))
    words = len(_WORD_RE.findall(text))
    # 标点/空白按 1 token / 12 字符近似
    other = max(0, len(text) - cjk - sum(len(w) for w in _WORD_RE.findall(text)))
    return max(1, cjk + int(words * 1.3) + other // 12)


def text_of(content: Any) -> str:
    """从字符串或多模态内容块中提取纯文本。"""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else str(content)
    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, dict):
            if isinstance(block.get("text"), str):
                parts.append(block["text"])
            elif isinstance(block.get("content"), str):
                parts.append(block["content"])
    return "\n".join(parts)


def messages_text(messages: Iterable[dict]) -> str:
    """把 messages 拼成用于 token 估算的文本。"""
    chunks: list[str] = []
    for msg in messages or []:
        if not isinstance(msg, dict):
            continue
        chunks.append(text_of(msg.get("content")))
        for tool_call in msg.get("tool_calls") or []:
            fn = (tool_call or {}).get("function") or {}
            chunks.append(str(fn.get("name") or ""))
            chunks.append(str(fn.get("arguments") or ""))
    return "\n".join(c for c in chunks if c)


def sse(event: Optional[str], payload: Any) -> str:
    """编码一条 SSE 消息（事件名可选，data 必填，以空行结束）。"""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if event:
        return f"event: {event}\ndata: {body}\n\n"
    return f"data: {body}\n\n"


def sse_data(payload: Any) -> str:
    return sse(None, payload)


def parse_sse_line(line: str) -> Optional[dict]:
    """解析上游 OpenAI 风格 SSE 行；非 data 行或 [DONE] 返回 None。"""
    if not line:
        return None
    text = line.strip()
    if text.startswith("data:"):
        text = text[5:].strip()
    if not text or text == "[DONE]":
        return None
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def usage_from_chat(data: dict) -> tuple[int, int]:
    """从 Chat Completions 响应中取 (输入 tokens, 输出 tokens)。"""
    usage = data.get("usage") or {}
    try:
        prompt = int(usage.get("prompt_tokens") or 0)
    except (TypeError, ValueError):
        prompt = 0
    completion = usage.get("completion_tokens")
    if completion is None and usage.get("total_tokens") is not None:
        try:
            completion = int(usage.get("total_tokens") or 0) - prompt
        except (TypeError, ValueError):
            completion = 0
    try:
        completion = int(completion or 0)
    except (TypeError, ValueError):
        completion = 0
    return max(0, prompt), max(0, completion)


def json_or_raw(value: Any) -> Any:
    """把工具参数 JSON 字符串解析为对象；解析失败保留原始字符串。"""
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return {} if value is None else value
    stripped = value.strip()
    if not stripped:
        return {}
    try:
        return json.loads(stripped)
    except (ValueError, TypeError):
        return {"_raw": value}


def content_blocks(content: Any) -> list[dict]:
    """把 Anthropic/Responses 风格内容统一成块列表。"""
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    if isinstance(content, list):
        return [b for b in content if isinstance(b, dict)]
    return []


def first_choice(data: dict) -> tuple[dict, dict]:
    """返回 (choice, message)，缺失时给空对象，避免调用方到处判空。"""
    choices = data.get("choices") if isinstance(data, dict) else None
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        choice = choices[0]
        message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
        return choice, message
    return {}, {}


def sse_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    }
