"""Anthropic Messages API ⇄ 内部 Chat Completions 翻译。

覆盖 Claude Code / Anthropic SDK 最常用的子集：
- 非流式消息、system、多模态 image/base64/url；
- tool_use / tool_result 工具往返；
- SSE 事件族 message_start / content_block_* / message_delta / message_stop；
- count_tokens 估算。

不在翻译层处理的 Anthropic 特性（thinking、cache_control、citations、
batch、files）按“忽略但保留请求其余字段”的方式降级，避免 500。
"""
from __future__ import annotations

import json
from typing import Any, Optional

from gateway.protocols.common import (
    content_blocks,
    estimate_tokens,
    first_choice,
    json_or_raw,
    messages_text,
    new_id,
    sse,
    text_of,
    usage_from_chat,
)

_STOP_REASON_MAP = {
    "stop": "end_turn",
    "length": "max_tokens",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
    "content_filter": "refusal",
    "null": "end_turn",
}


# ----------------------------------------------------------------------
# 请求：Anthropic Messages -> Chat Completions
# ----------------------------------------------------------------------
def _system_text(system: Any) -> str:
    if isinstance(system, str):
        return system
    if isinstance(system, list):
        return "\n".join(
            str(b.get("text") or "")
            for b in system
            if isinstance(b, dict) and b.get("text")
        )
    return ""


def _image_block(block: dict) -> Optional[dict]:
    source = block.get("source") or {}
    if not isinstance(source, dict):
        return None
    if source.get("type") == "base64":
        media = source.get("media_type") or "image/png"
        data = source.get("data") or ""
        if not data:
            return None
        return {
            "type": "image_url",
            "image_url": {"url": f"data:{media};base64,{data}"},
        }
    if source.get("type") == "url" and source.get("url"):
        return {"type": "image_url", "image_url": {"url": source["url"]}}
    return None


def _user_content(content: Any) -> Any:
    """用户消息内容：纯文本保留字符串，含图片时返回 OpenAI 多模态数组。"""
    if isinstance(content, str):
        return content
    blocks = content_blocks(content)
    if not blocks:
        return ""
    parts: list[dict] = []
    for block in blocks:
        kind = block.get("type")
        if kind in ("text", "input_text"):
            parts.append({"type": "text", "text": str(block.get("text") or "")})
        elif kind == "image":
            image = _image_block(block)
            if image:
                parts.append(image)
        elif kind == "document":
            # 文档块降级为文本提示，避免静默丢失
            parts.append({"type": "text", "text": text_of(block.get("source") or block)})
    if not parts:
        return ""
    if all(p["type"] == "text" for p in parts):
        return "\n".join(p["text"] for p in parts)
    return parts


def _tool_result_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks = []
        for block in content:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    chunks.append(str(block.get("text") or ""))
                elif block.get("type") == "image":
                    chunks.append("[image]")
                else:
                    chunks.append(json.dumps(block, ensure_ascii=False))
            else:
                chunks.append(str(block))
        return "\n".join(chunks)
    return "" if content is None else str(content)


def _messages_to_chat(messages: Any) -> list[dict]:
    out: list[dict] = []
    for msg in messages or []:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user")
        content = msg.get("content")

        if role == "assistant":
            text_parts: list[str] = []
            tool_calls: list[dict] = []
            for block in content_blocks(content):
                kind = block.get("type")
                if kind == "text":
                    text_parts.append(str(block.get("text") or ""))
                elif kind == "tool_use":
                    tool_calls.append({
                        "id": str(block.get("id") or new_id("call")),
                        "type": "function",
                        "function": {
                            "name": str(block.get("name") or ""),
                            "arguments": json.dumps(
                                block.get("input") or {}, ensure_ascii=False
                            ),
                        },
                    })
                elif kind == "thinking" and block.get("thinking"):
                    text_parts.append(str(block["thinking"]))
            assistant: dict[str, Any] = {
                "role": "assistant",
                "content": "\n".join(text_parts) if text_parts else None,
            }
            if tool_calls:
                assistant["tool_calls"] = tool_calls
            out.append(assistant)
            continue

        if role == "user":
            tool_messages: list[dict] = []
            for block in content_blocks(content):
                if block.get("type") == "tool_result":
                    tool_messages.append({
                        "role": "tool",
                        "tool_call_id": str(block.get("tool_use_id") or ""),
                        "content": _tool_result_content(block.get("content")),
                    })
            if tool_messages:
                out.extend(tool_messages)
                # 同一 user 消息里可能同时有文本补充
                text_only = [
                    b for b in content_blocks(content)
                    if b.get("type") in ("text", "image")
                ]
                if text_only:
                    out.append({"role": "user", "content": _user_content(text_only)})
                continue
            out.append({"role": "user", "content": _user_content(content)})
            continue

        out.append({"role": role, "content": _user_content(content)})
    return out


def _tools_to_chat(tools: Any) -> list[dict]:
    out: list[dict] = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name")
        if not name:
            continue
        out.append({
            "type": "function",
            "function": {
                "name": str(name),
                "description": str(tool.get("description") or ""),
                "parameters": tool.get("input_schema")
                or {"type": "object", "properties": {}},
            },
        })
    return out


def _tool_choice_to_chat(choice: Any, has_tools: bool) -> Any:
    if not has_tools:
        return None
    if choice is None:
        return "auto"
    if isinstance(choice, str):
        return choice
    if not isinstance(choice, dict):
        return "auto"
    kind = choice.get("type")
    if kind == "auto":
        return "auto"
    if kind == "any":
        return "required"
    if kind == "none":
        return "none"
    if kind == "tool" and choice.get("name"):
        return {"type": "function", "function": {"name": choice["name"]}}
    return "auto"


def _output_format_to_response_format(text_cfg: Any) -> Optional[dict]:
    if not isinstance(text_cfg, dict):
        return None
    fmt = text_cfg.get("format")
    if not isinstance(fmt, dict):
        return None
    kind = fmt.get("type")
    if kind == "json_schema":
        schema = fmt.get("schema") or {}
        return {
            "type": "json_schema",
            "json_schema": {
                "name": str(fmt.get("name") or "response"),
                "schema": schema,
                "strict": bool(fmt.get("strict", False)),
            },
        }
    if kind == "json_object":
        return {"type": "json_object"}
    return None


def messages_to_chat(payload: dict) -> dict:
    """把 Anthropic Messages 请求翻译成 OpenAI Chat Completions 请求。"""
    chat: dict[str, Any] = {
        "messages": _messages_to_chat(payload.get("messages")),
    }
    if payload.get("model"):
        chat["model"] = payload["model"]
    system = _system_text(payload.get("system"))
    if system:
        chat["messages"] = [{"role": "system", "content": system}] + chat["messages"]

    max_tokens = payload.get("max_tokens")
    if max_tokens is not None:
        chat["max_tokens"] = int(max_tokens)
    for key in ("temperature", "top_p"):
        if payload.get(key) is not None:
            chat[key] = payload[key]
    stop = payload.get("stop_sequences")
    if stop:
        chat["stop"] = stop
    user = (payload.get("metadata") or {}).get("user_id")
    if user:
        chat["user"] = str(user)

    tools = _tools_to_chat(payload.get("tools"))
    if tools:
        chat["tools"] = tools
        tool_choice = _tool_choice_to_chat(payload.get("tool_choice"), True)
        if tool_choice is not None:
            chat["tool_choice"] = tool_choice
        if payload.get("parallel_tool_use") is not None:
            chat["parallel_tool_calls"] = bool(payload["parallel_tool_use"])

    response_format = _output_format_to_response_format(payload.get("output_format"))
    if response_format:
        chat["response_format"] = response_format

    # 内部路由参数：允许 Anthropic 客户端用 metadata 携带 strategy/scenario
    meta = payload.get("metadata") or {}
    if isinstance(meta, dict):
        for key in ("strategy", "scenario"):
            if meta.get(key):
                chat[key] = meta[key]

    chat["stream"] = bool(payload.get("stream"))
    return chat


# ----------------------------------------------------------------------
# 响应：Chat Completions -> Anthropic Message
# ----------------------------------------------------------------------
def _finish_reason(choice: dict) -> str:
    return _STOP_REASON_MAP.get(str(choice.get("finish_reason") or "stop"), "end_turn")


def chat_to_messages(data: dict, request: Optional[dict] = None) -> dict:
    """把归一化 Chat Completions 响应翻译成 Anthropic Message。"""
    request = request or {}
    choice, message = first_choice(data)
    content: list[dict] = []

    text = message.get("content")
    if isinstance(text, str) and text.strip():
        content.append({"type": "text", "text": text})

    for tool_call in message.get("tool_calls") or []:
        if not isinstance(tool_call, dict):
            continue
        fn = tool_call.get("function") or {}
        content.append({
            "type": "tool_use",
            "id": str(tool_call.get("id") or new_id("toolu")),
            "name": str(fn.get("name") or ""),
            "input": json_or_raw(fn.get("arguments")),
        })

    if not content:
        content = [{"type": "text", "text": ""}]

    prompt_tokens, completion_tokens = usage_from_chat(data)
    model = request.get("model")
    if not model or model == "auto":
        model = data.get("model") or ""
    return {
        "id": new_id("msg"),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": _finish_reason(choice),
        "stop_sequence": None,
        "usage": {
            "input_tokens": prompt_tokens,
            "output_tokens": completion_tokens,
        },
    }


def count_input_tokens(payload: dict) -> int:
    """近似 count_tokens：system + messages + tools 的文本估算。"""
    chat = messages_to_chat(payload)
    text = messages_text(chat.get("messages") or [])
    for tool in chat.get("tools") or []:
        fn = tool.get("function") or {}
        text += "\n" + str(fn.get("name") or "") + "\n" + json.dumps(
            fn.get("parameters") or {}, ensure_ascii=False
        )
    return max(1, estimate_tokens(text))


# ----------------------------------------------------------------------
# 流式：OpenAI chunk -> Anthropic SSE event
# ----------------------------------------------------------------------
class MessagesStreamTranslator:
    """把 OpenAI Chat Completions 流式 chunk 增量翻译为 Anthropic 事件。"""

    def __init__(self, request: Optional[dict] = None, input_tokens: int = 0):
        self.request = request or {}
        self.input_tokens = input_tokens
        self.message_id = new_id("msg")
        self.model = self.request.get("model") if self.request.get("model") != "auto" else ""
        self.started = False
        self.next_index = 0
        self.text_index: Optional[int] = None
        self.text_closed = False
        self.text_parts: list[str] = []
        self.tool_blocks: dict[int, dict] = {}
        self.stop_reason: Optional[str] = None
        self.output_tokens: Optional[int] = None
        self.finish_reason: Optional[str] = None

    def _message(self, usage: Optional[dict] = None) -> dict:
        return {
            "id": self.message_id,
            "type": "message",
            "role": "assistant",
            "model": self.model,
            "content": [],
            "stop_reason": None,
            "stop_sequence": None,
            "usage": usage or {"input_tokens": self.input_tokens, "output_tokens": 0},
        }

    def start(self) -> list[str]:
        """会话开始：message_start + ping。"""
        if self.started:
            return []
        self.started = True
        return [
            sse("message_start", {
                "type": "message_start",
                "message": self._message(),
            }),
            sse("ping", {"type": "ping"}),
        ]

    def _start_text_block(self) -> list[str]:
        if self.text_index is not None:
            return []
        index = self.next_index
        self.next_index += 1
        self.text_index = index
        return [sse("content_block_start", {
            "type": "content_block_start",
            "index": index,
            "content_block": {"type": "text", "text": ""},
        })]

    def feed(self, chunk: dict) -> list[str]:
        """处理一个 OpenAI chunk，返回要转发的事件列表。"""
        events: list[str] = []
        if not self.started:
            events.extend(self.start())

        usage = chunk.get("usage") or {}
        if isinstance(usage, dict):
            if usage.get("prompt_tokens"):
                self.input_tokens = int(usage["prompt_tokens"])
            if usage.get("completion_tokens") is not None:
                self.output_tokens = int(usage["completion_tokens"])

        choices = chunk.get("choices") or []
        if not choices:
            return events
        choice = choices[0] or {}
        delta = choice.get("delta") or {}

        text = delta.get("content")
        if isinstance(text, str) and text and not self.text_closed:
            events.extend(self._start_text_block())
            self.text_parts.append(text)
            events.append(sse("content_block_delta", {
                "type": "content_block_delta",
                "index": self.text_index,
                "delta": {"type": "text_delta", "text": text},
            }))

        tool_deltas = delta.get("tool_calls") or []
        if tool_deltas and self.text_index is not None and not self.text_closed:
            # Anthropic 内容块是顺序的：工具块开始前先关闭文本块
            self.text_closed = True
            events.append(sse("content_block_stop", {
                "type": "content_block_stop",
                "index": self.text_index,
            }))

        for tool_call in tool_deltas:
            if not isinstance(tool_call, dict):
                continue
            try:
                idx = int(tool_call.get("index", 0))
            except (TypeError, ValueError):
                idx = 0
            fn = tool_call.get("function") or {}
            state = self.tool_blocks.get(idx)
            if state is None:
                block_index = self.next_index
                self.next_index += 1
                state = {
                    "block_index": block_index,
                    "id": str(tool_call.get("id") or new_id("toolu")),
                    "name": str(fn.get("name") or ""),
                    "arguments": "",
                }
                self.tool_blocks[idx] = state
                events.append(sse("content_block_start", {
                    "type": "content_block_start",
                    "index": block_index,
                    "content_block": {
                        "type": "tool_use",
                        "id": state["id"],
                        "name": state["name"],
                        "input": {},
                    },
                }))
            if fn.get("name") and not state["name"]:
                state["name"] = str(fn["name"])
            args = fn.get("arguments")
            if isinstance(args, str) and args:
                state["arguments"] += args
                events.append(sse("content_block_delta", {
                    "type": "content_block_delta",
                    "index": state["block_index"],
                    "delta": {"type": "input_json_delta", "partial_json": args},
                }))

        reason = choice.get("finish_reason")
        if reason:
            self.finish_reason = str(reason)
            self.stop_reason = _STOP_REASON_MAP.get(str(reason), "end_turn")
        return events

    def finish(self) -> list[str]:
        """收尾：关闭内容块、message_delta、message_stop。"""
        events: list[str] = []
        if not self.started:
            events.extend(self.start())

        if self.text_index is None and not self.tool_blocks:
            events.extend(self._start_text_block())

        if self.text_index is not None and not self.text_closed:
            self.text_closed = True
            events.append(sse("content_block_stop", {
                "type": "content_block_stop",
                "index": self.text_index,
            }))

        for state in sorted(self.tool_blocks.values(), key=lambda s: s["block_index"]):
            events.append(sse("content_block_stop", {
                "type": "content_block_stop",
                "index": state["block_index"],
            }))

        output_tokens = self.output_tokens
        if output_tokens is None:
            output_tokens = estimate_tokens(
                "".join(self.text_parts)
                + "".join(s["arguments"] for s in self.tool_blocks.values())
            )
        events.append(sse("message_delta", {
            "type": "message_delta",
            "delta": {
                "stop_reason": self.stop_reason or "end_turn",
                "stop_sequence": None,
            },
            "usage": {"output_tokens": output_tokens},
        }))
        events.append(sse("message_stop", {"type": "message_stop"}))
        return events

    def error(self, message: str, error_type: str = "api_error") -> str:
        return sse("error", {
            "type": "error",
            "error": {"type": error_type, "message": message},
        })

    @property
    def usage(self) -> tuple[int, int]:
        out = self.output_tokens
        if out is None:
            out = estimate_tokens(
                "".join(self.text_parts)
                + "".join(s["arguments"] for s in self.tool_blocks.values())
            )
        return self.input_tokens, int(out)
