"""OpenAI Responses API ⇄ 内部 Chat Completions 翻译。

覆盖 OpenAI Agents SDK / 新版 OpenAI SDK 常用子集：
- input 字符串或消息项、instructions、function tools、tool_choice；
- 非流式 output（message + function_call）与 usage 细节；
- SSE 语义事件：response.created / output_item.added /
  output_text.delta / response.completed 等；
- previous_response_id 的服务端会话状态由 pipeline 负责持久化，
  本模块只负责协议形状。

内置工具（web_search/file_search/computer_use）与 background 模式
不在本版本范围：请求中出现时忽略并记录，不阻断主流程。
"""
from __future__ import annotations

import json
from typing import Any, Optional

from gateway.protocols.common import (
    content_blocks,
    estimate_tokens,
    first_choice,
    messages_text,
    new_id,
    now_ts,
    sse,
    text_of,
    usage_from_chat,
)


# ----------------------------------------------------------------------
# 请求：Responses -> Chat Completions
# ----------------------------------------------------------------------
def _input_image(block: dict) -> Optional[dict]:
    url = block.get("image_url")
    if isinstance(url, dict):
        url = url.get("url")
    if not url:
        return None
    return {"type": "image_url", "image_url": {"url": str(url)}}


def _content_to_chat(content: Any) -> Any:
    if isinstance(content, str):
        return content
    blocks = content_blocks(content)
    if not blocks:
        return ""
    parts: list[dict] = []
    for block in blocks:
        kind = block.get("type")
        if kind in ("input_text", "output_text", "text", "summary_text"):
            parts.append({"type": "text", "text": str(block.get("text") or "")})
        elif kind in ("input_image", "image_url"):
            image = _input_image(block)
            if image:
                parts.append(image)
        elif kind == "input_file":
            parts.append({
                "type": "text",
                "text": f"[file:{block.get('filename') or block.get('file_id') or ''}]",
            })
    if not parts:
        return ""
    if all(p["type"] == "text" for p in parts):
        return "\n".join(p["text"] for p in parts)
    return parts


def _history_messages(payload: dict) -> list[dict]:
    raw = payload.get("input")
    messages: list[dict] = []

    instructions = payload.get("instructions")
    if isinstance(instructions, str) and instructions.strip():
        messages.append({"role": "system", "content": instructions})

    if isinstance(raw, str):
        messages.append({"role": "user", "content": raw})
        return messages
    if not isinstance(raw, list):
        return messages

    for item in raw:
        if not isinstance(item, dict):
            if isinstance(item, str):
                messages.append({"role": "user", "content": item})
            continue
        kind = item.get("type")

        if kind == "function_call_output":
            messages.append({
                "role": "tool",
                "tool_call_id": str(item.get("call_id") or ""),
                "content": text_of(item.get("output")),
            })
            continue

        if kind == "function_call":
            messages.append({
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": str(item.get("call_id") or item.get("id") or new_id("call")),
                    "type": "function",
                    "function": {
                        "name": str(item.get("name") or ""),
                        "arguments": str(item.get("arguments") or "{}"),
                    },
                }],
            })
            continue

        if kind in ("message", None) and item.get("role"):
            role = str(item.get("role"))
            if role == "developer":
                role = "system"
            content = _content_to_chat(item.get("content"))
            if role == "assistant":
                messages.append({"role": "assistant", "content": content})
            elif role == "system":
                messages.append({"role": "system", "content": content})
            else:
                messages.append({"role": "user", "content": content})
            continue

        # reasoning / item_reference / 其他内置项：忽略
    return messages


def _tools_to_chat(tools: Any) -> list[dict]:
    out: list[dict] = []
    for tool in tools or []:
        if not isinstance(tool, dict):
            continue
        if tool.get("type") != "function":
            # 内置工具（web_search 等）暂不支持，忽略
            continue
        name = tool.get("name") or (tool.get("function") or {}).get("name")
        if not name:
            continue
        fn = tool.get("function") if isinstance(tool.get("function"), dict) else tool
        out.append({
            "type": "function",
            "function": {
                "name": str(name),
                "description": str(fn.get("description") or ""),
                "parameters": fn.get("parameters")
                or {"type": "object", "properties": {}},
                **({"strict": bool(fn["strict"])} if fn.get("strict") is not None else {}),
            },
        })
    return out


def _tool_choice_to_chat(choice: Any, has_tools: bool) -> Any:
    if not has_tools:
        return None
    if choice is None:
        return "auto"
    if isinstance(choice, str):
        return choice if choice in ("auto", "none", "required") else "auto"
    if not isinstance(choice, dict):
        return "auto"
    kind = choice.get("type")
    if kind in ("auto", "none", "required"):
        return kind
    if kind == "function" and choice.get("name"):
        return {"type": "function", "function": {"name": choice["name"]}}
    return "auto"


def _text_format(payload: dict) -> Optional[dict]:
    text_cfg = payload.get("text")
    if not isinstance(text_cfg, dict):
        return None
    fmt = text_cfg.get("format")
    if not isinstance(fmt, dict):
        return None
    kind = fmt.get("type")
    if kind == "json_schema":
        return {
            "type": "json_schema",
            "json_schema": {
                "name": str(fmt.get("name") or "response"),
                "schema": fmt.get("schema") or {},
                "strict": bool(fmt.get("strict", False)),
            },
        }
    if kind == "json_object":
        return {"type": "json_object"}
    return None


def response_to_chat(payload: dict) -> dict:
    """把 Responses API 请求翻译成 Chat Completions 请求。"""
    chat: dict[str, Any] = {"messages": _history_messages(payload)}
    if payload.get("model"):
        chat["model"] = payload["model"]

    max_out = payload.get("max_output_tokens")
    if max_out is not None:
        chat["max_tokens"] = int(max_out)
    for key in ("temperature", "top_p"):
        if payload.get(key) is not None:
            chat[key] = payload[key]
    if payload.get("user"):
        chat["user"] = str(payload["user"])

    tools = _tools_to_chat(payload.get("tools"))
    if tools:
        chat["tools"] = tools
        tool_choice = _tool_choice_to_chat(payload.get("tool_choice"), True)
        if tool_choice is not None:
            chat["tool_choice"] = tool_choice
        if payload.get("parallel_tool_calls") is not None:
            chat["parallel_tool_calls"] = bool(payload["parallel_tool_calls"])

    response_format = _text_format(payload)
    if response_format:
        chat["response_format"] = response_format

    reasoning = payload.get("reasoning")
    if isinstance(reasoning, dict) and reasoning.get("effort"):
        chat["reasoning_effort"] = reasoning["effort"]

    if isinstance(payload.get("metadata"), dict):
        meta = payload["metadata"]
        for key in ("strategy", "scenario"):
            if meta.get(key):
                chat[key] = meta[key]

    chat["stream"] = bool(payload.get("stream"))
    return chat


# ----------------------------------------------------------------------
# 响应：Chat Completions -> Response
# ----------------------------------------------------------------------
def _status_from_finish(choice: dict) -> tuple[str, Optional[dict]]:
    reason = str(choice.get("finish_reason") or "stop")
    if reason == "length":
        return "incomplete", {"reason": "max_output_tokens"}
    if reason == "content_filter":
        return "incomplete", {"reason": "content_filter"}
    return "completed", None


def chat_to_response(data: dict, request: Optional[dict] = None) -> dict:
    """把归一化 Chat Completions 响应翻译成 Responses API Response。"""
    request = request or {}
    choice, message = first_choice(data)
    status, incomplete = _status_from_finish(choice)

    output: list[dict] = []
    text = message.get("content")
    if isinstance(text, str) and text.strip():
        output.append({
            "type": "message",
            "id": new_id("msg"),
            "status": "completed",
            "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}],
        })

    for tool_call in message.get("tool_calls") or []:
        if not isinstance(tool_call, dict):
            continue
        fn = tool_call.get("function") or {}
        output.append({
            "type": "function_call",
            "id": new_id("fc"),
            "call_id": str(tool_call.get("id") or new_id("call")),
            "name": str(fn.get("name") or ""),
            "arguments": str(fn.get("arguments") or "{}"),
            "status": "completed",
        })

    if not output:
        output.append({
            "type": "message",
            "id": new_id("msg"),
            "status": "completed",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "", "annotations": []}],
        })

    prompt_tokens, completion_tokens = usage_from_chat(data)
    model = request.get("model")
    if not model or model == "auto":
        model = data.get("model") or ""
    return {
        "id": new_id("resp"),
        "object": "response",
        "created_at": now_ts(),
        "status": status,
        "error": None,
        "incomplete_details": incomplete,
        "instructions": request.get("instructions"),
        "max_output_tokens": request.get("max_output_tokens"),
        "model": model,
        "output": output,
        "output_text": text if isinstance(text, str) else "",
        "parallel_tool_calls": bool(request.get("parallel_tool_calls", True)),
        "previous_response_id": request.get("previous_response_id"),
        "reasoning": request.get("reasoning"),
        "store": bool(request.get("store", True)),
        "temperature": request.get("temperature"),
        "text": request.get("text"),
        "tool_choice": request.get("tool_choice", "auto"),
        "tools": request.get("tools") or [],
        "top_p": request.get("top_p"),
        "truncation": request.get("truncation", "disabled"),
        "usage": {
            "input_tokens": prompt_tokens,
            "input_tokens_details": {"cached_tokens": 0},
            "output_tokens": completion_tokens,
            "output_tokens_details": {"reasoning_tokens": 0},
            "total_tokens": prompt_tokens + completion_tokens,
        },
        "user": request.get("user"),
        "metadata": request.get("metadata") or {},
    }


def count_input_tokens(payload: dict) -> int:
    chat = response_to_chat(payload)
    text = messages_text(chat.get("messages") or [])
    for tool in chat.get("tools") or []:
        fn = tool.get("function") or {}
        text += "\n" + str(fn.get("name") or "") + "\n" + json.dumps(
            fn.get("parameters") or {}, ensure_ascii=False
        )
    return max(1, estimate_tokens(text))


# ----------------------------------------------------------------------
# 流式：OpenAI chunk -> Responses SSE event
# ----------------------------------------------------------------------
class ResponsesStreamTranslator:
    """把 Chat Completions 流式 chunk 增量翻译为 Responses 事件。

    事件序列遵循官方语义事件命名，客户端（OpenAI SDK/Agents SDK）
    按 `type` 字段分发即可；每个事件带单调递增的 sequence_number。
    """

    def __init__(self, request: Optional[dict] = None, input_tokens: int = 0):
        self.request = request or {}
        self.input_tokens = input_tokens
        self.response_id = new_id("resp")
        self.model = self.request.get("model") if self.request.get("model") != "auto" else ""
        self.sequence = 0
        self.created_at = now_ts()
        self.started = False
        self.output_index = 0

        self.text_item_started = False
        self.text_done = False
        self.text_item_id = new_id("msg")
        self.text_output_index = 0
        self.text_parts: list[str] = []

        self.tool_items: dict[int, dict] = {}
        self.finish_reason: Optional[str] = None
        self.output_tokens: Optional[int] = None

    def _event(self, kind: str, **fields: Any) -> str:
        payload = {"type": kind, **fields, "sequence_number": self.sequence}
        self.sequence += 1
        return sse(kind, payload)

    def _response_stub(self, status: str) -> dict:
        return {
            "id": self.response_id,
            "object": "response",
            "created_at": self.created_at,
            "status": status,
            "error": None,
            "incomplete_details": None,
            "instructions": self.request.get("instructions"),
            "model": self.model,
            "output": [],
            "output_text": "",
            "parallel_tool_calls": bool(self.request.get("parallel_tool_calls", True)),
            "previous_response_id": self.request.get("previous_response_id"),
            "store": bool(self.request.get("store", True)),
            "temperature": self.request.get("temperature"),
            "tool_choice": self.request.get("tool_choice", "auto"),
            "tools": self.request.get("tools") or [],
            "usage": None,
            "metadata": self.request.get("metadata") or {},
        }

    def start(self) -> list[str]:
        if self.started:
            return []
        self.started = True
        return [
            self._event("response.created", response=self._response_stub("in_progress")),
            self._event("response.in_progress", response=self._response_stub("in_progress")),
        ]

    def _start_text(self) -> list[str]:
        if self.text_item_started:
            return []
        self.text_item_started = True
        self.text_output_index = self.output_index
        events = [
            self._event(
                "response.output_item.added",
                output_index=self.text_output_index,
                item={
                    "type": "message",
                    "id": self.text_item_id,
                    "status": "in_progress",
                    "role": "assistant",
                    "content": [],
                },
            ),
            self._event(
                "response.content_part.added",
                item_id=self.text_item_id,
                output_index=self.text_output_index,
                content_index=0,
                part={"type": "output_text", "text": "", "annotations": []},
            ),
        ]
        return events

    def _start_tool(self, idx: int, tool_call: dict) -> list[str]:
        fn = tool_call.get("function") or {}
        item_id = new_id("fc")
        self.tool_items[idx] = {
            "type": "function_call",
            "id": item_id,
            "call_id": str(tool_call.get("id") or new_id("call")),
            "name": str(fn.get("name") or ""),
            "arguments": "",
            "status": "in_progress",
            "output_index": self.output_index,
        }
        self.output_index += 1
        state = self.tool_items[idx]
        return [
            self._event(
                "response.output_item.added",
                output_index=state["output_index"],
                item={
                    "type": "function_call",
                    "id": state["id"],
                    "call_id": state["call_id"],
                    "name": state["name"],
                    "arguments": "",
                    "status": "in_progress",
                },
            )
        ]

    def feed(self, chunk: dict) -> list[str]:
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
        if isinstance(text, str) and text:
            events.extend(self._start_text())
            self.text_parts.append(text)
            events.append(self._event(
                "response.output_text.delta",
                item_id=self.text_item_id,
                output_index=self.text_output_index,
                content_index=0,
                delta=text,
            ))

        for tool_call in delta.get("tool_calls") or []:
            if not isinstance(tool_call, dict):
                continue
            try:
                idx = int(tool_call.get("index", 0))
            except (TypeError, ValueError):
                idx = 0
            state = self.tool_items.get(idx)
            if state is None:
                # 文本项结束，后续工具项使用新的 output_index
                if self.text_item_started and not self.text_done:
                    events.extend(self._finish_text_events())
                    self.output_index += 1
                events.extend(self._start_tool(idx, tool_call))
                state = self.tool_items[idx]
            fn = tool_call.get("function") or {}
            if fn.get("name") and not state["name"]:
                state["name"] = str(fn["name"])
            args = fn.get("arguments")
            if isinstance(args, str) and args:
                state["arguments"] += args
                events.append(self._event(
                    "response.function_call_arguments.delta",
                    item_id=state["id"],
                    output_index=state["output_index"],
                    delta=args,
                ))

        reason = choice.get("finish_reason")
        if reason:
            self.finish_reason = str(reason)
        return events

    def _finish_text_events(self) -> list[str]:
        self.text_done = True
        full = "".join(self.text_parts)
        return [
            self._event(
                "response.output_text.done",
                item_id=self.text_item_id,
                output_index=self.text_output_index,
                content_index=0,
                text=full,
            ),
            self._event(
                "response.content_part.done",
                item_id=self.text_item_id,
                output_index=self.text_output_index,
                content_index=0,
                part={"type": "output_text", "text": full, "annotations": []},
            ),
            self._event(
                "response.output_item.done",
                output_index=self.text_output_index,
                item={
                    "type": "message",
                    "id": self.text_item_id,
                    "status": "completed",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": full, "annotations": []}
                    ],
                },
            ),
        ]

    def finish(self) -> list[str]:
        events: list[str] = []
        if not self.started:
            events.extend(self.start())
        if not self.text_item_started:
            events.extend(self._start_text())
        if not self.text_done:
            events.extend(self._finish_text_events())

        for state in sorted(self.tool_items.values(), key=lambda s: s["output_index"]):
            events.append(self._event(
                "response.function_call_arguments.done",
                item_id=state["id"],
                output_index=state["output_index"],
                arguments=state["arguments"],
            ))
            events.append(self._event(
                "response.output_item.done",
                output_index=state["output_index"],
                item={
                    "type": "function_call",
                    "id": state["id"],
                    "call_id": state["call_id"],
                    "name": state["name"],
                    "arguments": state["arguments"],
                    "status": "completed",
                },
            ))

        status, incomplete = (
            ("incomplete", {"reason": "max_output_tokens"})
            if self.finish_reason == "length"
            else ("completed", None)
        )
        input_tokens, output_tokens = self.usage
        final = self._response_stub(status)
        final.update({
            "incomplete_details": incomplete,
            "output": self.output_items(),
            "output_text": "".join(self.text_parts),
            "usage": {
                "input_tokens": input_tokens,
                "input_tokens_details": {"cached_tokens": 0},
                "output_tokens": output_tokens,
                "output_tokens_details": {"reasoning_tokens": 0},
                "total_tokens": input_tokens + output_tokens,
            },
        })
        events.append(self._event("response.completed", response=final))
        return events

    def output_items(self) -> list[dict]:
        items: list[dict] = []
        if self.text_item_started:
            items.append({
                "type": "message",
                "id": self.text_item_id,
                "status": "completed",
                "role": "assistant",
                "content": [{
                    "type": "output_text",
                    "text": "".join(self.text_parts),
                    "annotations": [],
                }],
            })
        for state in sorted(self.tool_items.values(), key=lambda s: s["output_index"]):
            items.append({
                "type": "function_call",
                "id": state["id"],
                "call_id": state["call_id"],
                "name": state["name"],
                "arguments": state["arguments"],
                "status": "completed",
            })
        return items

    def error(self, message: str, error_type: str = "server_error") -> str:
        return self._event(
            "error",
            error={"type": error_type, "message": message},
        )

    @property
    def usage(self) -> tuple[int, int]:
        out = self.output_tokens
        if out is None:
            out = estimate_tokens(
                "".join(self.text_parts)
                + "".join(s["arguments"] for s in self.tool_items.values())
            )
        return self.input_tokens, int(out)
