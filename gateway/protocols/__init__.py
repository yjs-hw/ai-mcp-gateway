"""多协议兼容层。

市场现状（2025-2026）：头部 AI 网关同时提供三种请求形状——
OpenAI Chat Completions、OpenAI Responses、Anthropic Messages。
本包负责把后两种协议翻译成网关内部统一的 Chat Completions 载荷，
复用既有鉴权、限流、注入检测、预算、缓存、调度与审计链路。

设计原则：
- 翻译层只做协议形状转换，不直接调用上游；
- SSE 翻译器按事件流增量工作，不缓存完整响应；
- usage 归一化后仍由 pipeline 计费，保证成本口径一致。
"""
from gateway.protocols.messages import (  # noqa: F401
    MessagesStreamTranslator,
    chat_to_messages,
    messages_to_chat,
)
from gateway.protocols.responses import (  # noqa: F401
    ResponsesStreamTranslator,
    chat_to_response,
    response_to_chat,
)

PROTOCOLS = ("messages", "responses")

__all__ = [
    "PROTOCOLS",
    "MessagesStreamTranslator",
    "ResponsesStreamTranslator",
    "chat_to_messages",
    "chat_to_response",
    "messages_to_chat",
    "response_to_chat",
]
