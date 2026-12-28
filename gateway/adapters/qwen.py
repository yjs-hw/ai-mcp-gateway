"""通义千问（DashScope）适配器，使用 OpenAI 兼容模式。

兼容端点：https://dashscope.aliyuncs.com/compatible-mode/v1
支持文本、视觉（qwen-vl）、向量（text-embedding-v*）等模型。
"""
from gateway.adapters.openai_compatible import OpenAICompatibleAdapter
from gateway.adapters.registry import register


@register("qwen")
class QwenAdapter(OpenAICompatibleAdapter):
    default_base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1"
