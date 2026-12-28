"""DeepSeek 适配器（OpenAI 兼容）。"""
from gateway.adapters.openai_compatible import OpenAICompatibleAdapter
from gateway.adapters.registry import register


@register("deepseek")
class DeepSeekAdapter(OpenAICompatibleAdapter):
    default_base_url = "https://api.deepseek.com"
