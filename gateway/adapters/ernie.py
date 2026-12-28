"""文心一言（百度千帆）适配器，使用千帆 v2 OpenAI 兼容端点。

兼容端点：https://qianfan.baidubce.com/v2
"""
from gateway.adapters.openai_compatible import OpenAICompatibleAdapter
from gateway.adapters.registry import register


@register("ernie")
class ErnieAdapter(OpenAICompatibleAdapter):
    default_base_url = "https://qianfan.baidubce.com/v2"
