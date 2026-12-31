"""适配器注册表：按 provider 名称实例化对应适配器。"""
from typing import Type

from gateway.adapters.base import BaseAdapter

_REGISTRY: dict[str, Type[BaseAdapter]] = {}


def register(name: str):
    """类装饰器：把适配器注册到全局表。"""

    def decorator(cls: Type[BaseAdapter]) -> Type[BaseAdapter]:
        cls.provider = name
        _REGISTRY[name] = cls
        return cls

    return decorator


def get_adapter(channel) -> BaseAdapter:
    """根据模型通道的 provider 字段返回适配器实例。

    未注册的厂商默认退化为 OpenAI 兼容适配器，保证可扩展性。
    """
    from gateway.adapters.openai_compatible import OpenAICompatibleAdapter

    cls = _REGISTRY.get(channel.provider, OpenAICompatibleAdapter)
    return cls(channel)


def available_providers() -> list[str]:
    """已注册的模型适配器 provider 名称（用于接入向导校验）。"""
    return sorted(_REGISTRY)
