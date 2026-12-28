"""插件化多模态协议适配引擎。

导入本包即自动注册所有内置适配器；新增厂商只需：
1. 实现 BaseAdapter 子类；
2. 使用 @register("provider_name") 装饰；
3. 放入本目录，无需修改网关核心代码。
"""
from gateway.adapters.base import AdapterError, BaseAdapter
from gateway.adapters.registry import get_adapter, register

# 触发各内置适配器注册
from gateway.adapters import openai_compatible  # noqa: F401,E402
from gateway.adapters import deepseek  # noqa: F401,E402
from gateway.adapters import qwen  # noqa: F401,E402
from gateway.adapters import ernie  # noqa: F401,E402

__all__ = [
    "BaseAdapter",
    "AdapterError",
    "get_adapter",
    "register",
]
