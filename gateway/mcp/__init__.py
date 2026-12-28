"""MCP 工具治理：工具注册发现、工具级授权策略、执行器。"""
from gateway.mcp.registry import get_registry, tool_registry
from gateway.mcp.policy import authorize, confirm_and_execute, get_policy
from gateway.mcp.executor import execute_tool

__all__ = [
    "tool_registry",
    "get_registry",
    "authorize",
    "confirm_and_execute",
    "get_policy",
    "execute_tool",
]
