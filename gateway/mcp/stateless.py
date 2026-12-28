"""MCP 2026-07-28 无状态协议适配。

旧模型依赖 initialize 握手与 Mcp-Session-Id 维持会话；新规范删除协议层会话，
每个请求自带协议版本、客户端能力与 Mcp-Method/Mcp-Name HTTP 头，
网关无需解析请求体即可完成路由与治理判定。

本模块提供：
- StatelessContext：从 HTTP 头提取路由与治理所需信息
- 协议版本协商与兼容旧会话适配器的灰度切换
"""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class StatelessContext:
    """无状态请求上下文，每个请求独立构造，不依赖服务端会话存储。"""
    protocol_version: str = "2026-07-28"
    method: str = ""          # Mcp-Method 头：tools/call、resources/read 等
    tool_name: str = ""       # Mcp-Name 头：被调用工具名
    client_name: str = ""     # Mcp-Client-Name 头
    client_version: str = ""
    capabilities: list = field(default_factory=list)  # Mcp-Capabilities
    task_id: str = ""         # 异步任务句柄（新规范 Task 扩展）
    mode: str = "stateless"   # stateless | legacy

    @property
    def is_stateless(self) -> bool:
        return self.protocol_version >= "2026-07-28" and self.mode == "stateless"


def extract_stateless_context(headers: dict, payload: Optional[dict] = None) -> StatelessContext:
    """从 HTTP 头与 payload 构造无状态上下文。

    优先读取 Mcp-* 头；未提供头时回退到 payload 字段（兼容旧客户端）。
    """
    h = {k.lower(): v for k, v in (headers or {}).items()}
    ctx = StatelessContext()

    ctx.protocol_version = h.get("mcp-protocol-version") or (payload or {}).get("protocolVersion") or "2025-06-18"
    ctx.method = h.get("mcp-method") or (payload or {}).get("method") or ""
    ctx.tool_name = h.get("mcp-name") or (payload or {}).get("name") or ""
    ctx.client_name = h.get("mcp-client-name") or (payload or {}).get("clientInfo", {}).get("name", "")
    ctx.client_version = h.get("mcp-client-version") or (payload or {}).get("clientInfo", {}).get("version", "")

    caps = h.get("mcp-capabilities") or ""
    if caps:
        ctx.capabilities = [c.strip() for c in caps.split(",") if c.strip()]
    elif payload and "capabilities" in payload:
        ctx.capabilities = list(payload["capabilities"].keys()) if isinstance(payload["capabilities"], dict) else list(payload["capabilities"])

    # 异步任务句柄：新规范 Tasks 扩展
    ctx.task_id = h.get("mcp-task-id") or (payload or {}).get("taskId") or ""

    # 兼容旧会话模型：有 Mcp-Session-Id 头但无新头时降级为 legacy
    has_session = bool(h.get("mcp-session-id") or h.get("x-session-id"))
    has_new_headers = bool(h.get("mcp-method") or h.get("mcp-name"))
    if has_session and not has_new_headers:
        ctx.mode = "legacy"

    return ctx


# 协议版本兼容矩阵：旧适配器按版本号注册，灰度切换
_ADAPTER_REGISTRY: dict[str, str] = {
    "2025-06-18": "legacy_session",
    "2025-11-25": "legacy_session",
    "2026-07-28": "stateless",
}


def resolve_adapter(protocol_version: str) -> str:
    """根据协议版本号选择适配器名称。未知版本回退到最近的已知版本。"""
    known = sorted(_ADAPTER_REGISTRY.keys())
    if protocol_version in _ADAPTER_REGISTRY:
        return _ADAPTER_REGISTRY[protocol_version]
    # 选最近的不高于请求版本的已知版本
    for v in reversed(known):
        if v <= protocol_version:
            return _ADAPTER_REGISTRY[v]
    return "stateless"  # 未来版本默认按最新规范处理
