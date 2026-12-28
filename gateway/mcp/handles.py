"""应用层句柄表：Task、MRTR inputResponses、subscriptions 生命周期治理。

MCP 无状态规范将状态上移到应用层，网关需以显式句柄跟踪：
- 异步 Task 的 task handle：未终结前不释放授权上下文，纳入预算统计
- MRTR（Multi-Round Tool Result）的 inputResponses 句柄
- subscriptions/listen 的订阅句柄：订阅未取消前持续计入审计

便携模式用进程内 dict 兜底；专业模式可换 Redis。
"""
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class HandleEntry:
    handle_type: str          # task | mrtr | subscription
    handle_id: str
    tool_name: str
    tenant_id: str
    app_id: str = ""
    status: str = "active"    # active | completed | cancelled | expired
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    budget_charged: float = 0.0
    # metadata 约定键：parent_task_id(str)、resultType("complete"|"input_required")、
    # task_id(str)——由调用方在创建句柄时显式写入，便于按任务生命周期归集审计。
    metadata: dict = field(default_factory=dict)


# 进程内句柄表（便携模式兜底；专业模式可替换为 Redis hash）
_HANDLES: dict[str, HandleEntry] = {}


def create_handle(
    handle_type: str,
    tool_name: str,
    tenant_id: str,
    app_id: str = "",
    ttl_seconds: int = 3600,
    metadata: Optional[dict] = None,
) -> HandleEntry:
    """创建一个应用层句柄，返回句柄对象。"""
    handle_id = f"{handle_type[:3]}_{uuid.uuid4().hex[:12]}"
    entry = HandleEntry(
        handle_type=handle_type,
        handle_id=handle_id,
        tool_name=tool_name,
        tenant_id=tenant_id,
        app_id=app_id,
        expires_at=time.time() + ttl_seconds,
        metadata=metadata or {},
    )
    _HANDLES[handle_id] = entry
    return entry


def get_handle(handle_id: str) -> Optional[HandleEntry]:
    """查询句柄，过期或不存在返回 None。"""
    e = _HANDLES.get(handle_id)
    if e is None:
        return None
    if e.expires_at and time.time() > e.expires_at:
        e.status = "expired"
        return None
    return e


def complete_handle(handle_id: str, final_cost: float = 0.0) -> Optional[HandleEntry]:
    """标记句柄终结，结算最终成本。"""
    e = get_handle(handle_id)
    if e is None:
        return None
    e.status = "completed"
    e.budget_charged += final_cost
    return e


def cancel_handle(handle_id: str) -> Optional[HandleEntry]:
    e = get_handle(handle_id)
    if e is None:
        return None
    e.status = "cancelled"
    return e


def active_handles_by_tenant(tenant_id: str) -> list[HandleEntry]:
    """列出某租户所有未终结句柄（用于审计与预算查询）。"""
    now = time.time()
    return [
        e for e in _HANDLES.values()
        if e.tenant_id == tenant_id and e.status == "active"
        and (not e.expires_at or e.expires_at > now)
    ]


def cleanup_expired() -> int:
    """清理过期句柄，返回清理数量。"""
    now = time.time()
    expired = [hid for hid, e in _HANDLES.items() if e.expires_at and now > e.expires_at]
    for hid in expired:
        _HANDLES[hid].status = "expired"
        del _HANDLES[hid]
    return len(expired)
