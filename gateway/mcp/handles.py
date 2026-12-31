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


# ----------------------------------------------------------------------
# 多副本共享句柄：Redis/kv_store 持久化（MemoryBackend 时仍为进程内兜底）
# ----------------------------------------------------------------------
_HANDLE_KEY_PREFIX = "mcp:handle:"
_TENANT_HANDLE_SET = "mcp:handles:tenant:{tenant_id}"


def _entry_to_dict(e: HandleEntry) -> dict:
    return {
        "handle_type": e.handle_type,
        "handle_id": e.handle_id,
        "tool_name": e.tool_name,
        "tenant_id": e.tenant_id,
        "app_id": e.app_id,
        "status": e.status,
        "created_at": e.created_at,
        "expires_at": e.expires_at,
        "budget_charged": e.budget_charged,
        "metadata": e.metadata or {},
    }


def _entry_from_dict(raw) -> Optional[HandleEntry]:
    import json as _json

    data = raw
    if isinstance(raw, str):
        try:
            data = _json.loads(raw)
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(data, dict) or not data.get("handle_id"):
        return None
    return HandleEntry(
        handle_type=str(data.get("handle_type") or "task"),
        handle_id=str(data["handle_id"]),
        tool_name=str(data.get("tool_name") or ""),
        tenant_id=str(data.get("tenant_id") or ""),
        app_id=str(data.get("app_id") or ""),
        status=str(data.get("status") or "active"),
        created_at=float(data.get("created_at") or time.time()),
        expires_at=float(data.get("expires_at") or 0.0),
        budget_charged=float(data.get("budget_charged") or 0.0),
        metadata=dict(data.get("metadata") or {}),
    )


async def create_handle_async(
    handle_type: str,
    tool_name: str,
    tenant_id: str,
    app_id: str = "",
    ttl_seconds: int = 3600,
    metadata: Optional[dict] = None,
) -> HandleEntry:
    """创建句柄并写入共享 kv_store，支持多副本/多 worker 查询与续调用。"""
    import json as _json

    from gateway.store import kv_store

    entry = create_handle(
        handle_type, tool_name, tenant_id, app_id=app_id,
        ttl_seconds=ttl_seconds, metadata=metadata,
    )
    ttl = max(1, int(ttl_seconds or 3600))
    await kv_store.set(
        f"{_HANDLE_KEY_PREFIX}{entry.handle_id}",
        _json.dumps(_entry_to_dict(entry), ensure_ascii=False),
        ttl,
    )
    await kv_store.sadd(_TENANT_HANDLE_SET.format(tenant_id=tenant_id), entry.handle_id)
    return entry


async def get_handle_async(handle_id: str, tenant_id: Optional[str] = None) -> Optional[HandleEntry]:
    """按共享存储读取句柄；过期/错误租户返回 None。"""
    from gateway.store import kv_store

    if not handle_id:
        return None
    raw = await kv_store.get(f"{_HANDLE_KEY_PREFIX}{handle_id}")
    if raw is None:
        # 兼容同进程旧逻辑创建的进程内句柄
        entry = get_handle(handle_id)
        if entry is not None and tenant_id is not None and entry.tenant_id != str(tenant_id):
            return None
        return entry
    entry = _entry_from_dict(raw)
    if entry is None:
        return None
    if entry.expires_at and time.time() > entry.expires_at:
        entry.status = "expired"
        return None
    if tenant_id is not None and entry.tenant_id != str(tenant_id):
        return None
    return entry


async def _save_handle_async(entry: HandleEntry, ttl: int = 3600) -> None:
    import json as _json

    from gateway.store import kv_store

    await kv_store.set(
        f"{_HANDLE_KEY_PREFIX}{entry.handle_id}",
        _json.dumps(_entry_to_dict(entry), ensure_ascii=False),
        max(1, int(ttl or 3600)),
    )


async def complete_handle_async(
    handle_id: str, final_cost: float = 0.0
) -> Optional[HandleEntry]:
    entry = await get_handle_async(handle_id)
    if entry is None:
        return None
    entry.status = "completed"
    entry.budget_charged += float(final_cost or 0.0)
    await _save_handle_async(entry, int(max(60, entry.expires_at - time.time())))
    return entry


async def cancel_handle_async(handle_id: str) -> Optional[HandleEntry]:
    entry = await get_handle_async(handle_id)
    if entry is None:
        return None
    entry.status = "cancelled"
    await _save_handle_async(entry, int(max(60, entry.expires_at - time.time())))
    return entry


async def active_handles_by_tenant_async(tenant_id: str) -> list[HandleEntry]:
    from gateway.store import kv_store

    ids = await kv_store.smembers(_TENANT_HANDLE_SET.format(tenant_id=tenant_id))
    out: list[HandleEntry] = []
    for hid in ids:
        entry = await get_handle_async(hid, tenant_id=tenant_id)
        if entry is not None and entry.status == "active":
            out.append(entry)
    return out


async def cleanup_expired_async(tenant_id: Optional[str] = None) -> int:
    """清理共享存储中的过期句柄（尝试读一次触发过期，不阻塞主链路）。"""
    from gateway.store import kv_store

    if not tenant_id:
        return 0
    removed = 0
    ids = list(await kv_store.smembers(_TENANT_HANDLE_SET.format(tenant_id=tenant_id)))
    for hid in ids:
        raw = await kv_store.get(f"{_HANDLE_KEY_PREFIX}{hid}")
        if raw is None:
            await kv_store.srem(_TENANT_HANDLE_SET.format(tenant_id=tenant_id), hid)
            removed += 1
            continue
        entry = _entry_from_dict(raw)
        if entry is None or (entry.expires_at and time.time() > entry.expires_at) or entry.status in ("completed", "cancelled"):
            await kv_store.srem(_TENANT_HANDLE_SET.format(tenant_id=tenant_id), hid)
            removed += 1
    return removed
