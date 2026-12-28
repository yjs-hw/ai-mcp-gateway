"""L0 离线回归：gateway.mcp.handles 应用层句柄生命周期。

只验证句柄创建、过期、终结、取消、租户查询与清理的语义；
不依赖网络、数据库或外部服务。
"""
import time

import pytest

from gateway.mcp import handles
from gateway.mcp.handles import (
    HandleEntry,
    active_handles_by_tenant,
    cancel_handle,
    cleanup_expired,
    complete_handle,
    create_handle,
    get_handle,
)


@pytest.fixture(autouse=True)
def _isolate_handle_table():
    saved = dict(handles._HANDLES)
    handles._HANDLES.clear()
    try:
        yield
    finally:
        handles._HANDLES.clear()
        handles._HANDLES.update(saved)


def test_create_handle_defaults_and_registration():
    entry = create_handle("task", "search_news", "tenant-a")

    assert isinstance(entry, HandleEntry)
    assert entry.handle_id.startswith("tas_")
    assert len(entry.handle_id) == len("tas_") + 12
    assert entry.handle_type == "task"
    assert entry.tool_name == "search_news"
    assert entry.tenant_id == "tenant-a"
    assert entry.app_id == ""
    assert entry.status == "active"
    assert entry.metadata == {}
    assert entry.budget_charged == 0.0
    assert entry.expires_at - time.time() == pytest.approx(3600, abs=5)
    assert handles._HANDLES[entry.handle_id] is entry
    assert get_handle(entry.handle_id) is entry


@pytest.mark.parametrize(
    ("handle_type", "prefix"),
    [("task", "tas_"), ("mrtr", "mrt_"), ("subscription", "sub_")],
)
def test_handle_id_uses_three_char_type_prefix_and_is_unique(handle_type, prefix):
    first = create_handle(handle_type, "tool-a", "tenant-a")
    second = create_handle(handle_type, "tool-a", "tenant-a")

    assert first.handle_id.startswith(prefix)
    assert second.handle_id.startswith(prefix)
    assert first.handle_id != second.handle_id
    assert first.handle_type == handle_type


def test_create_handle_keeps_app_ttl_and_metadata():
    metadata = {"parent_task_id": "task-1", "resultType": "input_required"}
    entry = create_handle(
        "mrtr",
        "confirm_order",
        "tenant-b",
        app_id="app-9",
        ttl_seconds=30,
        metadata=metadata,
    )

    assert entry.app_id == "app-9"
    assert entry.metadata == metadata
    assert entry.metadata is metadata
    assert entry.expires_at - time.time() == pytest.approx(30, abs=5)


def test_get_handle_returns_none_for_unknown_and_expired():
    assert get_handle("does-not-exist") is None

    entry = create_handle("task", "tool-a", "tenant-a")
    entry.expires_at = time.time() - 1
    assert get_handle(entry.handle_id) is None
    assert entry.status == "expired"

    # 负 TTL 创建即过期，读取时同样被判定为过期
    expired_at_creation = create_handle("task", "tool-a", "tenant-a", ttl_seconds=-1)
    assert get_handle(expired_at_creation.handle_id) is None
    assert expired_at_creation.status == "expired"


def test_complete_handle_settles_cost_and_removes_from_active_list():
    entry = create_handle("task", "calculator", "tenant-a")

    done = complete_handle(entry.handle_id, final_cost=2.5)

    assert done is entry
    assert entry.status == "completed"
    assert entry.budget_charged == pytest.approx(2.5)
    assert active_handles_by_tenant("tenant-a") == []
    assert complete_handle("does-not-exist") is None

    free = create_handle("task", "calculator", "tenant-a")
    assert complete_handle(free.handle_id) is free
    assert free.budget_charged == 0.0


def test_complete_handle_on_expired_entry_returns_none_without_charging():
    entry = create_handle("task", "calculator", "tenant-a")
    entry.expires_at = time.time() - 1

    assert complete_handle(entry.handle_id, final_cost=9.0) is None
    assert entry.status == "expired"
    assert entry.budget_charged == 0.0


def test_cancel_handle_marks_cancelled_and_hides_from_active_list():
    entry = create_handle("subscription", "listen_events", "tenant-a")
    untouched = create_handle("task", "calculator", "tenant-a")

    cancelled = cancel_handle(entry.handle_id)

    assert cancelled is entry
    assert entry.status == "cancelled"
    assert entry.budget_charged == 0.0
    assert active_handles_by_tenant("tenant-a") == [untouched]
    assert cancel_handle("does-not-exist") is None


def test_cancel_handle_on_expired_entry_returns_none():
    entry = create_handle("task", "calculator", "tenant-a")
    entry.expires_at = time.time() - 1

    assert cancel_handle(entry.handle_id) is None
    assert entry.status == "expired"


def test_active_handles_by_tenant_filters_tenant_status_and_expiry():
    active = create_handle("task", "tool-a", "tenant-a")
    other_tenant = create_handle("task", "tool-a", "tenant-b")
    expired = create_handle("task", "tool-a", "tenant-a", ttl_seconds=-1)
    completed = create_handle("task", "tool-a", "tenant-a")
    complete_handle(completed.handle_id, final_cost=1.0)
    cancelled = create_handle("task", "tool-a", "tenant-a")
    cancel_handle(cancelled.handle_id)
    # HandleEntry 默认 expires_at=0.0 表示不设过期时间
    never_expires = HandleEntry(
        handle_type="task",
        handle_id="manual_never",
        tool_name="tool-a",
        tenant_id="tenant-a",
    )
    handles._HANDLES[never_expires.handle_id] = never_expires

    assert active_handles_by_tenant("tenant-a") == [active, never_expires]
    assert active_handles_by_tenant("tenant-b") == [other_tenant]
    assert active_handles_by_tenant("tenant-missing") == []
    assert expired.status == "active"  # 尚未经过 get_handle / cleanup，仅按过期时间过滤
    assert never_expires.expires_at == 0.0


def test_cleanup_expired_removes_only_expired_entries():
    live = create_handle("task", "tool-a", "tenant-a")
    expired = create_handle("task", "tool-a", "tenant-a", ttl_seconds=-1)
    terminal_expired = create_handle("task", "tool-a", "tenant-a")
    terminal_expired.expires_at = time.time() - 1
    terminal_expired.status = "completed"
    never_expires = HandleEntry(
        handle_type="task",
        handle_id="manual_never",
        tool_name="tool-a",
        tenant_id="tenant-a",
    )
    handles._HANDLES[never_expires.handle_id] = never_expires

    removed = cleanup_expired()

    assert removed == 2
    assert expired.handle_id not in handles._HANDLES
    assert expired.status == "expired"
    assert terminal_expired.handle_id not in handles._HANDLES
    assert live.handle_id in handles._HANDLES
    assert live.status == "active"
    assert never_expires.handle_id in handles._HANDLES
    assert active_handles_by_tenant("tenant-a") == [live, never_expires]
    assert cleanup_expired() == 0
