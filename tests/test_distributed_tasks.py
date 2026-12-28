"""多副本任务一致性测试：一致性哈希、共享存储、迁移器、事件总线、集成。

全部基于 MemoryBackend 降级模式，不依赖真实 Redis。
"""
import asyncio
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gateway.database import Base  # noqa: E402
from gateway.models import AgentRegistry, TaskEvent, TaskRecord  # noqa: E402
from gateway.store import MemoryBackend, kv_store  # noqa: E402
from gateway.tasks import dispatch as D  # noqa: E402
from gateway.tasks import state as S  # noqa: E402
from gateway.tasks.distributed import (  # noqa: E402
    ConsistentHashRing,
    SharedTaskStore,
    TaskEventBus,
    TaskMigrator,
    event_bus,
    shared_store,
)


@pytest.fixture(autouse=True)
def reset_kv():
    """每个测试前重置 kv_store 为全新的 MemoryBackend，避免跨用例污染。"""
    kv_store.backend = MemoryBackend()
    # event_bus 是进程内广播；清空 listeners
    event_bus._mem_listeners.clear()
    yield
    event_bus._mem_listeners.clear()


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:",
                           connect_args={"check_same_thread": False})
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    s = Session()
    yield s
    s.close()


def _mk_agent(db, agent_id, caps=None, bound=None, status="online",
              last_hb=None, today_calls=0):
    a = AgentRegistry(
        agent_id=agent_id,
        name=agent_id,
        capabilities=json.dumps(caps or []),
        bound_tools=json.dumps(bound or []),
        status=status,
        last_heartbeat_at=last_hb or datetime.utcnow(),
        today_calls=today_calls,
    )
    db.add(a)
    db.commit()
    return a


# ---------------------------------------------------------------------------
# ConsistentHashRing
# ---------------------------------------------------------------------------
class TestConsistentHashRing:
    def test_add_node_and_get(self):
        ring = ConsistentHashRing(vnodes=50)
        ring.add_node("A")
        ring.add_node("B")
        ring.add_node("C")
        # 同一个 key 总是映射到同一个节点
        n1 = ring.get_node("task-1")
        n2 = ring.get_node("task-1")
        assert n1 == n2
        assert n1 in {"A", "B", "C"}

    def test_stable_mapping_across_calls(self):
        ring = ConsistentHashRing(vnodes=100)
        for n in ["n1", "n2", "n3", "n4"]:
            ring.add_node(n)
        mapping = {f"task-{i}": ring.get_node(f"task-{i}") for i in range(50)}
        # 再次查询结果完全一致
        for k, v in mapping.items():
            assert ring.get_node(k) == v

    def test_minimal_migration_on_add(self):
        ring = ConsistentHashRing(vnodes=100)
        ring.add_node("A")
        ring.add_node("B")
        before = {f"task-{i}": ring.get_node(f"task-{i}") for i in range(100)}
        # 加入新节点 C，只有部分 key 会迁移
        ring.add_node("C")
        migrated = 0
        for i in range(100):
            now = ring.get_node(f"task-{i}")
            if now != before[f"task-{i}"]:
                migrated += 1
                # 迁移过去的都应该是 C
                assert now == "C"
        # 1/3 左右迁移，不应全量迁移
        assert 0 < migrated < 60

    def test_remove_node(self):
        ring = ConsistentHashRing(vnodes=100)
        ring.add_node("A")
        ring.add_node("B")
        ring.add_node("C")
        before = {f"task-{i}": ring.get_node(f"task-{i}") for i in range(100)}
        ring.remove_node("B")
        assert "B" not in ring.nodes()
        # 原本落在 B 上的 key 会迁移到环上下一个节点
        moved_from_b = [k for k, v in before.items() if v == "B"]
        for k in moved_from_b:
            assert ring.get_node(k) != "B"

    def test_get_node_healthy_skips_unhealthy(self):
        ring = ConsistentHashRing(vnodes=50)
        for n in ["A", "B", "C"]:
            ring.add_node(n)
        # 让 B 不健康：无论环上定位到谁，最终结果必须在健康集合内
        for i in range(30):
            picked = ring.get_node_healthy(f"task-{i}", ["A", "C"])
            assert picked in {"A", "C"}

    def test_empty_ring_returns_none(self):
        ring = ConsistentHashRing()
        assert ring.get_node("x") is None
        assert ring.get_node_healthy("x", []) is None


# ---------------------------------------------------------------------------
# SharedTaskStore
# ---------------------------------------------------------------------------
class TestSharedTaskStore:
    def test_save_and_load_task(self):
        store = SharedTaskStore()
        task = {
            "task_id": "t-001",
            "target_agent_id": "agent-A",
            "skill": "search",
            "state": "working",
            "inflight": 1,
        }
        asyncio.run(store.save_task(task))
        loaded = asyncio.run(store.load_task("t-001"))
        assert loaded is not None
        assert loaded["task_id"] == "t-001"
        assert loaded["target_agent_id"] == "agent-A"
        assert loaded["state"] == "working"

    def test_load_missing_returns_none(self):
        assert asyncio.run(SharedTaskStore().load_task("nope")) is None

    def test_append_and_get_events(self):
        store = SharedTaskStore()
        ev1 = {"task_id": "t-001", "from_state": "submitted",
               "to_state": "working", "note": "dispatched"}
        ev2 = {"task_id": "t-001", "from_state": "working",
               "to_state": "completed", "note": "done"}
        asyncio.run(store.append_event(ev1))
        asyncio.run(store.append_event(ev2))
        events = asyncio.run(store.get_events("t-001"))
        assert len(events) == 2
        assert events[0]["to_state"] == "working"
        assert events[1]["note"] == "done"

    def test_query_by_state_and_agent(self):
        store = SharedTaskStore()
        asyncio.run(store.save_task({"task_id": "t1", "state": "working",
                                     "target_agent_id": "A", "skill": "s"}))
        asyncio.run(store.save_task({"task_id": "t2", "state": "completed",
                                     "target_agent_id": "A", "skill": "s"}))
        asyncio.run(store.save_task({"task_id": "t3", "state": "working",
                                     "target_agent_id": "B", "skill": "s"}))
        working = asyncio.run(store.query(state="working"))
        assert {t["task_id"] for t in working} == {"t1", "t3"}
        on_a = asyncio.run(store.query(agent_id="A"))
        assert {t["task_id"] for t in on_a} == {"t1", "t2"}
        working_a = asyncio.run(store.query(state="working", agent_id="A"))
        assert {t["task_id"] for t in working_a} == {"t1"}


# ---------------------------------------------------------------------------
# TaskMigrator
# ---------------------------------------------------------------------------
class TestTaskMigrator:
    def test_find_timed_out_agents(self, db):
        migrator = TaskMigrator()
        # 正常心跳
        _mk_agent(db, "agent-alive", caps=["search"])
        # 超时 200 秒
        _mk_agent(db, "agent-stale", caps=["search"],
                  last_hb=datetime.utcnow() - timedelta(seconds=200))
        # 已 offline 的不应被扫到
        _mk_agent(db, "agent-off", caps=["search"], status="offline",
                  last_hb=datetime.utcnow() - timedelta(seconds=9999))
        found = migrator.find_timed_out_agents(db, timeout_seconds=90)
        assert [a.agent_id for a in found] == ["agent-stale"]

    def test_migrate_working_tasks(self, db):
        migrator = TaskMigrator()
        _mk_agent(db, "agent-old", caps=["search"])
        _mk_agent(db, "agent-new", caps=["search"])
        # old 名下两个 working 任务
        t1 = TaskRecord(target_agent_id="agent-old", skill="search", state="working")
        t2 = TaskRecord(target_agent_id="agent-old", skill="search", state="working")
        t3 = TaskRecord(target_agent_id="agent-old", skill="search", state="completed")
        db.add_all([t1, t2, t3])
        db.commit()
        n = migrator.migrate_tasks_for_agent(db, "agent-old", "agent-new")
        assert n == 2
        # 两个 working 任务都改派
        left = db.query(TaskRecord).filter_by(target_agent_id="agent-old",
                                                state="working").count()
        assert left == 0
        moved = db.query(TaskRecord).filter_by(target_agent_id="agent-new",
                                                state="working").count()
        assert moved == 2
        # completed 任务不动
        done = db.query(TaskRecord).filter_by(target_agent_id="agent-old",
                                              state="completed").count()
        assert done == 1
        # 迁移事件写入
        events = db.query(TaskEvent).filter(
            TaskEvent.note.like("auto-migrated from agent-old%")).all()
        assert len(events) == 2

    def test_reassign_stale_tasks_full_flow(self, db):
        migrator = TaskMigrator()
        # 一个超时 old，一个健康 new
        _mk_agent(db, "old-1", caps=["search"],
                  last_hb=datetime.utcnow() - timedelta(seconds=300))
        _mk_agent(db, "new-1", caps=["search"])
        # old-1 有一个 working 任务
        db.add(TaskRecord(target_agent_id="old-1", skill="search", state="working"))
        db.commit()
        report = migrator.reassign_stale_tasks(db, timeout_seconds=90)
        assert report["migrated"] == 1
        assert report["stale_agents"][0]["old"] == "old-1"
        assert report["stale_agents"][0]["new"] == "new-1"
        # old 被标记 offline
        old_row = db.query(AgentRegistry).filter_by(agent_id="old-1").first()
        assert old_row.status == "offline"
        # 任务已迁移
        t = db.query(TaskRecord).first()
        assert t.target_agent_id == "new-1"

    def test_reassign_no_candidate(self, db):
        migrator = TaskMigrator()
        # 只有一个超时 agent，没有其他健康候选
        _mk_agent(db, "lonely", caps=["search"],
                  last_hb=datetime.utcnow() - timedelta(seconds=300))
        report = migrator.reassign_stale_tasks(db, timeout_seconds=90)
        assert "lonely" in report["no_candidate"]
        # 仍然标记 offline
        row = db.query(AgentRegistry).filter_by(agent_id="lonely").first()
        assert row.status == "offline"


# ---------------------------------------------------------------------------
# TaskEventBus（内存降级模式）
# ---------------------------------------------------------------------------
class TestTaskEventBus:
    def test_publish_subscribe_in_memory(self):
        bus = TaskEventBus()

        async def run():
            # subscribe() 在构造时即注册 Queue
            sub = bus.subscribe()
            await bus.publish_update("t-1", "working", "dispatched")
            evt = await asyncio.wait_for(sub.__anext__(), timeout=1.0)
            await sub.aclose()
            return evt

        evt = asyncio.run(run())
        assert evt["task_id"] == "t-1"
        assert evt["state"] == "working"
        assert evt["note"] == "dispatched"

    def test_publish_multiple_events_order(self):
        bus = TaskEventBus()

        async def run():
            sub = bus.subscribe()
            await bus.publish_update("t-1", "working")
            await bus.publish_update("t-1", "completed", "done")
            e1 = await asyncio.wait_for(sub.__anext__(), timeout=1.0)
            e2 = await asyncio.wait_for(sub.__anext__(), timeout=1.0)
            await sub.aclose()
            return e1, e2

        e1, e2 = asyncio.run(run())
        assert e1["state"] == "working"
        assert e2["state"] == "completed"


# ---------------------------------------------------------------------------
# 集成：create_task / transition 触发镜像与广播
# ---------------------------------------------------------------------------
class TestIntegration:
    def test_create_task_mirrors_to_shared_store(self, db):
        _mk_agent(db, "agent-x", caps=["search"])
        t = D.create_task(db, skill="search", title="t")
        # create_task 内部 best-effort 触发 save_task；
        # 同步测试中 _fire 走 asyncio.run，应已写入
        loaded = asyncio.run(shared_store.load_task(t.task_id))
        assert loaded is not None
        assert loaded["task_id"] == t.task_id
        assert loaded["state"] == "working"
        assert loaded["target_agent_id"] == "agent-x"

    def test_transition_publishes_event(self, db):
        _mk_agent(db, "agent-x", caps=["search"])
        t = D.create_task(db, skill="search", title="t")

        async def run():
            # 先订阅，再 transition
            sub = event_bus.subscribe()
            # 消费 create_task 期间已缓冲的事件（可能有 0~2 条）
            drained = []
            try:
                while True:
                    drained.append(await asyncio.wait_for(sub.__anext__(),
                                                           timeout=0.2))
            except asyncio.TimeoutError:
                pass
            # 做一次 transition
            D.transition(db, t.task_id, S.COMPLETED, note="finish")
            # transition 内部同步 publish；从 queue 里读
            evt = None
            for _ in range(10):
                try:
                    evt = await asyncio.wait_for(sub.__anext__(), timeout=1.0)
                    if evt.get("task_id") == t.task_id and evt.get("state") == "completed":
                        break
                except asyncio.TimeoutError:
                    break
            await sub.aclose()
            return evt

        evt = asyncio.run(run())
        assert evt is not None
        assert evt["state"] == "completed"

    def test_select_agent_consistent_hash_stable(self, db):
        """同 task_id 多次选副本应稳定（多副本并列最低负载时）。"""
        _mk_agent(db, "agent-1", caps=["search"])
        _mk_agent(db, "agent-2", caps=["search"])
        # 两者都 0 负载 → 并列最低
        picked1 = D.select_agent(db, "search", task_id="fixed-task-id")
        picked2 = D.select_agent(db, "search", task_id="fixed-task-id")
        assert picked1.agent_id == picked2.agent_id
        assert picked1.agent_id in {"agent-1", "agent-2"}

    def test_select_agent_load_still_wins(self, db):
        """原有测试保护：A 有 1 个 working 任务时选 B（负载优先于一致性哈希）。"""
        _mk_agent(db, "agent-A", caps=["search"])
        _mk_agent(db, "agent-B", caps=["search"])
        db.add(TaskRecord(target_agent_id="agent-A", skill="search", state="working"))
        db.commit()
        picked = D.select_agent(db, "search", task_id="any-task")
        assert picked.agent_id == "agent-B"
