"""多副本任务一致性：共享任务存储、一致性哈希路由、任务迁移、事件广播。

设计原则：
- 无 Redis 时 kv_store 自动降级到 MemoryBackend，所有功能可用但不跨进程；
- SharedTaskStore 把 TaskRecord/TaskEvent 镜像到 Redis Hash/List，用于跨副本只读视图；
- ConsistentHashRing 在多 Agent 同 skill 在线时锁定同一 task_id 的副本，避免漂移；
- TaskMigrator 心跳超时检测 + working 任务自动迁移；
- TaskEventBus 有 Redis 走 Streams，无 Redis 走 asyncio.Queue 进程内广播。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import timedelta
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from gateway.timeutil import utcnow
from gateway.models import AgentRegistry, TaskEvent, TaskRecord
from gateway.store import kv_store


# ---------------------------------------------------------------------------
# 1. SharedTaskStore：跨副本任务镜像
# ---------------------------------------------------------------------------
_TASK_KEY = "gw:task:{task_id}"
_EVENTS_KEY = "gw:task:events:{task_id}"
_INDEX_KEY = "gw:task:index"


class SharedTaskStore:
    """基于 kv_store 的任务记录/事件镜像。

    - save_task(task_dict): 写 Hash gw:task:{id}，field=data，值=JSON；同时 sadd 到 index。
    - load_task(task_id): 从 Hash 读出 dict；不存在返回 None。
    - append_event(event_dict): rpush 到 gw:task:events:{task_id}。
    - get_events(task_id): lrange 全部事件，返回 dict 列表。
    - list_task_ids(): 从 gw:task:index Set 取所有 task_id。
    - query(state=None, agent_id=None): 拉取所有 task 后按字段过滤（小集合场景）。
    """

    async def save_task(self, task_dict: dict) -> None:
        tid = task_dict.get("task_id")
        if not tid:
            raise ValueError("save_task requires task_id")
        await kv_store.hset(_TASK_KEY.format(task_id=tid), "data",
                            json.dumps(task_dict, ensure_ascii=False, default=str))
        await kv_store.sadd(_INDEX_KEY, tid)

    async def load_task(self, task_id: str) -> Optional[dict]:
        raw = await kv_store.hget(_TASK_KEY.format(task_id=task_id), "data")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    async def append_event(self, event_dict: dict) -> None:
        tid = event_dict.get("task_id")
        if not tid:
            raise ValueError("append_event requires task_id")
        await kv_store.rpush(_EVENTS_KEY.format(task_id=tid),
                             json.dumps(event_dict, ensure_ascii=False, default=str))

    async def get_events(self, task_id: str) -> list[dict]:
        raw_list = await kv_store.lrange(_EVENTS_KEY.format(task_id=task_id), 0, -1)
        out = []
        for raw in raw_list or []:
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out

    async def list_task_ids(self) -> list[str]:
        return sorted(await kv_store.smembers(_INDEX_KEY))

    async def query(self,
                    state: Optional[str] = None,
                    agent_id: Optional[str] = None) -> list[dict]:
        ids = await self.list_task_ids()
        out = []
        for tid in ids:
            t = await self.load_task(tid)
            if not t:
                continue
            if state and t.get("state") != state:
                continue
            if agent_id and t.get("target_agent_id") != agent_id:
                continue
            out.append(t)
        return out


shared_store = SharedTaskStore()


# ---------------------------------------------------------------------------
# 2. ConsistentHashRing：一致性哈希路由
# ---------------------------------------------------------------------------
class ConsistentHashRing:
    """标准一致性哈希环，虚拟节点均匀分布。

    - hashlib.md5 做哈希；每节点 vnodes 个虚拟点；
    - add_node / remove_node / get_node(key)；
    - get_node_healthy(key, healthy_nodes)：从环上顺时针找第一个在健康集合内的节点。
    """

    def __init__(self, vnodes: int = 150) -> None:
        self.vnodes = vnodes
        self._ring: dict[int, str] = {}
        self._sorted: list[int] = []
        self._nodes: set[str] = set()

    @staticmethod
    def _hash(key: str) -> int:
        return int(hashlib.md5(key.encode("utf-8"), usedforsecurity=False).hexdigest(), 16)

    def add_node(self, node_id: str) -> None:
        if node_id in self._nodes:
            return
        self._nodes.add(node_id)
        for i in range(self.vnodes):
            h = self._hash(f"{node_id}#{i}")
            self._ring[h] = node_id
        self._sorted = sorted(self._ring.keys())

    def remove_node(self, node_id: str) -> None:
        if node_id not in self._nodes:
            return
        self._nodes.discard(node_id)
        for i in range(self.vnodes):
            h = self._hash(f"{node_id}#{i}")
            self._ring.pop(h, None)
        self._sorted = sorted(self._ring.keys())

    def nodes(self) -> set[str]:
        return set(self._nodes)

    def get_node(self, key: str) -> Optional[str]:
        if not self._sorted:
            return None
        h = self._hash(key)
        # 二分找第一个 >= h 的位置
        lo, hi = 0, len(self._sorted) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if self._sorted[mid] >= h:
                hi = mid - 1
            else:
                lo = mid + 1
        idx = lo if lo < len(self._sorted) else 0
        return self._ring[self._sorted[idx]]

    def get_node_healthy(self,
                         key: str,
                         healthy: Iterable[str]) -> Optional[str]:
        """从环上顺时针找第一个落在 healthy 集合里的节点。"""
        healthy_set = set(healthy)
        if not healthy_set:
            return None
        if not self._sorted:
            # 环还没建：直接取健康集合第一个，保证可用
            return sorted(healthy_set)[0]
        h = self._hash(key)
        lo, hi = 0, len(self._sorted) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if self._sorted[mid] >= h:
                hi = mid - 1
            else:
                lo = mid + 1
        n = len(self._sorted)
        for step in range(n):
            idx = (lo + step) % n
            node = self._ring[self._sorted[idx]]
            if node in healthy_set:
                return node
        return None


# 全局环：由 dispatch 在选 Agent 时根据候选节点动态构建（无状态，每请求重建开销可忽略）
def _build_ring(candidates: list[str]) -> ConsistentHashRing:
    ring = ConsistentHashRing()
    for c in candidates:
        ring.add_node(c)
    return ring


# ---------------------------------------------------------------------------
# 3. TaskMigrator：超时检测 + 任务迁移
# ---------------------------------------------------------------------------
class TaskMigrator:
    """心跳超时 Agent 的 working 任务自动迁移。"""

    def find_timed_out_agents(self,
                               db: Session,
                               timeout_seconds: int = 90) -> list[AgentRegistry]:
        """扫描 status==online 且 last_heartbeat_at 超过阈值的 Agent。"""
        threshold = utcnow() - timedelta(seconds=timeout_seconds)
        return (
            db.query(AgentRegistry)
            .filter(AgentRegistry.status == "online",
                    AgentRegistry.last_heartbeat_at.isnot(None),
                    AgentRegistry.last_heartbeat_at < threshold)
            .all()
        )

    def _pick_candidate(self,
                        db: Session,
                        old: AgentRegistry) -> Optional[AgentRegistry]:
        """为 old 找一个同 skill、同 tenant、online 的新候选（取负载最低）。"""
        from gateway.tasks.dispatch import _inflight_count, _parse_json_array
        candidates = []
        for a in db.query(AgentRegistry).filter(AgentRegistry.status == "online").all():
            if a.agent_id == old.agent_id:
                continue
            if old.tenant_id and a.tenant_id and a.tenant_id != old.tenant_id:
                continue
            # 能力重叠即可承接（old 的任一 capability / bound_tool 在 a 身上）
            old_caps = set(_parse_json_array(old.capabilities)) | set(_parse_json_array(old.bound_tools))
            a_caps = set(_parse_json_array(a.capabilities)) | set(_parse_json_array(a.bound_tools))
            if old_caps & a_caps:
                candidates.append(a)
        if not candidates:
            return None
        candidates.sort(key=lambda a: _inflight_count(db, a.agent_id))
        return candidates[0]

    def migrate_tasks_for_agent(self,
                                db: Session,
                                old_agent_id: str,
                                new_agent_id: str) -> int:
        """把 old_agent 名下 state==working 的任务改派到 new_agent，写迁移事件。"""
        tasks = (
            db.query(TaskRecord)
            .filter(TaskRecord.target_agent_id == old_agent_id,
                    TaskRecord.state == "working")
            .all()
        )
        moved = 0
        for t in tasks:
            t.target_agent_id = new_agent_id
            t.updated_at = utcnow()
            ev = TaskEvent(task_id=t.task_id,
                           from_state="working",
                           to_state="working",
                           note=f"auto-migrated from {old_agent_id}")
            db.add(ev)
            moved += 1
            # 同步写共享存储（best-effort）
            fire_task_saved(t)
            fire_event_appended(ev)
        db.commit()
        return moved

    async def _sync_task_and_event(self, t: TaskRecord, ev: TaskEvent) -> None:
        await shared_store.save_task(_task_to_dict(t))
        await shared_store.append_event(_event_to_dict(ev))

    def reassign_stale_tasks(self,
                             db: Session,
                             timeout_seconds: int = 90) -> dict:
        """完整流程：找超时 -> 找候选 -> 迁移 working 任务 -> 标记 old 为 offline。"""
        stale = self.find_timed_out_agents(db, timeout_seconds=timeout_seconds)
        report = {"stale_agents": [], "migrated": 0, "no_candidate": []}
        for old in stale:
            cand = self._pick_candidate(db, old)
            if cand is None:
                report["no_candidate"].append(old.agent_id)
                old.status = "offline"
                continue
            n = self.migrate_tasks_for_agent(db, old.agent_id, cand.agent_id)
            report["stale_agents"].append({
                "old": old.agent_id,
                "new": cand.agent_id,
                "moved": n,
            })
            report["migrated"] += n
            old.status = "offline"
        db.commit()
        return report


task_migrator = TaskMigrator()


# ---------------------------------------------------------------------------
# 4. TaskEventBus：状态变更广播
# ---------------------------------------------------------------------------
_STREAM_KEY = "gw:stream:tasks"


class TaskEventBus:
    """有 Redis 走 Streams，无 Redis 走进程内 asyncio.Queue。

    publish_update(task_id, state, note="") 幂等异步调用。
    subscribe() 返回一个 async iterator（订阅在迭代器创建时即注册）。
    """

    def __init__(self) -> None:
        self._mem_listeners: list[asyncio.Queue] = []

    def _is_redis(self) -> bool:
        return type(kv_store.backend).__name__ == "RedisBackend"

    async def publish_update(self,
                             task_id: str,
                             state: str,
                             note: str = "") -> None:
        payload = {
            "task_id": task_id,
            "state": state,
            "note": note or "",
            "timestamp": str(time.time()),
        }
        if self._is_redis():
            try:
                await kv_store.xadd(_STREAM_KEY, payload)
            except Exception:
                pass
        else:
            for q in list(self._mem_listeners):
                try:
                    q.put_nowait(payload)
                except asyncio.QueueFull:
                    pass

    def subscribe(self) -> "_EventIterator":
        """返回异步迭代器；订阅在迭代器构造时即注册到监听器列表。"""
        return _EventIterator(self)


event_bus = TaskEventBus()


class _EventIterator:
    """异步事件迭代器：内存模式走 asyncio.Queue；Redis 模式走 xread 轮询。"""

    def __init__(self, bus: TaskEventBus) -> None:
        self.bus = bus
        self._q: Optional[asyncio.Queue] = None
        self._redis_last_id: str = "0"
        if not bus._is_redis():
            self._q = asyncio.Queue(maxsize=1000)
            bus._mem_listeners.append(self._q)
        self._closed = False

    def __aiter__(self) -> "_EventIterator":
        return self

    async def __anext__(self) -> dict:
        if self._closed:
            raise StopAsyncIteration
        if self._q is not None:
            return await self._q.get()
        # Redis 模式：轮询 xread
        while True:
            try:
                resp = await kv_store.xread({_STREAM_KEY: self._redis_last_id},
                                            count=100)
            except Exception:
                await asyncio.sleep(0.3)
                continue
            if not resp:
                await asyncio.sleep(0.1)
                continue
            for _stream, entries in resp:
                for sid, fields in entries:
                    self._redis_last_id = sid
                    return {k: v for k, v in fields.items()}

    async def aclose(self) -> None:
        self._closed = True
        if self._q is not None:
            try:
                self.bus._mem_listeners.remove(self._q)
            except ValueError:
                pass


# ---------------------------------------------------------------------------
# 辅助：ORM -> dict
# ---------------------------------------------------------------------------
def _task_to_dict(t: TaskRecord) -> dict:
    return {
        "task_id": t.task_id,
        "tenant_id": t.tenant_id,
        "app_id": t.app_id,
        "target_agent_id": t.target_agent_id,
        "created_by": t.created_by,
        "skill": t.skill,
        "title": t.title,
        "state": t.state,
        "parent_task_id": t.parent_task_id,
        "result_type": t.result_type,
        "wait_reason": t.wait_reason,
        "inflight": t.inflight,
        "result_summary": t.result_summary,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
        "completed_at": t.completed_at.isoformat() if t.completed_at else None,
    }


def _event_to_dict(ev: TaskEvent) -> dict:
    return {
        "id": ev.id,
        "task_id": ev.task_id,
        "from_state": ev.from_state,
        "to_state": ev.to_state,
        "note": ev.note or "",
        "at": ev.at.isoformat() if ev.at else None,
    }


# 暴露给 dispatch 用的同步触发辅助
def _fire(coro) -> None:
    """在同步上下文中触发一个协程：有运行中的 loop 就 create_task，否则 asyncio.run。

    best-effort：镜像写入失败不影响主流程。
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        try:
            asyncio.run(coro)
        except Exception:
            pass
        return
    # 在运行中的 loop 里（async 代码直接调用了 sync dispatch）
    task = loop.create_task(coro)
    # 避免被 GC
    _fire._bg.add(task)
    task.add_done_callback(_fire._bg.discard)


_fire._bg = set()


def fire_task_saved(t: TaskRecord) -> None:
    """dispatch 在同步上下文中调用：把 task 镜像到 shared_store。"""
    _fire(shared_store.save_task(_task_to_dict(t)))


def fire_event_published(task_id: str, state: str, note: str = "") -> None:
    _fire(event_bus.publish_update(task_id, state, note))


def fire_event_appended(ev: TaskEvent) -> None:
    _fire(shared_store.append_event(_event_to_dict(ev)))
