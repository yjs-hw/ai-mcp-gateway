"""任务分派：选 Agent、建任务、状态迁移、恢复与授权。

治理对象从"单次工具调用"上移到"任务生命周期"：
- create_task 按能力（capabilities / bound_tools）+ 负载（inflight 工作任务数）+
  心跳新鲜度选一个 online Agent；同负载多副本时用 task_id 做一致性哈希锁定；
- 状态机严格按 A2A v1.0.0（见 state.py），任何非法迁移直接 raise；
- 终态时清空 inflight，中断（input_required/auth_required）时落 wait_reason；
- 每次状态变更后通过 SharedTaskStore 镜像 + TaskEventBus 广播（best-effort）。
"""
import json
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from gateway.models import AgentRegistry, TaskEvent, TaskRecord
from gateway.tasks import state as S
from gateway.tasks.distributed import (
    ConsistentHashRing,
    fire_event_appended,
    fire_event_published,
    fire_task_saved,
)


def _parse_json_array(text: str) -> list:
    try:
        v = json.loads(text or "[]")
        return v if isinstance(v, list) else []
    except (json.JSONDecodeError, TypeError):
        return []


def _inflight_count(db: Session, agent_id: str) -> int:
    """某 Agent 当前处于 working 态的任务数（负载信号）。"""
    return (
        db.query(TaskRecord)
        .filter(TaskRecord.target_agent_id == agent_id,
                TaskRecord.state == S.WORKING)
        .count()
    )


def select_agent(
    db: Session,
    skill: str,
    tenant_id: Optional[str] = None,
    task_id: Optional[str] = None,
) -> Optional[AgentRegistry]:
    """按 skill 选目标 Agent。

    候选 = status==online 且（capabilities 含 skill 或 bound_tools 含 skill）。
    排序：inflight 工作任务数升序 → last_heartbeat_at 降序（最新心跳优先）。
    当多个候选并列最低 inflight 且传入了 task_id 时，用一致性哈希锁定副本，
    避免同一任务在多副本间漂移；未传 task_id 时退化为原负载/心跳排序。
    """
    q = db.query(AgentRegistry).filter(AgentRegistry.status == "online")
    if tenant_id:
        q = q.filter((AgentRegistry.tenant_id == tenant_id)
                     | (AgentRegistry.tenant_id.is_(None)))
    candidates = []
    for a in q.all():
        caps = set(_parse_json_array(a.capabilities))
        bound = set(_parse_json_array(a.bound_tools))
        if skill in caps or skill in bound:
            candidates.append(a)
    if not candidates:
        return None
    candidates.sort(key=lambda a: (
        _inflight_count(db, a.agent_id),
        -(a.last_heartbeat_at.timestamp() if a.last_heartbeat_at else 0.0),
    ))

    # 找并列最低 inflight 的集合
    min_inflight = _inflight_count(db, candidates[0].agent_id)
    tied = [a for a in candidates if _inflight_count(db, a.agent_id) == min_inflight]

    if task_id and len(tied) > 1:
        ring = ConsistentHashRing()
        for a in tied:
            ring.add_node(a.agent_id)
        picked_id = ring.get_node_healthy(task_id, [a.agent_id for a in tied])
        if picked_id:
            for a in tied:
                if a.agent_id == picked_id:
                    return a
    return candidates[0]


def _write_event(
    db: Session, task_id: str, frm: str, to: str, note: str = ""
) -> TaskEvent:
    ev = TaskEvent(task_id=task_id, from_state=frm, to_state=to, note=note or "")
    db.add(ev)
    db.flush()
    fire_event_appended(ev)
    return ev


def transition(
    db: Session, task_id: str, to: str, note: str = ""
) -> TaskRecord:
    """通用状态迁移：校验合法、写 TaskRecord + TaskEvent、终态清 inflight。"""
    task = db.query(TaskRecord).filter(TaskRecord.task_id == task_id).first()
    if task is None:
        raise ValueError(f"task not found: {task_id}")
    frm = task.state
    if not S.can_transition(frm, to):
        raise ValueError(f"illegal transition: {frm} -> {to}")
    _write_event(db, task_id, frm, to, note)
    task.state = to
    task.updated_at = datetime.utcnow()
    if to == S.INPUT_REQUIRED:
        task.result_type = "input_required"
    elif to in (S.COMPLETED, S.FAILED, S.CANCELED, S.REJECTED):
        task.inflight = 0
        task.completed_at = datetime.utcnow()
        if to == S.COMPLETED:
            task.result_type = "complete"
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    fire_event_published(task.task_id, task.state, note)
    return task


def create_task(
    db: Session,
    skill: str,
    title: str = "",
    created_by: Optional[str] = None,
    tenant_id: Optional[str] = None,
    app_id: Optional[str] = None,
    parent_task_id: Optional[str] = None,
) -> TaskRecord:
    """建任务：选不到在线 Agent 直接落 rejected；选中则 submitted→working。"""
    # 提前生成 task_id，供一致性哈希在多副本间锁定同一副本
    new_task_id = uuid.uuid4().hex
    agent = select_agent(db, skill, tenant_id=tenant_id, task_id=new_task_id)
    task = TaskRecord(
        task_id=new_task_id,
        tenant_id=tenant_id,
        app_id=app_id,
        target_agent_id=agent.agent_id if agent else "",
        created_by=created_by,
        skill=skill,
        title=title or "",
        state=S.SUBMITTED,
        parent_task_id=parent_task_id,
    )
    db.add(task)
    db.commit()
    db.refresh(task)

    if agent is None:
        # 无候选：直接 rejected，不占 inflight
        _write_event(db, task.task_id, S.SUBMITTED, S.REJECTED,
                     f"no online agent for skill={skill}")
        task.state = S.REJECTED
        task.completed_at = datetime.utcnow()
        db.commit()
        db.refresh(task)
        fire_task_saved(task)
        fire_event_published(task.task_id, task.state,
                             f"no online agent for skill={skill}")
        return task

    # submitted -> working
    _write_event(db, task.task_id, S.SUBMITTED, S.WORKING, "dispatched")
    task.state = S.WORKING
    task.inflight = 1
    agent.today_calls = (agent.today_calls or 0) + 1
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    fire_event_published(task.task_id, task.state, "dispatched")
    return task


def interrupt_for_input(
    db: Session, task_id: str, wait_reason: str, result_summary: str = ""
) -> TaskRecord:
    """working -> input_required（由 pipeline 在工具要求补输入时调用）。"""
    task = transition(db, task_id, S.INPUT_REQUIRED, note=wait_reason)
    task.wait_reason = wait_reason
    if result_summary:
        task.result_summary = result_summary
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    return task


def interrupt_for_auth(
    db: Session, task_id: str, wait_reason: str
) -> TaskRecord:
    """working -> auth_required（金额/高风险需人工批准）。"""
    task = transition(db, task_id, S.AUTH_REQUIRED, note=wait_reason)
    task.wait_reason = wait_reason
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    return task


def resume_task(db: Session, task_id: str, input_payload: dict) -> TaskRecord:
    """input_required -> working：清空 wait_reason，note 记录输入摘要。"""
    task = db.query(TaskRecord).filter(TaskRecord.task_id == task_id).first()
    if task is None:
        raise ValueError(f"task not found: {task_id}")
    if task.state != S.INPUT_REQUIRED:
        raise ValueError(f"resume only allowed from input_required, got {task.state}")
    summary = json.dumps(input_payload or {}, ensure_ascii=False)[:255]
    task = transition(db, task_id, S.WORKING, note=f"resume with input: {summary}")
    task.wait_reason = None
    task.result_type = None
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    return task


def authorize_task(
    db: Session, task_id: str, approved: bool, note: str = ""
) -> TaskRecord:
    """auth_required -> working（批准）或 -> rejected（拒绝）。"""
    task = db.query(TaskRecord).filter(TaskRecord.task_id == task_id).first()
    if task is None:
        raise ValueError(f"task not found: {task_id}")
    if task.state != S.AUTH_REQUIRED:
        raise ValueError(f"authorize only allowed from auth_required, got {task.state}")
    target = S.WORKING if approved else S.REJECTED
    task = transition(db, task_id, target,
                      note=note or ("approved" if approved else "rejected"))
    task.wait_reason = None
    if not approved:
        task.result_type = None
    db.commit()
    db.refresh(task)
    fire_task_saved(task)
    return task
