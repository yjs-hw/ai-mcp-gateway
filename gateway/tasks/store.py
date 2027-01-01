"""任务持久化辅助：对 TaskRecord/TaskEvent 的轻量查询封装。"""
from typing import Optional

from sqlalchemy.orm import Session

from gateway.models import TaskEvent, TaskRecord
from gateway.tasks import state as S


def get(db: Session, task_id: str) -> Optional[TaskRecord]:
    return db.query(TaskRecord).filter(TaskRecord.task_id == task_id).first()


def timeline(db: Session, task_id: str) -> list[TaskEvent]:
    return (
        db.query(TaskEvent)
        .filter(TaskEvent.task_id == task_id)
        .order_by(TaskEvent.at.asc())
        .all()
    )


def list_tasks(
    db: Session,
    state: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = 200,
    tenant_id: Optional[str] = None,
) -> list[TaskRecord]:
    q = db.query(TaskRecord)
    if state:
        q = q.filter(TaskRecord.state == state)
    if agent_id:
        q = q.filter(TaskRecord.target_agent_id == agent_id)
    if tenant_id:
        q = q.filter(TaskRecord.tenant_id == tenant_id)
    return q.order_by(TaskRecord.updated_at.desc()).limit(limit).all()


def counts(db: Session) -> dict:
    """仪表盘任务计数。"""
    total = db.query(TaskRecord).count()
    working = db.query(TaskRecord).filter(TaskRecord.state == S.WORKING).count()
    interrupted = (
        db.query(TaskRecord)
        .filter(TaskRecord.state.in_([S.INPUT_REQUIRED, S.AUTH_REQUIRED]))
        .count()
    )
    completed = db.query(TaskRecord).filter(TaskRecord.state == S.COMPLETED).count()
    return {
        "tasks_total": total,
        "tasks_working": working,
        "tasks_interrupted": interrupted,
        "tasks_completed": completed,
    }
