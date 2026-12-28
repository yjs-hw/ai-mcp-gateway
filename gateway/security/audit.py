"""审计日志落库：全量留存调用行为，支持事后溯源。"""
from sqlalchemy.orm import Session

from gateway.auth_session import current_actor
from gateway.models import AuditLog


def record_audit(db: Session, **fields) -> AuditLog:
    # 审计归属：谁登录/谁带 Key 就记谁，未登录的机器调用记空
    if not fields.get("operator"):
        actor = db.info.get("actor") or current_actor()
        fields["operator"] = actor.get("name", "")
    log = AuditLog(**fields)
    db.add(log)
    db.commit()
    return log
