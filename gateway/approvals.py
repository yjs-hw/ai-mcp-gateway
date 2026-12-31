"""双人复核：高危工具在涉密模式下需两名不同管理员批准。"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.errors import GatewayError
from gateway.models import ApprovalTicket


def _ttl_minutes() -> int:
    try:
        return max(1, int(settings.approval_ttl_minutes))
    except Exception:  # noqa: BLE001
        return 120


def params_hash(params: dict) -> str:
    raw = json.dumps(params or {}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_ticket(
    db: Session,
    *,
    tool_name: str,
    action: str,
    params: dict,
    request_id: str,
    required: int = 2,
    tenant_id: str = "",
) -> ApprovalTicket:
    ticket = ApprovalTicket(
        id=uuid.uuid4().hex,
        tool_name=tool_name,
        action=action,
        tenant_id=tenant_id or "",
        params_hash=params_hash(params),
        request_id=request_id,
        status="pending",
        required=max(2, int(required)),
        approvals="[]",
        expires_at=datetime.utcnow() + timedelta(minutes=_ttl_minutes()),
    )
    db.add(ticket)
    db.commit()
    return ticket


def _load(ticket: ApprovalTicket) -> list[dict]:
    try:
        data = json.loads(ticket.approvals or "[]")
        return data if isinstance(data, list) else []
    except Exception:  # noqa: BLE001
        return []


def _save(ticket: ApprovalTicket, approvals: list[dict]) -> None:
    ticket.approvals = json.dumps(approvals, ensure_ascii=False)


def _expired(ticket: ApprovalTicket) -> bool:
    return bool(ticket.expires_at and datetime.utcnow() > ticket.expires_at)


def approve(
    db: Session, ticket_id: str, approver: str, identity: str
) -> ApprovalTicket:
    ticket = db.get(ApprovalTicket, ticket_id)
    if ticket is None:
        raise GatewayError("复核工单不存在", 404, "approval_not_found")
    if _expired(ticket):
        raise GatewayError("复核工单已过期，请重新发起调用", 410, "approval_expired")
    if ticket.status == "rejected":
        raise GatewayError("该工单已被拒绝", 409, "approval_rejected")
    approvals = _load(ticket)
    key_hash = hashlib.sha256((identity or "").encode("utf-8")).hexdigest()[:16]
    if any(a.get("key_hash") == key_hash for a in approvals):
        raise GatewayError("同一个人不能复核两次，请让另一名管理员批准", 409, "duplicate_approver")
    approvals.append({
        "approver": approver,
        "key_hash": key_hash,
        "at": datetime.utcnow().isoformat(timespec="seconds"),
    })
    _save(ticket, approvals)
    if len(approvals) >= ticket.required:
        ticket.status = "approved"
        ticket.decided_at = datetime.utcnow()
    db.commit()
    return ticket


def reject(db: Session, ticket_id: str, approver: str, note: str = "") -> ApprovalTicket:
    ticket = db.get(ApprovalTicket, ticket_id)
    if ticket is None:
        raise GatewayError("复核工单不存在", 404, "approval_not_found")
    ticket.status = "rejected"
    ticket.decided_at = datetime.utcnow()
    approvals = _load(ticket)
    approvals.append({"approver": approver, "decision": "reject", "note": note,
                      "at": datetime.utcnow().isoformat(timespec="seconds")})
    _save(ticket, approvals)
    db.commit()
    return ticket


def assert_approved(
    db: Session,
    ticket_id: Optional[str],
    *,
    tool_name: str,
    action: str,
    params: dict,
    tenant_id: Optional[str] = None,
) -> ApprovalTicket:
    """确认调用前校验：工单存在、未过期、已双人批准、且与本次调用一致。"""
    if not ticket_id:
        raise GatewayError("涉密模式下的高危操作需要复核：请先由两名管理员批准", 403, "approval_required")
    ticket = db.get(ApprovalTicket, str(ticket_id))
    if ticket is None:
        raise GatewayError("复核工单不存在", 404, "approval_not_found")
    if _expired(ticket):
        raise GatewayError("复核工单已过期，请重新发起调用", 410, "approval_expired")
    if ticket.tool_name != tool_name:
        raise GatewayError("复核工单与本次调用的工具不一致", 403, "approval_mismatch")
    if (ticket.action or "") != (action or ""):
        raise GatewayError("复核工单与本次调用的动作不一致", 403, "approval_mismatch")
    if tenant_id is not None and str(ticket.tenant_id or "") != str(tenant_id):
        raise GatewayError("复核工单不属于当前租户", 403, "approval_mismatch")
    if ticket.status != "approved":
        done = len(_load(ticket))
        need = max(0, ticket.required - done)
        raise GatewayError(
            f"复核未完成：还需 {need} 名不同管理员批准（工单 {ticket.id}）",
            403,
            "approval_pending",
        )
    if ticket.params_hash != params_hash(params):
        raise GatewayError("复核内容与本次调用的参数不一致", 403, "approval_mismatch")
    if ticket.used_at is not None:
        raise GatewayError("复核工单已被使用，不能重复执行", 409, "approval_consumed")
    # 一次性消费：条件 UPDATE 原子核销，避免并发确认请求重复使用同一工单。
    from sqlalchemy import update

    now = datetime.utcnow()
    result = db.execute(
        update(ApprovalTicket)
        .where(
            ApprovalTicket.id == ticket.id,
            ApprovalTicket.status == "approved",
            ApprovalTicket.used_at.is_(None),
        )
        .values(used_at=now)
    )
    if result.rowcount != 1:
        db.rollback()
        raise GatewayError("复核工单已被使用，不能重复执行", 409, "approval_consumed")
    db.commit()
    db.refresh(ticket)
    return ticket


def pending_count(db: Session) -> int:
    return db.query(ApprovalTicket).filter(ApprovalTicket.status == "pending").count()


def serialize(ticket: ApprovalTicket) -> dict:
    return {
        "id": ticket.id,
        "tool_name": ticket.tool_name,
        "action": ticket.action,
        "status": ticket.status,
        "tenant_id": ticket.tenant_id or "",
        "required": ticket.required,
        "approvals": _load(ticket),
        "request_id": ticket.request_id,
        "created_at": ticket.created_at.isoformat() if ticket.created_at else None,
        "expires_at": ticket.expires_at.isoformat() if ticket.expires_at else None,
        "used_at": ticket.used_at.isoformat() if ticket.used_at else None,
    }
