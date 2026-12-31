"""企业级登录：账号/密钥 → 会话 Cookie，审计归属到人。

- 密码：scrypt（stdlib，无需额外依赖），格式 scrypt$salt$hash
- 会话：Cookie 里只放随机 token，库里存 SHA-256 哈希，12 小时过期
- 兼容：原有 X-Admin-Key 仍然可用（程序调用/过渡期），解析出同一套 actor
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from contextvars import ContextVar
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.errors import GatewayError
from gateway.models import AdminUser, UserSession

SESSION_COOKIE = "gw_session"
SESSION_HOURS = 12

# 登录失败限流：5 次 / 5 分钟（进程内；多副本时可换 Redis）
FAIL_WINDOW = 300
FAIL_LIMIT = 5
_fails: dict[str, list[float]] = {}
_fails_lock = threading.Lock()


def login_blocked(identity: str) -> int:
    """返回剩余锁定秒数；0 表示未锁定。"""
    now = time.time()
    with _fails_lock:
        arr = [t for t in _fails.get(identity, []) if now - t < FAIL_WINDOW]
        _fails[identity] = arr
        if len(arr) < FAIL_LIMIT:
            return 0
        return max(1, int(FAIL_WINDOW - (now - arr[0])))


def record_login_failure(identity: str) -> None:
    with _fails_lock:
        _fails.setdefault(identity, []).append(time.time())


def clear_login_failures(identity: str) -> None:
    with _fails_lock:
        _fails.pop(identity, None)

_actor: ContextVar[Optional[dict]] = ContextVar("gw_actor", default=None)


def current_actor() -> dict:
    return _actor.get() or {}


def set_actor(actor: Optional[dict]) -> None:
    _actor.set(actor or {})


def clear_actor() -> None:
    _actor.set({})


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_hex, hash_hex = (stored or "").split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex), n=2 ** 14, r=8, p=1, dklen=32
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:  # noqa: BLE001
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(
    db: Session, *, name: str, role: str, user_id: str = "", client_ip: str = ""
) -> str:
    token = secrets.token_urlsafe(32)
    db.add(UserSession(
        id=secrets.token_hex(16),
        token_hash=_token_hash(token),
        user_id=user_id or "",
        name=name,
        role=role,
        client_ip=client_ip or "",
        expires_at=datetime.utcnow() + timedelta(hours=SESSION_HOURS),
    ))
    db.commit()
    return token


def resolve_session(db: Session, token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    row = (
        db.query(UserSession)
        .filter(UserSession.token_hash == _token_hash(token), UserSession.revoked.is_(False))
        .first()
    )
    if row is None:
        return None
    if row.expires_at and row.expires_at < datetime.utcnow():
        return None
    tenant_id = ""
    if row.user_id:
        user = db.query(AdminUser).filter(AdminUser.id == row.user_id).first()
        tenant_id = (user.tenant_id if user else "") or ""
    return {"name": row.name, "role": row.role, "user_id": row.user_id,
            "via": "session", "tenant_id": tenant_id}


def revoke_session(db: Session, token: Optional[str]) -> None:
    if not token:
        return
    row = db.query(UserSession).filter(UserSession.token_hash == _token_hash(token)).first()
    if row is not None:
        row.revoked = True
        db.commit()


def find_user_by_admin_key(db: Session, key: str) -> Optional[AdminUser]:
    """按管理 Key 查找启用账号（哈希索引 + 旧数据懒迁移）。"""
    from gateway.security.crypto import encrypt_token, token_hash, verify_token

    digest = token_hash(key or "")
    user = (
        db.query(AdminUser)
        .filter(AdminUser.admin_key_hash == digest, AdminUser.enabled.is_(True))
        .first()
    )
    if user is not None:
        return user
    for candidate in db.query(AdminUser).filter(AdminUser.enabled.is_(True)).all():
        if verify_token(key, candidate.admin_key_hash or "", candidate.admin_key or ""):
            try:
                candidate.admin_key_hash = digest
                if candidate.admin_key and not candidate.admin_key.startswith("enc:"):
                    candidate.admin_key = encrypt_token(key)
                db.commit()
            except Exception:  # noqa: BLE001
                db.rollback()
            return candidate
    return None


def actor_from_key(db: Session, key: str) -> Optional[dict]:
    if not key:
        return None
    if hmac.compare_digest(key, settings.admin_master_key):
        return {"name": "master", "role": "owner", "user_id": "", "via": "key", "tenant_id": ""}
    # 审计员默认值只允许开发/测试模式使用；生产环境必须使用启动时生成的随机密钥。
    from gateway.security.keygen import DEFAULT_AUDITOR_KEY, is_dev_mode

    if (
        settings.admin_auditor_key
        and hmac.compare_digest(key, settings.admin_auditor_key)
        and (settings.admin_auditor_key != DEFAULT_AUDITOR_KEY or is_dev_mode())
    ):
        return {"name": "auditor", "role": "auditor", "user_id": "", "via": "key", "tenant_id": ""}
    user = find_user_by_admin_key(db, key)
    if user is None:
        return None
    return {"name": user.name, "role": user.role, "user_id": user.id, "via": "key", "tenant_id": user.tenant_id or ""}


def actor_from_login(db: Session, name: str, password: str) -> Optional[dict]:
    """账号密码登录：仅对已设置密码的启用账号生效。"""
    user = (
        db.query(AdminUser)
        .filter(AdminUser.name == name, AdminUser.enabled.is_(True))
        .first()
    )
    if user is None or not user.password_hash:
        return None
    if not verify_password(password, user.password_hash):
        return None
    user.last_login_at = datetime.utcnow()
    db.commit()
    return {"name": user.name, "role": user.role, "user_id": user.id, "via": "password", "tenant_id": user.tenant_id or ""}


def require_actor_in(actor: Optional[dict], *, write: bool = False) -> dict:
    if actor is None:
        raise GatewayError("未登录或登录已过期，请重新登录", 401, "admin_unauthorized")
    if write and actor.get("role") == "auditor":
        raise GatewayError("没有权限：审计员为只读账号，不能做修改操作", 403, "rbac_forbidden")
    return actor
