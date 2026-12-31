"""敏感字段加密盘点与主密钥轮换（rekey）。

覆盖七类落库凭据：
- 租户 API Key / 签名 Secret
- 应用 App Key
- 管理员 Admin Key
- 智能体凭证
- 外部 MCP Server Token
- 模型通道 API Key

rekey 是幂等的：所有值统一转换为当前主密钥的 v2 信封密文，并补齐
不可逆查找哈希；``apply=False`` 时只做盘点不写库。
"""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from gateway.models import (
    AdminUser,
    AgentRegistry,
    App,
    McpServer,
    ModelChannel,
    Tenant,
)
from gateway.security.crypto import (
    CryptoError,
    decrypt_token,
    is_encrypted,
    is_legacy_v1,
    is_v2,
    key_status,
    rekey_value,
    token_hash,
)

# (模型, 字段, 查找哈希列)
SECRET_FIELDS: list[tuple[Any, str, str | None]] = [
    (Tenant, "api_key", "api_key_hash"),
    (Tenant, "secret", None),
    (App, "app_key", "app_key_hash"),
    (AdminUser, "admin_key", "admin_key_hash"),
    (AgentRegistry, "auth_credential", "auth_hash"),
    (McpServer, "auth_token", None),
    # stdio MCP 的自定义环境变量可能含第三方密钥，随主密钥轮换一并重加密
    (McpServer, "env_json", None),
    (ModelChannel, "api_key", None),
]


def _kid_of(stored: str) -> str:
    if is_v2(stored):
        parts = stored.split(":")
        return parts[2] if len(parts) > 2 else ""
    return ""


def encryption_report(db: Session) -> dict:
    """只读盘点：每类字段的 v2 / 旧版 v1 / 明文数量与密钥版本分布。"""
    fields: list[dict] = []
    total_v2 = total_v1 = total_plain = total_placeholder = 0
    for model, field, hash_col in SECRET_FIELDS:
        rows = db.query(model).all()
        v2 = v1 = plain = empty = placeholder = 0
        kids: dict[str, int] = {}
        for row in rows:
            value = getattr(row, field, "") or ""
            if not value:
                empty += 1
            elif is_v2(value):
                v2 += 1
                kid = _kid_of(value)
                kids[kid] = kids.get(kid, 0) + 1
            elif is_legacy_v1(value):
                v1 += 1
            elif "REPLACE" in value.upper():
                placeholder += 1
            else:
                plain += 1
        total_v2 += v2
        total_v1 += v1
        total_plain += plain
        total_placeholder += placeholder
        fields.append({
            "table": model.__tablename__,
            "field": field,
            "hash_index": bool(hash_col),
            "rows": len(rows),
            "encrypted_v2": v2,
            "legacy_v1": v1,
            "plaintext": plain,
            "placeholder": placeholder,
            "empty": empty,
            "key_ids": kids,
        })
    status = key_status()
    return {
        "algorithm": status["algorithm"],
        "kdf": status["kdf"],
        "current_key_id": status["current_key_id"],
        "key_source": status["source"],
        "key_file": status["key_file"],
        "available_key_ids": status["available_key_ids"],
        "dev_mode": status["dev_mode"],
        "totals": {
            "encrypted_v2": total_v2,
            "legacy_v1": total_v1,
            "plaintext": total_plain,
            "placeholder": total_placeholder,
        },
        "needs_rekey": bool(total_v1 or total_plain),
        "fields": fields,
    }


def rekey_database(db: Session, apply: bool = False) -> dict:
    """把所有敏感字段重加密为当前密钥的 v2 密文，并回填查找哈希。"""
    updated = 0
    skipped = 0
    errors: list[str] = []
    per_field: list[dict] = []
    for model, field, hash_col in SECRET_FIELDS:
        changed = 0
        seen = 0
        for row in db.query(model).all():
            value = getattr(row, field, "") or ""
            seen += 1
            if not value:
                continue
            if not is_encrypted(value) and "REPLACE" in value.upper():
                skipped += 1  # 演示占位符不加密（自助检查依赖该特征）
                continue
            try:
                new_value = rekey_value(value)
            except CryptoError as exc:
                errors.append(f"{model.__tablename__}.{field}: {exc}")
                continue
            if hash_col:
                try:
                    plain = decrypt_token(new_value)
                except CryptoError:
                    plain = new_value
                new_hash = token_hash(plain)
                if getattr(row, hash_col, "") != new_hash:
                    setattr(row, hash_col, new_hash)
                    changed += 1
            if new_value != value:
                setattr(row, field, new_value)
                changed += 1
        updated += changed
        per_field.append({
            "table": model.__tablename__, "field": field,
            "rows": seen, "changed": changed,
        })
    rolled_back = False
    if apply and not errors:
        db.commit()
    else:
        db.rollback()
        rolled_back = bool(apply and errors)
    return {
        "applied": bool(apply and not errors),
        "rolled_back": rolled_back,
        "updated": updated,
        "skipped": skipped,
        "errors": errors,
        "fields": per_field,
    }


def migrate_secrets_on_startup(db: Session) -> dict:
    """启动期自动迁移：明文/旧版密文 -> 当前密钥 v2 + 查找哈希。"""
    try:
        return rekey_database(db, apply=True)
    except Exception as exc:  # noqa: BLE001 - 不阻断启动
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return {"applied": False, "updated": 0, "errors": [str(exc)], "fields": []}


def rotate_key_in_place(db: Session) -> dict:
    """帮助函数：把当前密钥登记为历史密钥并清空缓存（供 keyctl 使用）。"""
    from gateway.security import crypto

    current = crypto._current_material()
    crypto.add_history_key(current)
    crypto.reset_key_cache()
    return rekey_database(db, apply=True)
