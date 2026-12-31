"""身份认证：多租户 API 密钥 + 应用级密钥校验（密文落库 + 哈希索引）。"""
from sqlalchemy.orm import Session

from gateway.errors import GatewayError
from gateway.models import App, Tenant
from gateway.security.crypto import (
    decrypt_token,
    encrypt_token,
    token_hash,
    verify_token,
)


def _upgrade_tenant_hash(db: Session, tenant: Tenant, api_key: str) -> Tenant:
    """懒迁移：补齐查找哈希并把明文/旧版密文升级为 v2 密文。"""
    try:
        tenant.api_key_hash = token_hash(api_key)
        if not tenant.api_key or not tenant.api_key.startswith("enc:"):
            tenant.api_key = encrypt_token(api_key)
        if tenant.secret and not tenant.secret.startswith("enc:"):
            tenant.secret = encrypt_token(tenant.secret)
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
    return tenant


def _find_tenant(db: Session, api_key: str) -> Tenant | None:
    digest = token_hash(api_key)
    tenant = (
        db.query(Tenant)
        .filter(Tenant.api_key_hash == digest, Tenant.enabled.is_(True))
        .first()
    )
    if tenant is not None:
        return tenant
    # 兼容旧库（无哈希列）：逐条解密比较，成功后自动迁移
    for candidate in db.query(Tenant).filter(Tenant.enabled.is_(True)).all():
        if verify_token(api_key, candidate.api_key_hash or "", candidate.api_key or ""):
            if not candidate.api_key_hash:
                return _upgrade_tenant_hash(db, candidate, api_key)
            return candidate
    return None


def _find_app(db: Session, tenant_id: str, app_key: str) -> App | None:
    digest = token_hash(app_key)
    app = (
        db.query(App)
        .filter(
            App.app_key_hash == digest,
            App.tenant_id == tenant_id,
            App.enabled.is_(True),
        )
        .first()
    )
    if app is not None:
        return app
    for candidate in (
        db.query(App)
        .filter(App.tenant_id == tenant_id, App.enabled.is_(True))
        .all()
    ):
        if verify_token(app_key, candidate.app_key_hash or "", candidate.app_key or ""):
            try:
                candidate.app_key_hash = digest
                if not candidate.app_key.startswith("enc:"):
                    candidate.app_key = encrypt_token(app_key)
                db.commit()
            except Exception:  # noqa: BLE001
                db.rollback()
            return candidate
    return None


def authenticate(
    db: Session, api_key: str, app_key: str | None = None
) -> tuple[Tenant, App | None]:
    """校验租户密钥，可选校验应用密钥。

    查找使用不可逆 SHA-256 索引；旧库明文/旧版密文自动懒迁移到
    AES-256-GCM v2 密文。数据库落盘内容不再包含可直接使用的明文 Key。
    """
    # 碎片化完整性校验点（轻量采样；失败在生产环境延迟后退出）
    try:
        from gateway.security.integrity import scattered_check
        scattered_check("auth")
    except Exception:  # noqa: BLE001
        pass

    if not api_key:
        raise GatewayError("缺少 API 密钥（X-API-Key）", 401, "unauthorized")

    tenant = _find_tenant(db, api_key)
    if tenant is None:
        raise GatewayError("API 密钥无效或租户已停用", 401, "unauthorized")

    app = None
    if app_key:
        app = _find_app(db, tenant.id, app_key)
        if app is None:
            raise GatewayError("应用密钥无效", 401, "unauthorized")

    return tenant, app


def authenticate_agent(db: Session, agent_key: str):
    """用智能体凭证认证：返回 (tenant, agent)；无效返回 (None, None)。

    智能体凭证在注册时只显示一次，库里存的是 AES-GCM 密文 + 哈希索引。
    对旧库无哈希的凭证，首次认证成功后自动迁移。
    """
    import hmac as _hmac

    from gateway.models import AgentRegistry

    key = (agent_key or "").strip()
    if not key:
        return None, None

    digest = token_hash(key)
    agent = (
        db.query(AgentRegistry)
        .filter(AgentRegistry.auth_hash == digest)
        .first()
    )
    if agent is None:
        # 兼容旧数据：逐个解密比较（成功后自动补齐哈希）
        for candidate in db.query(AgentRegistry).all():
            try:
                stored = decrypt_token(candidate.auth_credential or "")
            except Exception:  # noqa: BLE001
                continue
            if stored and _hmac.compare_digest(stored, key):
                try:
                    candidate.auth_hash = digest
                    if candidate.auth_credential and not candidate.auth_credential.startswith("enc:"):
                        candidate.auth_credential = encrypt_token(key)
                    db.commit()
                except Exception:  # noqa: BLE001
                    db.rollback()
                agent = candidate
                break

    if agent is None:
        return None, None
    if (agent.status or "").lower() in ("paused", "disabled", "revoked"):
        return None, None

    # Agent 必须显式归属一个启用中的租户；没有归属/租户停用一律拒绝，
    # 不能回退到“第一个启用租户”（否则会造成跨租户越权与租户误配）。
    if not agent.tenant_id:
        return None, None
    tenant = (
        db.query(Tenant)
        .filter(Tenant.id == agent.tenant_id, Tenant.enabled.is_(True))
        .first()
    )
    if tenant is None:
        return None, None
    return tenant, agent
