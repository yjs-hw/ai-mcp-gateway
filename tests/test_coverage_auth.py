"""L0 离线回归：gateway.security.auth 租户/应用/智能体凭证认证与懒迁移。

使用 tmp_path 下的真实 SQLite 文件与一次性租户/应用/智能体数据；
不访问网络，不读写仓库里的 gateway.db 或真实密钥。
"""
import sys

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base
from gateway.errors import GatewayError
from gateway.models import AgentRegistry, App, Tenant
from gateway.security import auth, crypto


@pytest.fixture(autouse=True)
def _stable_dev_key(monkeypatch):
    """认证测试固定使用 dev 主密钥，避免受其它用例的主密钥轮换影响。"""
    monkeypatch.setenv("GATEWAY_DEV_BYPASS", "1")
    monkeypatch.delenv("GATEWAY_MASTER_KEY", raising=False)
    crypto.reset_key_cache()
    try:
        yield
    finally:
        crypto.reset_key_cache()


@pytest.fixture
def session(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'auth.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, future=True
    )
    db = factory()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _add_tenant(
    db,
    *,
    name,
    api_key,
    mode="hashed",
    secret="tenant-signing-secret",
    enabled=True,
    app_key=None,
    app_mode="hashed",
    app_enabled=True,
):
    if mode == "hashed":
        stored_key, stored_hash = crypto.encrypt_token(api_key), crypto.token_hash(api_key)
    elif mode == "plain":
        stored_key, stored_hash = api_key, ""
    elif mode == "legacy_enc":
        stored_key, stored_hash = crypto.encrypt_token(api_key), ""
    else:
        raise AssertionError(f"unknown tenant mode: {mode}")
    tenant = Tenant(
        name=name,
        api_key=stored_key,
        api_key_hash=stored_hash,
        secret=secret,
        enabled=enabled,
    )
    db.add(tenant)
    db.flush()
    app = None
    if app_key is not None:
        if app_mode == "hashed":
            stored_app, app_hash = crypto.encrypt_token(app_key), crypto.token_hash(app_key)
        elif app_mode == "plain":
            stored_app, app_hash = app_key, ""
        elif app_mode == "legacy_enc":
            stored_app, app_hash = crypto.encrypt_token(app_key), ""
        else:
            raise AssertionError(f"unknown app mode: {app_mode}")
        app = App(
            tenant_id=tenant.id,
            name=f"{name}-app",
            app_key=stored_app,
            app_key_hash=app_hash,
            enabled=app_enabled,
        )
        db.add(app)
        db.flush()
    db.commit()
    return tenant, app


def _add_agent(
    db,
    *,
    name,
    agent_key="",
    tenant_id=None,
    status="online",
    mode="hashed",
):
    if mode == "hashed":
        credential, digest = crypto.encrypt_token(agent_key), crypto.token_hash(agent_key)
    elif mode == "plain":
        credential, digest = agent_key, ""
    elif mode == "legacy_enc":
        credential, digest = crypto.encrypt_token(agent_key), ""
    elif mode == "corrupt":
        credential, digest = "enc:v2:deadbeef:AAAA", ""
    else:
        raise AssertionError(f"unknown agent mode: {mode}")
    agent = AgentRegistry(
        agent_id=f"agent-{name}",
        name=name,
        auth_credential=credential,
        auth_hash=digest,
        tenant_id=tenant_id,
        status=status,
    )
    db.add(agent)
    db.commit()
    return agent


def _expect_unauthorized(func, *args, contains):
    with pytest.raises(GatewayError) as excinfo:
        func(*args)
    err = excinfo.value
    assert err.status_code == 401
    assert err.error_code == "unauthorized"
    assert contains in err.message
    return err


def test_hash_indexed_tenant_and_app_authenticate(session):
    tenant, app = _add_tenant(
        session, name="hash", api_key="sk-hash-1", secret="", app_key="app-hash-1"
    )

    got_tenant, got_app = auth.authenticate(session, "sk-hash-1")
    assert got_tenant.id == tenant.id
    assert got_app is None

    got_tenant, got_app = auth.authenticate(session, "sk-hash-1", "app-hash-1")
    assert got_tenant.id == tenant.id
    assert got_app.id == app.id


def test_missing_or_unknown_tenant_key_is_unauthorized(session):
    _add_tenant(session, name="known", api_key="sk-known", secret="")

    _expect_unauthorized(auth.authenticate, session, "", contains="缺少 API 密钥")
    _expect_unauthorized(auth.authenticate, session, None, contains="缺少 API 密钥")
    _expect_unauthorized(
        auth.authenticate, session, "sk-unknown", contains="API 密钥无效或租户已停用"
    )


def test_disabled_tenant_is_rejected_even_with_matching_hash(session):
    _add_tenant(session, name="off", api_key="sk-off", secret="", enabled=False)

    _expect_unauthorized(
        auth.authenticate, session, "sk-off", contains="API 密钥无效或租户已停用"
    )


def test_plaintext_tenant_is_lazily_migrated_to_ciphertext_and_hash(session):
    tenant, _ = _add_tenant(
        session,
        name="legacy-plain",
        api_key="plain-tenant-key",
        mode="plain",
        secret="plain-signing-secret",
    )

    got, app = auth.authenticate(session, "plain-tenant-key")

    assert got.id == tenant.id
    assert app is None
    session.expire_all()
    row = session.query(Tenant).filter_by(id=tenant.id).one()
    assert row.api_key_hash == crypto.token_hash("plain-tenant-key")
    assert crypto.is_v2(row.api_key)
    assert crypto.decrypt_token(row.api_key) == "plain-tenant-key"
    assert crypto.is_v2(row.secret)
    assert crypto.decrypt_token(row.secret) == "plain-signing-secret"
    # 迁移后再次认证直接命中哈希索引
    assert auth.authenticate(session, "plain-tenant-key")[0].id == tenant.id


def test_legacy_encrypted_tenant_without_hash_is_migrated_without_reencrypting(session):
    tenant, _ = _add_tenant(
        session,
        name="legacy-enc",
        api_key="legacy-enc-key",
        mode="legacy_enc",
        secret="",
    )
    original_cipher = tenant.api_key

    got, _ = auth.authenticate(session, "legacy-enc-key")

    assert got.id == tenant.id
    session.expire_all()
    row = session.query(Tenant).filter_by(id=tenant.id).one()
    assert row.api_key == original_cipher
    assert row.api_key_hash == crypto.token_hash("legacy-enc-key")


def test_tenant_migration_failure_rolls_back_and_still_authenticates(session, monkeypatch):
    tenant, _ = _add_tenant(
        session,
        name="rollback",
        api_key="plain-rollback-key",
        mode="plain",
        secret="rollback-secret",
    )

    def boom(*args, **kwargs):
        raise RuntimeError("encryption temporarily unavailable")

    monkeypatch.setattr(auth, "encrypt_token", boom)

    got, app = auth.authenticate(session, "plain-rollback-key")

    assert got.id == tenant.id
    assert app is None
    session.expire_all()
    row = session.query(Tenant).filter_by(id=tenant.id).one()
    assert row.api_key == "plain-rollback-key"
    assert not row.api_key_hash
    assert row.secret == "rollback-secret"


def test_authentication_survives_integrity_import_failure(session, monkeypatch):
    tenant, _ = _add_tenant(
        session, name="integrity-down", api_key="sk-integrity-down", secret=""
    )
    monkeypatch.setitem(sys.modules, "gateway.security.integrity", None)

    got, _ = auth.authenticate(session, "sk-integrity-down")

    assert got.id == tenant.id


def test_app_key_must_belong_to_tenant(session):
    tenant, app = _add_tenant(
        session, name="ta", api_key="sk-ta", secret="", app_key="app-ta"
    )
    _add_tenant(session, name="tb", api_key="sk-tb", secret="", app_key="app-tb")

    got_tenant, got_app = auth.authenticate(session, "sk-ta", "app-ta")
    assert got_tenant.id == tenant.id
    assert got_app.id == app.id

    _expect_unauthorized(
        auth.authenticate, session, "sk-ta", "app-tb", contains="应用密钥无效"
    )
    _expect_unauthorized(
        auth.authenticate, session, "sk-ta", "app-missing", contains="应用密钥无效"
    )


def test_disabled_app_is_rejected(session):
    _add_tenant(
        session,
        name="app-off",
        api_key="sk-app-off",
        secret="",
        app_key="app-off",
        app_enabled=False,
    )

    _expect_unauthorized(
        auth.authenticate, session, "sk-app-off", "app-off", contains="应用密钥无效"
    )


def test_plaintext_app_key_is_lazily_migrated(session):
    tenant, app = _add_tenant(
        session,
        name="app-plain",
        api_key="sk-app-plain",
        secret="",
        app_key="plain-app-key",
        app_mode="plain",
    )

    got_tenant, got_app = auth.authenticate(session, "sk-app-plain", "plain-app-key")

    assert got_tenant.id == tenant.id
    assert got_app.id == app.id
    session.expire_all()
    row = session.query(App).filter_by(id=app.id).one()
    assert row.app_key_hash == crypto.token_hash("plain-app-key")
    assert crypto.is_v2(row.app_key)
    assert crypto.decrypt_token(row.app_key) == "plain-app-key"


def test_legacy_encrypted_app_key_without_hash_keeps_ciphertext(session):
    tenant, app = _add_tenant(
        session,
        name="app-enc",
        api_key="sk-app-enc",
        secret="",
        app_key="enc-app-key",
        app_mode="legacy_enc",
    )
    original_cipher = app.app_key

    got_tenant, got_app = auth.authenticate(session, "sk-app-enc", "enc-app-key")

    assert got_tenant.id == tenant.id
    assert got_app.id == app.id
    session.expire_all()
    row = session.query(App).filter_by(id=app.id).one()
    assert row.app_key == original_cipher
    assert row.app_key_hash == crypto.token_hash("enc-app-key")


def test_app_migration_failure_rolls_back_and_still_authenticates(session, monkeypatch):
    tenant, app = _add_tenant(
        session,
        name="app-rollback",
        api_key="sk-app-rollback",
        secret="",
        app_key="plain-app-rollback",
        app_mode="plain",
    )

    def boom(*args, **kwargs):
        raise RuntimeError("encryption temporarily unavailable")

    monkeypatch.setattr(auth, "encrypt_token", boom)

    got_tenant, got_app = auth.authenticate(
        session, "sk-app-rollback", "plain-app-rollback"
    )

    assert got_tenant.id == tenant.id
    assert got_app.id == app.id
    session.expire_all()
    row = session.query(App).filter_by(id=app.id).one()
    assert row.app_key == "plain-app-rollback"
    assert not row.app_key_hash


def test_agent_authenticates_by_hash_index_and_resolves_tenant(session):
    tenant, _ = _add_tenant(
        session, name="agent-tenant", api_key="sk-agent-tenant", secret=""
    )
    agent = _add_agent(
        session, agent_key="agent-secret-hash", name="hashed", tenant_id=tenant.id
    )

    got_tenant, got_agent = auth.authenticate_agent(session, "agent-secret-hash")

    assert got_tenant.id == tenant.id
    assert got_agent.id == agent.id


def test_agent_auth_rejects_empty_unknown_and_paused(session):
    tenant, _ = _add_tenant(
        session, name="agent-tenant2", api_key="sk-agent-tenant2", secret=""
    )
    _add_agent(
        session,
        agent_key="agent-paused-key",
        name="paused",
        tenant_id=tenant.id,
        status="paused",
    )
    _add_agent(
        session,
        agent_key="agent-offline-key",
        name="offline",
        tenant_id=tenant.id,
        status="offline",
    )

    assert auth.authenticate_agent(session, "") == (None, None)
    assert auth.authenticate_agent(session, "   ") == (None, None)
    assert auth.authenticate_agent(session, None) == (None, None)
    assert auth.authenticate_agent(session, "agent-unknown-key") == (None, None)
    assert auth.authenticate_agent(session, "agent-paused-key") == (None, None)
    got_tenant, got_agent = auth.authenticate_agent(session, "agent-offline-key")
    assert got_tenant.id == tenant.id
    assert got_agent.status == "offline"


def test_agent_legacy_scan_skips_undecryptable_and_migrates_encrypted(session):
    tenant, _ = _add_tenant(
        session, name="agent-scan", api_key="sk-agent-scan", secret=""
    )
    _add_agent(session, name="corrupt", tenant_id=tenant.id, mode="corrupt")
    agent = _add_agent(
        session,
        agent_key="legacy-encrypted-agent-key",
        name="legacy-enc",
        tenant_id=tenant.id,
        mode="legacy_enc",
    )
    original_cipher = agent.auth_credential

    got_tenant, got_agent = auth.authenticate_agent(session, "legacy-encrypted-agent-key")

    assert got_tenant.id == tenant.id
    assert got_agent.id == agent.id
    session.expire_all()
    row = session.query(AgentRegistry).filter_by(id=agent.id).one()
    assert row.auth_hash == crypto.token_hash("legacy-encrypted-agent-key")
    assert row.auth_credential == original_cipher


def test_plaintext_agent_credential_is_lazily_encrypted(session):
    tenant, _ = _add_tenant(
        session, name="agent-plain", api_key="sk-agent-plain", secret=""
    )
    agent = _add_agent(
        session,
        agent_key="plain-agent-key",
        name="plain",
        tenant_id=tenant.id,
        mode="plain",
    )

    got_tenant, got_agent = auth.authenticate_agent(session, "plain-agent-key")

    assert got_tenant.id == tenant.id
    assert got_agent.id == agent.id
    session.expire_all()
    row = session.query(AgentRegistry).filter_by(id=agent.id).one()
    assert row.auth_hash == crypto.token_hash("plain-agent-key")
    assert crypto.is_v2(row.auth_credential)
    assert crypto.decrypt_token(row.auth_credential) == "plain-agent-key"


def test_agent_migration_failure_rolls_back_and_still_authenticates(session, monkeypatch):
    tenant, _ = _add_tenant(
        session, name="agent-rollback", api_key="sk-agent-rollback", secret=""
    )
    agent = _add_agent(
        session,
        agent_key="rollback-agent-key",
        name="rollback",
        tenant_id=tenant.id,
        mode="plain",
    )

    def boom(*args, **kwargs):
        raise RuntimeError("encryption temporarily unavailable")

    monkeypatch.setattr(auth, "encrypt_token", boom)

    got_tenant, got_agent = auth.authenticate_agent(session, "rollback-agent-key")

    assert got_tenant.id == tenant.id
    assert got_agent.id == agent.id
    session.expire_all()
    row = session.query(AgentRegistry).filter_by(id=agent.id).one()
    assert row.auth_credential == "rollback-agent-key"
    assert not row.auth_hash


def test_agent_tenant_fallback_uses_first_enabled_tenant(session):
    _add_tenant(
        session,
        name="disabled-first",
        api_key="sk-disabled-first",
        secret="",
        enabled=False,
    )
    enabled, _ = _add_tenant(
        session, name="enabled-second", api_key="sk-enabled-second", secret=""
    )
    agent = _add_agent(
        session,
        agent_key="orphan-agent-key",
        name="orphan",
        tenant_id="missing-tenant",
    )

    got_tenant, got_agent = auth.authenticate_agent(session, "orphan-agent-key")

    # 安全修复：缺失/停用租户的孤儿 Agent 不得回退借用其它启用租户
    assert agent.id is not None
    assert got_tenant is None and got_agent is None
    assert enabled.id is not None


def test_agent_without_any_tenant_returns_none_tenant(session):
    agent = _add_agent(
        session, agent_key="tenantless-agent-key", name="tenantless", tenant_id=None
    )

    got_tenant, got_agent = auth.authenticate_agent(session, "tenantless-agent-key")

    assert agent.id is not None
    assert got_tenant is None and got_agent is None
