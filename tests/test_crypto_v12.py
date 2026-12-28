"""v1.2 加密底座测试：AES-GCM v2、HKDF 域分离、密钥环轮换与 DB rekey。"""
import base64
import hashlib
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from gateway.database import Base
from gateway.models import (
    AdminUser,
    AgentRegistry,
    App,
    McpServer,
    ModelChannel,
    Tenant,
)
from gateway.security import crypto, keymgmt


def test_v2_roundtrip_and_random_nonce():
    plain = "sk-test-secret-value-1234567890"
    c1 = crypto.encrypt_token(plain)
    c2 = crypto.encrypt_token(plain)
    assert c1.startswith("enc:v2:")
    assert c1 != c2  # 随机 nonce，同一明文密文不同
    assert crypto.is_v2(c1)
    assert crypto.decrypt_token(c1) == plain
    assert crypto.decrypt_token(c2) == plain
    assert crypto.encrypt_token(c1) == c1  # 幂等


def test_token_hash_is_deterministic_and_domain_separated():
    h1 = crypto.token_hash("sk-abc")
    h2 = crypto.token_hash("sk-abc")
    h3 = crypto.token_hash("sk-abd")
    assert h1 == h2 and h1 != h3
    assert len(h1) == 64
    assert "sk-abc" not in h1


def test_legacy_v1_ciphertext_still_decrypts():
    """旧版 enc: 密文（SHA256 主密钥派生）必须继续可解。"""
    material = "gw-dev-master-key-change-me"
    key = hashlib.sha256(material.encode()).digest()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, b"legacy-secret", None)
    legacy = "enc:" + base64.b64encode(nonce + ct).decode()
    assert crypto.decrypt_token(legacy) == "legacy-secret"
    assert crypto.is_legacy_v1(legacy)


def test_tampered_v2_ciphertext_raises():
    blob = crypto.encrypt_token("tamper-me")
    raw = bytearray(base64.b64decode(blob.rsplit(":", 1)[1]))
    raw[-1] ^= 0x01
    tampered = blob.rsplit(":", 1)[0] + ":" + base64.b64encode(bytes(raw)).decode()
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_token(tampered)


def test_keyfile_generation_and_rotation(monkeypatch, tmp_path):
    keyfile = tmp_path / "master_key.txt"
    monkeypatch.setenv("GATEWAY_MASTER_KEY_FILE", str(keyfile))
    monkeypatch.delenv("GATEWAY_DEV_BYPASS", raising=False)
    monkeypatch.delenv("GATEWAY_MASTER_KEY", raising=False)
    monkeypatch.delenv("GATEWAY_MASTER_KEYS", raising=False)
    crypto.reset_key_cache()
    try:
        status = crypto.key_status()
        assert status["key_file_exists"] is True
        assert keyfile.exists()
        kid_old = status["current_key_id"]
        cipher = crypto.encrypt_token("rotate-secret")
        assert cipher.split(":")[2] == kid_old

        rotation = crypto.rotate_master_key_file()
        assert rotation["new_key_id"] != rotation["old_key_id"]
        # 旧密文仍可通过历史密钥解密
        assert crypto.decrypt_token(cipher) == "rotate-secret"
        # rekey 后使用新密钥
        rekeyed = crypto.rekey_value(cipher)
        assert rekeyed.split(":")[2] == rotation["new_key_id"]
        assert crypto.decrypt_token(rekeyed) == "rotate-secret"
        assert rotation["old_key_id"] in crypto.key_status()["available_key_ids"]
    finally:
        crypto.reset_key_cache()


def test_rekey_database_removes_plaintext(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'rekey.db'}", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    db = Session()
    try:
        db.add_all([
            Tenant(name="t-rekey", api_key="plain-tenant-key", secret="plain-secret"),
            App(tenant_id="x", name="a", app_key="plain-app-key"),
            AdminUser(name="u", role="admin", admin_key="plain-admin-key"),
            AgentRegistry(agent_id="agent-x", name="agent", auth_credential="plain-agent-cred"),
            McpServer(name="m", url="http://127.0.0.1:1", auth_token="plain-mcp-token"),
            ModelChannel(
                name="c", provider="openai", model="m",
                capabilities="chat", base_url="http://127.0.0.1:1", api_key="plain-channel-key",
            ),
        ])
        db.commit()

        report = keymgmt.encryption_report(db)
        assert report["totals"]["plaintext"] >= 7
        assert report["needs_rekey"] is True

        result = keymgmt.rekey_database(db, apply=True)
        assert result["applied"] is True
        assert result["errors"] == []
        db.expire_all()

        tenant = db.query(Tenant).filter(Tenant.name == "t-rekey").first()
        assert crypto.is_v2(tenant.api_key)
        assert crypto.decrypt_token(tenant.api_key) == "plain-tenant-key"
        assert tenant.api_key_hash == crypto.token_hash("plain-tenant-key")
        assert crypto.decrypt_token(tenant.secret) == "plain-secret"

        app = db.query(App).first()
        assert crypto.is_v2(app.app_key)
        assert app.app_key_hash == crypto.token_hash("plain-app-key")
        user = db.query(AdminUser).first()
        assert crypto.is_v2(user.admin_key)
        assert user.admin_key_hash == crypto.token_hash("plain-admin-key")
        agent = db.query(AgentRegistry).first()
        assert crypto.is_v2(agent.auth_credential)
        assert agent.auth_hash == crypto.token_hash("plain-agent-cred")
        srv = db.query(McpServer).first()
        assert crypto.is_v2(srv.auth_token)
        ch = db.query(ModelChannel).first()
        assert crypto.is_v2(ch.api_key)

        report2 = keymgmt.encryption_report(db)
        assert report2["totals"]["plaintext"] == 0
        assert report2["totals"]["legacy_v1"] == 0
        assert report2["needs_rekey"] is False

        # 落盘原始字节中不再出现任何明文凭据
        raw = engine.connect().execute(text("SELECT api_key FROM tenants")).scalar()
        assert "plain-tenant-key" not in raw
        assert raw.startswith("enc:v2:")
    finally:
        db.close()
        engine.dispose()
