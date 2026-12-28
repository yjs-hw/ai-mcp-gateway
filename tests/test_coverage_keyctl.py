"""L0 离线回归：gateway.security.keyctl 状态盘点 / rekey / rotate CLI。

数据库与主密钥文件均落在 tmp_path；不读写仓库里的 gateway.db 或 master_key.txt。
"""
import base64
import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.database import Base
from gateway.models import ModelChannel, Tenant
from gateway.security import crypto, keyctl, keymgmt

LEGACY_DEFAULT_KEY = "gw-dev-master-key-change-me"


@pytest.fixture
def file_key_env(tmp_path, monkeypatch):
    """把主密钥指向临时文件并关闭 dev bypass，走真实 keyfile 轮换路径。"""
    keyfile = tmp_path / "master_key.txt"
    monkeypatch.setenv("GATEWAY_MASTER_KEY_FILE", str(keyfile))
    for name in ("GATEWAY_MASTER_KEY", "GATEWAY_MASTER_KEYS", "GATEWAY_DEV_BYPASS"):
        monkeypatch.delenv(name, raising=False)
    crypto.reset_key_cache()
    try:
        yield keyfile
    finally:
        crypto.reset_key_cache()


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """让 keyctl 使用 tmp_path 下的真实 SQLite 文件，而不是共享测试库。"""
    engine = create_engine(
        f"sqlite:///{tmp_path / 'keyctl.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, future=True
    )
    monkeypatch.setattr(keyctl, "init_db", lambda: None)
    monkeypatch.setattr(keyctl, "SessionLocal", session_factory)
    try:
        yield session_factory
    finally:
        engine.dispose()


def _legacy_v1(plain):
    key = hashlib.sha256(LEGACY_DEFAULT_KEY.encode("utf-8")).digest()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plain.encode("utf-8"), None)
    return "enc:" + base64.b64encode(nonce + ct).decode("ascii")


def test_status_cli_inventories_v2_legacy_plaintext_placeholder_and_empty(
    temp_db, file_key_env, capsys
):
    Session = temp_db
    # 首次调用会自动生成主密钥文件；清缓存模拟下一次独立 CLI 进程读取该文件
    first = crypto.key_status()
    assert first["source"] == "generated_file"
    assert file_key_env.exists()
    crypto.reset_key_cache()
    current_kid = crypto.key_status()["current_key_id"]
    encrypted = crypto.encrypt_token("tenant-v2-secret")
    db = Session()
    db.add_all(
        [
            Tenant(name="t-plain", api_key="plain-tenant-key", secret=""),
            Tenant(
                name="t-v2",
                api_key=encrypted,
                api_key_hash=crypto.token_hash("tenant-v2-secret"),
                secret="",
            ),
            Tenant(name="t-legacy", api_key=_legacy_v1("legacy-secret"), secret=""),
            Tenant(name="t-placeholder", api_key="REPLACE_WITH_REAL_KEY", secret=""),
            Tenant(name="t-empty", api_key="", secret=""),
            ModelChannel(
                name="ch",
                provider="openai",
                model="m",
                capabilities="chat",
                base_url="http://127.0.0.1:1",
                api_key="REPLACE_ME",
            ),
        ]
    )
    db.commit()
    db.close()

    rc = keyctl.main(["status"])

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["algorithm"] == "AES-256-GCM"
    assert out["kdf"] == "HKDF-SHA256"
    assert out["current_key_id"] == current_kid
    assert out["key_source"] == "keyfile"
    assert out["key_file"] == str(file_key_env)
    assert out["dev_mode"] is False
    assert out["available_key_ids"][0] == current_kid
    assert out["needs_rekey"] is True
    assert len(out["fields"]) == len(keymgmt.SECRET_FIELDS)

    tenant_api = next(
        f for f in out["fields"] if f["table"] == "tenants" and f["field"] == "api_key"
    )
    assert tenant_api["hash_index"] is True
    assert tenant_api["rows"] == 5
    assert tenant_api["encrypted_v2"] == 1
    assert tenant_api["legacy_v1"] == 1
    assert tenant_api["plaintext"] == 1
    assert tenant_api["placeholder"] == 1
    assert tenant_api["empty"] == 1
    assert tenant_api["key_ids"] == {current_kid: 1}

    channel_api = next(
        f
        for f in out["fields"]
        if f["table"] == "model_channels" and f["field"] == "api_key"
    )
    assert channel_api["hash_index"] is False
    assert channel_api["placeholder"] == 1

    assert out["totals"] == {
        "encrypted_v2": 1,
        "legacy_v1": 1,
        "plaintext": 1,
        "placeholder": 2,
    }


def test_rekey_cli_dry_run_rolls_back_then_apply_encrypts_and_hashes(
    temp_db, file_key_env, capsys
):
    Session = temp_db
    db = Session()
    db.add_all(
        [
            Tenant(name="t-real", api_key="plain-api-key", secret="plain-signing-secret"),
            Tenant(name="t-placeholder", api_key="REPLACE_ME", secret=""),
        ]
    )
    db.commit()
    db.close()

    rc = keyctl.main(["rekey"])

    assert rc == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["applied"] is False
    assert dry["errors"] == []
    assert dry["updated"] == 3
    assert dry["skipped"] == 1
    per_field = {(f["table"], f["field"]): f for f in dry["fields"]}
    assert per_field[("tenants", "api_key")]["changed"] == 2  # 密文 + 查找哈希
    assert per_field[("tenants", "secret")]["changed"] == 1

    db = Session()
    tenant = db.query(Tenant).filter_by(name="t-real").one()
    assert tenant.api_key == "plain-api-key"
    assert tenant.secret == "plain-signing-secret"
    assert tenant.api_key_hash != crypto.token_hash("plain-api-key")
    db.close()

    rc = keyctl.main(["rekey", "--apply"])

    assert rc == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["applied"] is True
    assert applied["errors"] == []
    assert applied["updated"] == 3
    assert applied["skipped"] == 1

    db = Session()
    db.expire_all()
    tenant = db.query(Tenant).filter_by(name="t-real").one()
    assert crypto.is_v2(tenant.api_key)
    assert crypto.decrypt_token(tenant.api_key) == "plain-api-key"
    assert crypto.is_v2(tenant.secret)
    assert crypto.decrypt_token(tenant.secret) == "plain-signing-secret"
    assert tenant.api_key_hash == crypto.token_hash("plain-api-key")
    placeholder = db.query(Tenant).filter_by(name="t-placeholder").one()
    assert placeholder.api_key == "REPLACE_ME"
    db.close()

    check = Session()
    try:
        report = keymgmt.encryption_report(check)
    finally:
        check.close()
    assert report["needs_rekey"] is False


def test_rotate_refuses_env_supplied_master_key_with_exit_code_two(
    temp_db, file_key_env, monkeypatch, capsys
):
    monkeypatch.setenv("GATEWAY_MASTER_KEY", "env-supplied-master-key-for-test")
    crypto.reset_key_cache()

    rc = keyctl.main(["rotate", "--apply"])

    assert rc == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "rotation refused" in captured.err
    assert "GATEWAY_MASTER_KEY" in captured.err
    assert crypto.key_status()["source"] == "env"
    assert file_key_env.exists() is False


def test_rotate_dry_run_then_apply_reencrypts_with_new_master_key(
    temp_db, file_key_env, capsys
):
    Session = temp_db
    old_kid = crypto.key_status()["current_key_id"]
    assert file_key_env.exists()
    old_key_text = file_key_env.read_text(encoding="utf-8").strip()
    old_cipher = crypto.encrypt_token("old-secret-value")
    assert old_cipher.split(":")[2] == old_kid
    db = Session()
    db.add(
        Tenant(
            name="t-rot",
            api_key=old_cipher,
            api_key_hash=crypto.token_hash("old-secret-value"),
            secret="plain-rot-secret",
        )
    )
    db.commit()
    db.close()
    history_file = file_key_env.with_name("master_key_history.txt")

    rc = keyctl.main(["rotate"])

    assert rc == 0
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    rotation = out["rotation"]
    rekey = out["rekey"]
    assert rotation["old_key_id"] == old_kid
    assert rotation["new_key_id"] != old_kid
    assert rotation["key_file"] == str(file_key_env)
    assert rotation["history_file"] == str(history_file)
    assert rekey["applied"] is False
    assert rekey["errors"] == []
    assert rekey["updated"] == 2
    assert "dry-run only" in captured.err

    rotated_key_text = file_key_env.read_text(encoding="utf-8").strip()
    assert rotated_key_text != old_key_text
    history_lines = history_file.read_text(encoding="utf-8").splitlines()
    assert old_key_text in history_lines
    assert crypto.key_status()["current_key_id"] == rotation["new_key_id"]
    assert old_kid in crypto.key_status()["available_key_ids"]

    # dry-run 不写库：密文和明文保持原样；旧密文仍可凭历史密钥解密
    db = Session()
    db.expire_all()
    tenant = db.query(Tenant).filter_by(name="t-rot").one()
    assert tenant.api_key == old_cipher
    assert tenant.secret == "plain-rot-secret"
    db.close()
    assert crypto.decrypt_token(old_cipher) == "old-secret-value"

    rc = keyctl.main(["rotate", "--apply"])

    assert rc == 0
    captured = capsys.readouterr()
    out2 = json.loads(captured.out)
    rotation2 = out2["rotation"]
    rekey2 = out2["rekey"]
    assert rotation2["old_key_id"] == rotation["new_key_id"]
    assert rotation2["new_key_id"] != rotation["new_key_id"]
    assert rekey2["applied"] is True
    assert rekey2["errors"] == []
    assert rekey2["updated"] == 2
    assert captured.err == ""
    history_lines = history_file.read_text(encoding="utf-8").splitlines()
    assert old_key_text in history_lines
    assert rotated_key_text in history_lines

    db = Session()
    db.expire_all()
    tenant = db.query(Tenant).filter_by(name="t-rot").one()
    assert crypto.is_v2(tenant.api_key)
    assert tenant.api_key.split(":")[2] == rotation2["new_key_id"]
    assert crypto.decrypt_token(tenant.api_key) == "old-secret-value"
    assert tenant.api_key_hash == crypto.token_hash("old-secret-value")
    assert crypto.is_v2(tenant.secret)
    assert crypto.decrypt_token(tenant.secret) == "plain-rot-secret"
    db.close()


def test_rekey_reports_undecryptable_ciphertext_and_returns_one(
    temp_db, file_key_env, capsys
):
    Session = temp_db
    db = Session()
    db.add_all(
        [
            Tenant(name="t-corrupt", api_key="enc:v2:deadbeef:AAAA"),
            Tenant(name="t-ok", api_key="plain-ok-key"),
        ]
    )
    db.commit()
    db.close()

    rc = keyctl.main(["rekey", "--apply"])

    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["applied"] is True
    assert len(out["errors"]) == 1
    assert "tenants.api_key" in out["errors"][0]
    assert "未知密钥版本" in out["errors"][0]

    db = Session()
    db.expire_all()
    corrupt = db.query(Tenant).filter_by(name="t-corrupt").one()
    assert corrupt.api_key == "enc:v2:deadbeef:AAAA"
    ok = db.query(Tenant).filter_by(name="t-ok").one()
    assert crypto.is_v2(ok.api_key)
    assert crypto.decrypt_token(ok.api_key) == "plain-ok-key"
    db.close()


def test_rotate_with_corrupt_ciphertext_still_rotates_but_returns_one(
    temp_db, file_key_env, capsys
):
    Session = temp_db
    old_kid = crypto.key_status()["current_key_id"]
    db = Session()
    db.add_all(
        [
            Tenant(name="t-corrupt", api_key="enc:v2:deadbeef:AAAA"),
            Tenant(name="t-ok", api_key="plain-ok-key"),
        ]
    )
    db.commit()
    db.close()

    rc = keyctl.main(["rotate", "--apply"])

    assert rc == 1
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert captured.err == ""
    assert out["rotation"]["old_key_id"] == old_kid
    assert out["rotation"]["new_key_id"] != old_kid
    new_kid = out["rotation"]["new_key_id"]
    assert out["rekey"]["applied"] is True
    assert len(out["rekey"]["errors"]) == 1
    assert "tenants.api_key" in out["rekey"]["errors"][0]

    db = Session()
    db.expire_all()
    corrupt = db.query(Tenant).filter_by(name="t-corrupt").one()
    assert corrupt.api_key == "enc:v2:deadbeef:AAAA"
    ok = db.query(Tenant).filter_by(name="t-ok").one()
    assert crypto.is_v2(ok.api_key)
    assert ok.api_key.split(":")[2] == new_kid
    assert crypto.decrypt_token(ok.api_key) == "plain-ok-key"
    db.close()
