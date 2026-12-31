"""L0 离线回归：gateway.security.db_crypt 的 SQLCipher 探测与 AES-GCM 停机封装。

D3 清理后本模块不再有 XOR 文件混淆或伪 SQLCipher connect_args API；
所有文件都在 tmp_path 下创建，密钥通过显式参数或 monkeypatch 环境变量注入；
不读写真实数据库、真实主密钥或外部服务。
"""
import hashlib
import sys
import types

from gateway.security import db_crypt

SEAL_ENV = "GATEWAY_DB_SEAL_KEY"


def _block_sqlcipher(monkeypatch):
    for name in ("sqlcipher3", "pysqlcipher3", "pysqlcipher3.dbapi2"):
        monkeypatch.setitem(sys.modules, name, None)


def test_has_sqlcipher_probes_optional_dependencies(monkeypatch):
    _block_sqlcipher(monkeypatch)
    assert db_crypt.has_sqlcipher() is False

    # SQLAlchemy 的 sqlite+pysqlcipher 方言优先使用 sqlcipher3
    monkeypatch.setitem(sys.modules, "sqlcipher3", types.ModuleType("sqlcipher3"))
    assert db_crypt.has_sqlcipher() is True

    # 没有 sqlcipher3 时回退到 pysqlcipher3.dbapi2
    monkeypatch.setitem(sys.modules, "sqlcipher3", None)
    pkg = types.ModuleType("pysqlcipher3")
    pkg.dbapi2 = types.ModuleType("pysqlcipher3.dbapi2")
    monkeypatch.setitem(sys.modules, "pysqlcipher3", pkg)
    monkeypatch.setitem(sys.modules, "pysqlcipher3.dbapi2", pkg.dbapi2)
    assert db_crypt.has_sqlcipher() is True


def test_seal_key_requires_material_and_explicit_key_overrides_env(monkeypatch):
    monkeypatch.delenv(SEAL_ENV, raising=False)
    assert db_crypt._seal_key() is None
    monkeypatch.setenv(SEAL_ENV, "   ")
    assert db_crypt._seal_key() is None

    expected = hashlib.sha256(b"explicit").digest()
    assert db_crypt._seal_key("  explicit  ") == expected

    monkeypatch.setenv(SEAL_ENV, "env-key")
    assert db_crypt._seal_key("explicit") == expected
    assert db_crypt._seal_key() == hashlib.sha256(b"env-key").digest()


def test_seal_file_rejects_missing_directory_already_sealed_and_missing_key(tmp_path, monkeypatch):
    monkeypatch.delenv(SEAL_ENV, raising=False)
    missing = tmp_path / "missing.db"
    folder = tmp_path / "folder"
    folder.mkdir()
    sealed_input = tmp_path / "already.db.sealed"
    sealed_input.write_bytes(b"GWS1data")
    db = tmp_path / "plain.db"
    db.write_bytes(b"plain")

    assert db_crypt.seal_file(missing, "k") is False
    assert db_crypt.seal_file(folder, "k") is False
    assert db_crypt.seal_file(sealed_input, "k") is False
    assert sealed_input.read_bytes() == b"GWS1data"
    assert db_crypt.seal_file(db) is False
    assert db.read_bytes() == b"plain"


def test_seal_then_unseal_roundtrip_writes_aes_gcm_envelope(tmp_path):
    db = tmp_path / "gw.db"
    original = b"SQLite format 3\x00" + b"very-secret-row" * 30
    db.write_bytes(original)

    assert db_crypt.seal_file(db, "seal-key") is True

    sealed = tmp_path / "gw.db.sealed"
    assert sealed.exists() and not db.exists()
    raw = sealed.read_bytes()
    assert raw[:4] == b"GWS1"
    assert len(raw) == 4 + 12 + len(original) + 16
    assert b"very-secret-row" not in raw

    assert db_crypt.unseal_file(sealed, "seal-key") is True
    assert db.read_bytes() == original
    assert not sealed.exists()


def test_seal_and_unseal_use_environment_key(tmp_path, monkeypatch):
    monkeypatch.setenv(SEAL_ENV, "  env-seal-key  ")
    db = tmp_path / "env.db"
    db.write_bytes(b"env-payload")

    assert db_crypt.seal_file(db) is True
    sealed = tmp_path / "env.db.sealed"
    assert sealed.read_bytes()[:4] == b"GWS1"

    assert db_crypt.unseal_file(sealed) is True
    assert db.read_bytes() == b"env-payload"


def test_explicit_seal_key_overrides_environment_for_both_directions(tmp_path, monkeypatch):
    monkeypatch.setenv(SEAL_ENV, "env-key")
    db = tmp_path / "override.db"
    db.write_bytes(b"payload")
    original = db.read_bytes()

    assert db_crypt.seal_file(db, "  explicit-key  ") is True
    sealed = tmp_path / "override.db.sealed"

    # 环境变量里的另一把 key 无法解密，且不会删除密文文件
    assert db_crypt.unseal_file(sealed) is False
    assert sealed.exists() and not db.exists()

    assert db_crypt.unseal_file(sealed, "explicit-key") is True
    assert db.read_bytes() == original


def test_unseal_file_rejects_missing_non_sealed_extension_and_missing_key(tmp_path, monkeypatch):
    monkeypatch.delenv(SEAL_ENV, raising=False)
    assert db_crypt.unseal_file(tmp_path / "missing.db.sealed", "k") is False

    plain = tmp_path / "plain.db"
    plain.write_bytes(b"not-sealed")
    assert db_crypt.unseal_file(plain, "k") is False
    assert plain.read_bytes() == b"not-sealed"

    sealed = tmp_path / "nokey.db.sealed"
    sealed.write_bytes(b"GWS1something")
    assert db_crypt.unseal_file(sealed) is False
    assert sealed.exists()


def test_unseal_rejects_wrong_magic_and_tampered_ciphertext(tmp_path):
    bad_magic = tmp_path / "bad.db.sealed"
    bad_magic.write_bytes(b"XXXX" + b"\x00" * 40)
    assert db_crypt.unseal_file(bad_magic, "k") is False
    assert bad_magic.exists()
    assert not (tmp_path / "bad.db").exists()

    db = tmp_path / "tamper.db"
    db.write_bytes(b"payload-to-tamper")
    assert db_crypt.seal_file(db, "k") is True
    sealed = tmp_path / "tamper.db.sealed"
    raw = bytearray(sealed.read_bytes())
    raw[-1] ^= 0x01
    sealed.write_bytes(bytes(raw))

    assert db_crypt.unseal_file(sealed, "k") is False
    assert sealed.exists()
    assert not db.exists()


def test_seal_keeps_plaintext_when_sealed_target_cannot_be_written(tmp_path):
    db = tmp_path / "blocked.db"
    db.write_bytes(b"keep-me")
    (tmp_path / "blocked.db.sealed").mkdir()

    assert db_crypt.seal_file(db, "k") is False
    assert db.read_bytes() == b"keep-me"
    assert (tmp_path / "blocked.db.sealed").is_dir()


def test_unseal_keeps_ciphertext_when_plaintext_target_cannot_be_written(tmp_path):
    db = tmp_path / "blocked2.db"
    db.write_bytes(b"sealed-content")
    assert db_crypt.seal_file(db, "k") is True
    sealed = tmp_path / "blocked2.db.sealed"
    (tmp_path / "blocked2.db").mkdir()

    assert db_crypt.unseal_file(sealed, "k") is False
    assert sealed.exists()
