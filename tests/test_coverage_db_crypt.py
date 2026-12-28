"""L0 离线回归：gateway.security.db_crypt 文件级 XOR 混淆与 AES-GCM 停机封装。

所有文件都在 tmp_path 下创建，密钥通过显式参数或 monkeypatch 环境变量注入；
不读写真实数据库、真实主密钥或外部服务。
"""
import hashlib
import sys
import types

import pytest

from gateway.security import db_crypt

SEAL_ENV = "GATEWAY_DB_SEAL_KEY"
XOR_ENV = "GATEWAY_DB_XOR_KEY"
SQLCIPHER_ENV = "GATEWAY_DB_SQLCIPHER_KEY"


@pytest.fixture(autouse=True)
def _clean_db_crypt_env(monkeypatch):
    for name in (SEAL_ENV, XOR_ENV, SQLCIPHER_ENV):
        monkeypatch.delenv(name, raising=False)


def test_xor_bytes_roundtrip_and_empty_key_is_identity():
    data = b"SQLite format 3\x00secret" * 4

    assert db_crypt._xor_bytes(data, b"") == data
    once = db_crypt._xor_bytes(data, b"k1")
    assert once != data
    assert db_crypt._xor_bytes(once, b"k1") == data

    key = "密钥".encode()
    assert db_crypt._xor_bytes(db_crypt._xor_bytes(data, key), key) == data


def test_load_key_strips_environment_value(monkeypatch):
    assert db_crypt._load_key() is None
    monkeypatch.setenv(XOR_ENV, "   ")
    assert db_crypt._load_key() is None
    monkeypatch.setenv(XOR_ENV, "  db-xor-key  ")
    assert db_crypt._load_key() == b"db-xor-key"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("", False),
        (":memory:", False),
        ("sqlite:///:memory:", False),
        ("sqlite:///gateway.db", True),
        ("gateway.db", True),
    ],
)
def test_is_real_file_db(url, expected):
    assert db_crypt._is_real_file_db(url) is expected


def test_xor_obfuscate_file_rejects_missing_directory_and_missing_key(tmp_path):
    missing = tmp_path / "missing.db"
    folder = tmp_path / "folder"
    folder.mkdir()
    db = tmp_path / "plain.db"
    db.write_bytes(b"confidential")

    assert db_crypt.xor_obfuscate_file(missing, b"k") is False
    assert db_crypt.xor_obfuscate_file(folder, b"k") is False
    assert db_crypt.xor_obfuscate_file(db) is False
    assert db.read_bytes() == b"confidential"


def test_xor_obfuscate_and_deobfuscate_with_explicit_key(tmp_path):
    db = tmp_path / "explicit.db"
    db.write_bytes(b"SQLite format 3\x00" + b"secret-payload" * 20)
    original = db.read_bytes()

    assert db_crypt.xor_obfuscate_file(db, b"k-explicit") is True
    assert db.read_bytes() != original
    assert b"secret-payload" not in db.read_bytes()

    assert db_crypt.xor_deobfuscate_file(db, b"k-explicit") is True
    assert db.read_bytes() == original


def test_xor_roundtrip_uses_stripped_environment_key_with_multibyte_chars(tmp_path, monkeypatch):
    db = tmp_path / "env.db"
    db.write_bytes(b"payload-123")
    original = db.read_bytes()
    monkeypatch.setenv(XOR_ENV, "  密钥key  ")

    assert db_crypt.xor_obfuscate_file(db) is True
    assert db.read_bytes() != original
    assert db_crypt.xor_deobfuscate_file(db) is True
    assert db.read_bytes() == original


def test_maybe_apply_xor_skips_memory_empty_and_non_sqlite_urls(monkeypatch):
    monkeypatch.setenv(XOR_ENV, "k")
    for url in (
        "",
        ":memory:",
        "sqlite:///:memory:",
        "postgresql://user@host/db",
    ):
        assert db_crypt.maybe_apply_xor_to_database_url(url) is False


def test_maybe_apply_xor_requires_key_and_then_obfuscates_sqlite_file(tmp_path, monkeypatch):
    db = tmp_path / "real.db"
    db.write_bytes(b"sqlite-content" * 10)
    original = db.read_bytes()
    url = "sqlite:///" + db.as_posix()

    assert db_crypt.maybe_apply_xor_to_database_url(url) is False
    assert db.read_bytes() == original

    monkeypatch.setenv(XOR_ENV, "url-key")
    assert db_crypt.maybe_apply_xor_to_database_url(url) is True
    assert db.read_bytes() != original

    assert db_crypt.xor_deobfuscate_file(db) is True
    assert db.read_bytes() == original


def test_has_sqlcipher_probes_optional_dependency(monkeypatch):
    monkeypatch.setitem(sys.modules, "pysqlcipher3", types.ModuleType("pysqlcipher3"))
    assert db_crypt.has_sqlcipher() is True

    monkeypatch.setitem(sys.modules, "pysqlcipher3", None)
    assert db_crypt.has_sqlcipher() is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, {}),
        ("", {}),
        ("   ", {}),
        ("  secret  ", {"key": "secret"}),
        ("s3cr3t", {"key": "s3cr3t"}),
    ],
)
def test_build_sqlcipher_connect_args(monkeypatch, value, expected):
    if value is not None:
        monkeypatch.setenv(SQLCIPHER_ENV, value)
    assert db_crypt.build_sqlcipher_connect_args() == expected


def test_seal_key_requires_material_and_explicit_key_overrides_env(monkeypatch):
    assert db_crypt._seal_key() is None
    monkeypatch.setenv(SEAL_ENV, "   ")
    assert db_crypt._seal_key() is None

    expected = hashlib.sha256(b"explicit").digest()
    assert db_crypt._seal_key("  explicit  ") == expected

    monkeypatch.setenv(SEAL_ENV, "env-key")
    assert db_crypt._seal_key("explicit") == expected
    assert db_crypt._seal_key() == hashlib.sha256(b"env-key").digest()


def test_seal_file_rejects_missing_directory_already_sealed_and_missing_key(tmp_path):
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


def test_unseal_file_rejects_missing_non_sealed_extension_and_missing_key(tmp_path):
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
