"""DB 加密降级层。

策略：
  1. 生产首选 SQLCipher（pip install pysqlcipher3），用 `PRAGMA key=...` 开启透明加密。
     本仓库 Linux 开发环境大概率装不上 pysqlcipher3，故默认走降级路径。
  2. 降级：文件级 XOR 混淆层。写盘前 XOR、读盘后还原。
     通过环境变量 GATEWAY_DB_XOR_KEY 启用；:memory: / 测试库路径自动跳过。

注意：
  - 本模块**不**自动挂钩 SQLAlchemy engine（避免破坏既有 78 个用例与 WAL 语义）。
  - 生产开启路径：在 init_db() 之前调用 maybe_apply_xor_to_file()，
    或在部署脚本里先跑一次 xor_obfuscate_file() 加密存量库；启动前调用
    xor_deobfuscate_file() 还原为标准 sqlite，由 SQLAlchemy 正常打开。
  - 测试路径：未设置 GATEWAY_DB_XOR_KEY 时所有函数为 no-op，零侵入。
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

XOR_KEY_ENV = "GATEWAY_DB_XOR_KEY"


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _load_key() -> bytes | None:
    k = os.environ.get(XOR_KEY_ENV, "").strip()
    if not k:
        return None
    return k.encode("utf-8")


def _is_real_file_db(url_or_path: str) -> bool:
    if not url_or_path:
        return False
    if ":memory:" in url_or_path:
        return False
    return True


def xor_obfuscate_file(path: str | os.PathLike, key: bytes | None = None) -> bool:
    """对落盘文件做 XOR 混淆（就地）。返回是否执行。"""
    p = Path(path)
    if not p.exists() or p.is_dir():
        return False
    key = key or _load_key()
    if not key:
        return False
    raw = p.read_bytes()
    p.write_bytes(_xor_bytes(raw, key))
    logger.info("[db_crypt] XOR obfuscated %s", p)
    return True


def xor_deobfuscate_file(path: str | os.PathLike, key: bytes | None = None) -> bool:
    """XOR 还原（与混淆互为逆操作）。"""
    return xor_obfuscate_file(path, key=key)


def maybe_apply_xor_to_database_url(database_url: str) -> bool:
    """根据 database_url 决定是否对底层 sqlite 文件做 XOR。

    - 未设置 GATEWAY_DB_XOR_KEY -> no-op（默认，测试/CI 全透明）。
    - :memory: / 空路径 -> no-op。
    - 否则对文件做 XOR（生产部署由外部脚本在启动前调用一次即可）。
    """
    if not _is_real_file_db(database_url):
        return False
    if not database_url.startswith("sqlite:///"):
        return False
    rel = database_url.replace("sqlite:///", "", 1)
    return xor_obfuscate_file(rel)


# ----------------------------------------------------------------------
# SQLCipher 探测（预留生产路径）
# ----------------------------------------------------------------------
def has_sqlcipher() -> bool:
    try:
        import pysqlcipher3  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def build_sqlcipher_connect_args() -> dict:
    """若启用 SQLCipher，返回需要追加到 connect_args 的 PRAGMA key 字典。

    生产接入示例（在 gateway/database.py 中按需启用）::

        if settings.database_url.startswith("sqlite") and db_crypt.has_sqlcipher():
            connect_args.update(db_crypt.build_sqlcipher_connect_args())
    """
    key = os.environ.get("GATEWAY_DB_SQLCIPHER_KEY", "").strip()
    if not key:
        return {}
    return {"key": key}


# ---------------------------------------------------------------------------
# 停机落盘加密：AES-256-GCM 封装整个 sqlite 文件（服务器停止时用）
# ---------------------------------------------------------------------------
_SEAL_MAGIC = b"GWS1"
_SEAL_KEY_ENV = "GATEWAY_DB_SEAL_KEY"


def _seal_key(key: str | None = None) -> bytes | None:
    import hashlib as _hashlib

    raw = (key or os.environ.get(_SEAL_KEY_ENV, "")).strip()
    if not raw:
        return None
    return _hashlib.sha256(raw.encode("utf-8")).digest()


def seal_file(path: str | os.PathLike, key: str | None = None) -> bool:
    """把明文 sqlite 文件加密成 .sealed（就地替换），失败返回 False。"""
    p = Path(path)
    if not p.exists() or p.is_dir() or p.suffix == ".sealed":
        return False
    material = _seal_key(key)
    if material is None:
        return False
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        blob = AESGCM(material).encrypt(nonce, p.read_bytes(), None)
        sealed = p.with_suffix(p.suffix + ".sealed")
        sealed.write_bytes(_SEAL_MAGIC + nonce + blob)
        p.unlink()
        logger.info("[db_crypt] sealed %s -> %s", p, sealed)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("[db_crypt] seal failed: %s", exc)
        return False


def unseal_file(path: str | os.PathLike, key: str | None = None) -> bool:
    """把 .sealed 文件解密回明文（启动前调用）。"""
    p = Path(path)
    if not p.exists() or not p.name.endswith(".sealed"):
        return False
    material = _seal_key(key)
    if material is None:
        return False
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = p.read_bytes()
        if not raw.startswith(_SEAL_MAGIC):
            return False
        nonce, blob = raw[4:16], raw[16:]
        plain = AESGCM(material).decrypt(nonce, blob, None)
        target = p.with_suffix("")
        target.write_bytes(plain)
        p.unlink()
        logger.info("[db_crypt] unsealed %s -> %s", p, target)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.error("[db_crypt] unseal failed: %s", exc)
        return False


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="网关数据库停机加密工具（AES-256-GCM）")
    ap.add_argument("action", choices=["seal", "unseal"])
    ap.add_argument("--path", default="gateway.db")
    ap.add_argument("--key", default="")
    args = ap.parse_args()
    ok = seal_file(args.path, args.key or None) if args.action == "seal" else unseal_file(args.path, args.key or None)
    print("ok" if ok else "failed（检查路径与 GATEWAY_DB_SEAL_KEY）")
    raise SystemExit(0 if ok else 1)