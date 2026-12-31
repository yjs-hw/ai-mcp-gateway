"""数据库落盘加密辅助（可选；MIT 开源版不含自写混淆）。

本模块**不**提供 XOR 文件混淆，也不提供 ``connect_args={"key": ...}`` 这类
伪 SQLCipher 接口——``sqlite3.connect()`` 不接受该参数，会直接抛 TypeError，
而且 XOR 也不具备加密强度。开源版只保留两项真实能力：

1. **SQLCipher 驱动探测**（``has_sqlcipher``）。
   SQLite 透明加密由 SQLCipher 提供，本模块不会自动挂钩 SQLAlchemy engine。
   真实接入二选一（均需自行安装可选依赖，不在 requirements.txt 中）：

   a) SQLCipher DBAPI：
      ``from sqlcipher3 import dbapi2 as sqlcipher``（或 ``pysqlcipher3.dbapi2``）
      ``conn = sqlcipher.connect("/abs/path/gateway.db")``
      ``conn.execute("PRAGMA key = 'passphrase'")``（必须在任何 SQL 之前执行）

   b) SQLAlchemy 的 ``sqlite+pysqlcipher`` 方言，把口令放在连接串里：
      ``create_engine("sqlite+pysqlcipher://:passphrase@//abs/path/gateway.db")``
      SQLAlchemy 会优先加载 ``sqlcipher3``，否则回退到 ``pysqlcipher3``。

   注意：``GATEWAY_REQUIRE_ENCRYPTED_DB=1`` 只检查驱动是否存在，并不会改变
   ``DATABASE_URL``；真正落盘加密需要把 ``DATABASE_URL`` 配成上面的
   ``sqlite+pysqlcipher`` 连接串（或自行用 SQLCipher DBAPI 建连）。

2. **停机封装**（``seal_file`` / ``unseal_file``）。
   用 AES-256-GCM 把已落盘的 sqlite 文件整体加密为 ``.sealed``（或还原），
   口令来自 ``GATEWAY_DB_SEAL_KEY`` 或显式参数。它是“停服后加封、启动前解封”的
   文件级封装，不能与 SQLCipher 同时用于同一个库。

未设置封存口令时所有函数均为 no-op / 返回 False，对现有运行与测试路径零侵入。
"""
from __future__ import annotations

import importlib
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# SQLCipher 探测（真实 SQLCipher 接入说明见模块 docstring）
# ----------------------------------------------------------------------
def has_sqlcipher() -> bool:
    """探测可用的 SQLCipher DBAPI：``sqlcipher3`` 优先，其次 ``pysqlcipher3``。"""
    for module in ("sqlcipher3", "pysqlcipher3.dbapi2"):
        try:
            importlib.import_module(module)
            return True
        except Exception:  # noqa: BLE001 - 可选依赖缺失或原生库不可用时视为未安装
            continue
    return False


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
