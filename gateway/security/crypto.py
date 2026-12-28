"""敏感字段加密：AES-256-GCM 信封加密与密钥环（v2）。

设计目标（v1.2）：
- 默认安全：未显式配置 GATEWAY_MASTER_KEY 时，首次启动自动生成
  ``master_key.txt``（POSIX 下 0600），不再无条件使用公开默认口令；
- 向后兼容：旧版 ``enc:`` 密文与历史默认主密钥仍可解密；
- 域分离：使用 HKDF-SHA256 从主密钥派生字段加密密钥，避免同一密钥
  直接跨用途复用；
- 密钥版本：密文形如 ``enc:v2:<kid>:<base64(nonce+ct)>``，支持
  ``GATEWAY_MASTER_KEYS`` 与历史密钥环，便于无损轮换；
- 查找哈希：API Key 等高熵凭据使用确定性 SHA-256 索引，数据库被拖库
  也无法直接还原明文（同时保持 O(1) 鉴权查询）。

开发/测试模式（GATEWAY_DEV_BYPASS=1）沿用历史开发密钥，保证测试可复现。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_V1_PREFIX = "enc:"
_V2_PREFIX = "enc:v2:"
_NONCE_LEN = 12
_LEGACY_DEFAULT = "gw-dev-master-key-change-me"
_LOOKUP_DOMAIN = "gw-lookup:"
_KDF_SALT = b"ai-gateway-v2"

_lock = threading.RLock()
_cache: dict = {"material": None, "source": "", "kid": ""}
_derived_cache: dict[tuple[str, str], bytes] = {}


class CryptoError(RuntimeError):
    """密文无法解密（密钥缺失/被篡改/版本不支持）。"""


# ----------------------------------------------------------------------
# 主密钥解析
# ----------------------------------------------------------------------
def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _key_file() -> Path:
    raw = os.environ.get("GATEWAY_MASTER_KEY_FILE", "").strip()
    p = Path(raw) if raw else _project_root() / "master_key.txt"
    return p


def _history_file() -> Path:
    p = _key_file()
    return p.with_name(p.stem + "_history.txt")


def _dev_bypass() -> bool:
    return os.environ.get("GATEWAY_DEV_BYPASS", "").strip() in ("1", "true", "True")


def _read_file_key(path: Path) -> str:
    try:
        if path.exists() and path.is_file():
            return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return ""


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _generate_key() -> str:
    return "gwmk-" + secrets.token_hex(24)


def _load_material() -> tuple[str, str]:
    """返回 (主密钥明文材料, 来源)。必要时自动生成并落盘。"""
    env_key = os.environ.get("GATEWAY_MASTER_KEY", "").strip()
    if env_key and env_key != _LEGACY_DEFAULT:
        return env_key, "env"
    if _dev_bypass():
        # 开发/测试优先使用历史开发密钥，保证用例可复现且不读取生产主密钥文件
        return _LEGACY_DEFAULT, "dev"
    kf = _key_file()
    stored = _read_file_key(kf)
    if stored:
        return stored, "keyfile"
    key = _generate_key()
    try:
        _write_private(kf, key + "\n")
        return key, "generated_file"
    except OSError:
        # 极端只读环境：退化为进程内随机密钥（重启后旧密文不可解，但至少不公开默认口令）
        return "gwmk-" + secrets.token_hex(24), "ephemeral"


def _current_material() -> str:
    with _lock:
        if _cache["material"]:
            return _cache["material"]
        material, source = _load_material()
        _cache.update({
            "material": material,
            "source": source,
            "kid": _kid(material),
        })
        return material


def reset_key_cache() -> None:
    """清空进程内主密钥缓存（测试/轮换后调用）。"""
    with _lock:
        _cache.update({"material": None, "source": "", "kid": "", "keyring": None})
        _derived_cache.clear()


def _kid(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:8]


def _history_materials() -> list[str]:
    """历史主密钥（用于轮换后解密旧密文）。"""
    out: list[str] = []
    raw = os.environ.get("GATEWAY_MASTER_KEYS", "")
    for part in raw.split(","):
        part = part.strip()
        if part:
            out.append(part)
    hist = _read_file_key(_history_file())
    if hist:
        for line in hist.splitlines():
            line = line.strip()
            if line:
                out.append(line)
    return out


def keyring() -> list[tuple[str, str]]:
    """返回 [(kid, material)]，当前密钥在首位；包含旧版默认密钥兜底。"""
    with _lock:
        cached = _cache.get("keyring")
    if cached:
        return list(cached)
    current = _current_material()
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for material in [current, *_history_materials(), _LEGACY_DEFAULT]:
        if not material:
            continue
        kid = _kid(material)
        if kid in seen:
            continue
        seen.add(kid)
        out.append((kid, material))
    with _lock:
        _cache["keyring"] = out
    return list(out)


def _derive(material: str, purpose: str = "token") -> bytes:
    key_id = _kid(material)
    cache_key = (key_id, purpose)
    with _lock:
        cached = _derived_cache.get(cache_key)
    if cached is not None:
        return cached
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KDF_SALT,
        info=("gateway:" + purpose).encode("utf-8"),
    )
    derived = hkdf.derive(material.encode("utf-8"))
    with _lock:
        # 简单上限，避免测试中大量临时密钥导致缓存无限增长
        if len(_derived_cache) > 256:
            _derived_cache.clear()
        _derived_cache[cache_key] = derived
    return derived


def purpose_key(purpose: str) -> bytes:
    """从当前主密钥派生用途隔离的子密钥（OAuth 签名等）。"""
    return _derive(_current_material(), purpose)


# ----------------------------------------------------------------------
# 加密 / 解密
# ----------------------------------------------------------------------
def encrypt_token(plain: str, purpose: str = "token", force: bool = False) -> str:
    """加密明文，返回 ``enc:v2:<kid>:<base64(nonce+ct)>``。

    - 已加密且非 force：幂等返回；
    - force=True：即使已是密文也先解密再按当前密钥重加密（rekey 用）。
    """
    if not plain:
        return plain
    if isinstance(plain, str) and plain.startswith(_V1_PREFIX) and not force:
        return plain
    if force and isinstance(plain, str) and plain.startswith(_V1_PREFIX):
        plain = decrypt_token(plain, purpose=purpose)
    material = _current_material()
    key = _derive(material, purpose)
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(
        nonce, plain.encode("utf-8"), ("gw:" + purpose).encode("utf-8")
    )
    kid = _kid(material)
    return _V2_PREFIX + kid + ":" + base64.b64encode(nonce + ct).decode("ascii")


def _decrypt_v2(stored: str, purpose: str) -> str:
    body = stored[len(_V2_PREFIX):]
    try:
        kid, b64 = body.split(":", 1)
    except ValueError as exc:
        raise CryptoError("密文格式错误") from exc
    material = None
    for cand_kid, cand_material in keyring():
        if cand_kid == kid:
            material = cand_material
            break
    if material is None:
        raise CryptoError(f"未知密钥版本 {kid}，请检查 GATEWAY_MASTER_KEYS 是否包含旧密钥")
    blob = base64.b64decode(b64.encode("ascii"))
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    try:
        return AESGCM(_derive(material, purpose)).decrypt(
            nonce, ct, ("gw:" + purpose).encode("utf-8")
        ).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("密文校验失败（数据可能被篡改或密钥不匹配）") from exc


def _decrypt_v1(stored: str) -> str:
    """旧版格式：``enc:base64(nonce+ct)``，密钥为 SHA256(master) 直接派生。"""
    blob = base64.b64decode(stored[len(_V1_PREFIX):].encode("ascii"))
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    for _, material in keyring():
        key = hashlib.sha256(material.encode("utf-8")).digest()
        try:
            return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
    raise CryptoError("旧版密文无法解密（主密钥不匹配）")


def decrypt_token(stored: str, purpose: str = "token") -> str:
    """解密密文；明文原样返回（用于兼容历史未加密数据）。"""
    if not stored or not isinstance(stored, str) or not stored.startswith(_V1_PREFIX):
        return stored
    if stored.startswith(_V2_PREFIX):
        return _decrypt_v2(stored, purpose)
    return _decrypt_v1(stored)


def is_encrypted(stored: str) -> bool:
    return isinstance(stored, str) and stored.startswith(_V1_PREFIX)


def is_v2(stored: str) -> bool:
    return isinstance(stored, str) and stored.startswith(_V2_PREFIX)


def is_legacy_v1(stored: str) -> bool:
    return is_encrypted(stored) and not is_v2(stored)


# ----------------------------------------------------------------------
# 高熵凭据查找哈希（不可逆、确定性、与主密钥轮换解耦）
# ----------------------------------------------------------------------
def token_hash(value: str) -> str:
    """API Key / 管理 Key 的不可逆查找索引。"""
    return hashlib.sha256((_LOOKUP_DOMAIN + (value or "")).encode("utf-8")).hexdigest()


def verify_token(candidate: str, stored_hash: str, stored_cipher: str = "") -> bool:
    """常数时间比较哈希；无哈希时回退解密比较（兼容旧数据）。"""
    if stored_hash:
        return hmac.compare_digest(token_hash(candidate), stored_hash)
    if stored_cipher:
        try:
            return hmac.compare_digest(candidate, decrypt_token(stored_cipher))
        except CryptoError:
            return False
    return False


# ----------------------------------------------------------------------
# 状态 / 工具
# ----------------------------------------------------------------------
def key_status() -> dict:
    material = _current_material()
    kf = _key_file()
    return {
        "algorithm": "AES-256-GCM",
        "kdf": "HKDF-SHA256",
        "current_key_id": _kid(material),
        "source": _cache.get("source", ""),
        "key_file": str(kf),
        "key_file_exists": kf.exists(),
        "available_key_ids": [kid for kid, _ in keyring()],
        "dev_mode": _dev_bypass(),
    }


def rekey_value(value: str, purpose: str = "token") -> str:
    """把任意形态的历史密钥值转换为当前密钥的 v2 密文。"""
    if not value:
        return value
    plain = decrypt_token(value, purpose=purpose) if is_encrypted(value) else value
    return encrypt_token(plain, purpose=purpose, force=True)


def add_history_key(material: str) -> None:
    """把旧主密钥追加到历史密钥文件，供轮换后解密。"""
    material = (material or "").strip()
    if not material:
        return
    hf = _history_file()
    existing = _read_file_key(hf)
    if material in existing.splitlines():
        return
    _write_private(hf, (existing + "\n" if existing else "") + material + "\n")
    with _lock:
        _cache["keyring"] = None


def rotate_master_key_file() -> dict:
    """生成新的主密钥文件，旧密钥写入历史文件，随后需调用方 rekey。

    仅适用于主密钥来自 master_key.txt 的部署；若使用 GATEWAY_MASTER_KEY
    环境变量，应由运维更新环境变量并把旧值加入 GATEWAY_MASTER_KEYS。
    """
    status = key_status()
    if status["source"] == "env":
        raise CryptoError(
            "主密钥由 GATEWAY_MASTER_KEY 环境变量提供：请直接更换环境变量，"
            "并把旧值加入 GATEWAY_MASTER_KEYS 后再执行 rekey"
        )
    old = _current_material()
    add_history_key(old)
    new = _generate_key()
    _write_private(_key_file(), new + "\n")
    reset_key_cache()
    return {
        "old_key_id": _kid(old),
        "new_key_id": _kid(new),
        "key_file": str(_key_file()),
        "history_file": str(_history_file()),
    }
