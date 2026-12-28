"""RSA-2048 授权校验模块。

授权文件 license.dat 结构（JSON）::

    {
      "payload_b64": "<base64url-encoded JSON {machine_id, issued_at, expire_at, features}>",
      "signature_b64": "<base64 RSA-SHA256 signature over payload_b64>"
    }

校验流程：
  1. 用内嵌 PUBLIC_KEY_PEM 验签；
  2. 反解 payload，比对 machine_id == get_machine_id()；
  3. 校验当前时间 <= expire_at。

dev 模式（非 Windows / GATEWAY_DEV_BYPASS=1）下直接放行，仅打日志。
源码运行模式（非冻结打包）默认放行；只有正式编译分发版（PyInstaller 冻结
或 GATEWAY_RELEASE_MODE=1）才强制校验 license.dat。
私钥 license_tool/private_key.pem 不分发，运行时只内嵌公钥。
"""
from __future__ import annotations

import base64
import json
import logging
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

from gateway.security.machine_id import get_machine_id, is_dev_mode, is_release_mode

logger = logging.getLogger(__name__)

# 内嵌公钥（对应 license_tool/private_key.pem，后者不分发）
PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsiX1PRt75dkJ7NDBiSm4
FdFp/rFTCqsQg1LNTi5XP7GRFgZ5bCH5sVrUaXdvsYwgraJKOhm0+ZK/iMunCquA
vLtWj36K8h4erj3vGhtxJGFVwoeLuEHG/tgxIIzE/oraTxtK1TqRiLMrmqaC13FS
TrA/56T/yfdlPCvi4cNp9VRTHMtBatrYOTN9VLxD5R3HEQ2doLYWYa42cHoQbPSm
2RodRbH4HRBkFpJcyXihKLbHIXBSyIDuynBweflXu/3HDCGRGm9SFyPuSIrN5xq3
AirAo2YvYy0yiEsYMV+aAx9yspTTm2A2QYNqZr7cFgEvJmwYdvC5shX31JR0eCG2
AwIDAQAB
-----END PUBLIC KEY-----
"""


def _project_root() -> Path:
    # 工程根：本文件位于 gateway/security/license.py
    return Path(__file__).resolve().parents[2]


def _license_path() -> Path:
    p = os.environ.get("GATEWAY_LICENSE_PATH", "").strip()
    if p:
        return Path(p)
    return _project_root() / "license.dat"


def _load_public_key():
    return serialization.load_pem_public_key(PUBLIC_KEY_PEM.encode("utf-8"))


def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def verify_license(license_path: str | os.PathLike | None = None) -> tuple[bool, str]:
    """校验本机授权。返回 (ok, reason)。

    - dev 模式：直接 (True, "dev_bypass")。
    - 源码运行模式（非正式编译分发版）：直接 (True, "source_mode")，作者/源码用户无需激活。
    - Windows/正式编译版：缺 license.dat / 验签失败 / 机器码不符 / 过期均返回 False。
    """
    if is_dev_mode():
        logger.info("[license] dev bypass 模式，跳过授权校验")
        return True, "dev_bypass"

    if not is_release_mode():
        logger.info("[license] 源码运行模式，跳过授权校验（正式编译分发版强制校验）")
        return True, "source_mode"

    path = Path(license_path) if license_path else _license_path()
    if not path.exists():
        mid = get_machine_id()
        logger.warning("[license] 未找到授权文件 %s，本机机器码：%s", path, mid)
        return False, f"license_not_found: machine_id={mid}"

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        payload_b64 = data["payload_b64"]
        signature_b64 = data["signature_b64"]
    except Exception as e:  # noqa: BLE001
        return False, f"license_file_invalid: {e}"

    # 验签
    try:
        pub = _load_public_key()
        pub.verify(
            _b64d(signature_b64),
            payload_b64.encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature:
        return False, "signature_invalid"
    except Exception as e:  # noqa: BLE001
        return False, f"verify_error: {e}"

    # 反解 payload
    try:
        payload = json.loads(_b64d(payload_b64).decode("utf-8"))
    except Exception as e:  # noqa: BLE001
        return False, f"payload_invalid: {e}"

    # 机器码比对
    if payload.get("machine_id") != get_machine_id():
        return False, "machine_id_mismatch"

    # 时间窗口
    now = time.time()
    try:
        expire_at = float(payload.get("expire_at", 0))
    except Exception:  # noqa: BLE001
        return False, "expire_at_invalid"
    if now > expire_at:
        return False, "license_expired"

    return True, "ok"


# ----------------------------------------------------------------------
# 签发侧（仅作者在 license_tool/ 使用；运行时不会调用）
# ----------------------------------------------------------------------
def build_signed_payload(
    private_key_pem: bytes,
    machine_id: str,
    days: int = 365,
    features: list[str] | None = None,
) -> dict:
    """用私钥签发 license.dat 内容。测试与 license_tool 共用。"""
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    now = int(time.time())
    payload = {
        "machine_id": machine_id,
        "issued_at": now,
        "expire_at": now + days * 86400,
        "features": features or [],
    }
    payload_b64 = _b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = priv.sign(payload_b64.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return {
        "payload_b64": payload_b64,
        "signature_b64": _b64e(sig),
    }
