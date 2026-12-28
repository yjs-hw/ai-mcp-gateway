"""TOTP（RFC 6238）二次验证：纯标准库实现，不引入额外依赖。

- 密钥：base32（Authenticator 可直接录入）
- 校验：30 秒步长，允许前后各 1 个窗口（时钟偏差）
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
WINDOW = 1


def generate_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret: str, counter: int) -> str:
    pad = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret.upper() + pad)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** DIGITS)).zfill(DIGITS)


def code_at(secret: str, at: float | None = None) -> str:
    return _hotp(secret, int((at or time.time()) // STEP))


def verify(secret: str, code: str, at: float | None = None) -> bool:
    if not secret or not code:
        return False
    code = str(code).strip().replace(" ", "")
    if not code.isdigit() or len(code) != DIGITS:
        return False
    now = int((at or time.time()) // STEP)
    for offset in range(-WINDOW, WINDOW + 1):
        if hmac.compare_digest(_hotp(secret, now + offset), code):
            return True
    return False


def provisioning_uri(secret: str, account: str, issuer: str = "AI Gateway") -> str:
    label = quote(f"{issuer}:{account}")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP}"
    )
