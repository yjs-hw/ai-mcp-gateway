"""请求签名校验与防重放。

签名算法：HMAC-SHA256
签名内容：METHOD + "\\n" + PATH + "\\n" + TIMESTAMP + "\\n" + NONCE + "\\n" + BODY
客户端通过请求头 X-Timestamp / X-Nonce / X-Signature 传递。
"""
import hashlib
import hmac
import math
import time

from gateway.errors import GatewayError
from gateway.store import kv_store

MAX_SKEW_SECONDS = 300  # 时间戳允许偏差
NONCE_TTL = 300


def _sign(secret: str, message: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


async def verify_request(
    secret: str,
    method: str,
    path: str,
    body: str,
    timestamp: str | None,
    nonce: str | None,
    signature: str | None,
) -> None:
    """校验时间戳新鲜度、nonce 未被使用、签名匹配。"""
    if not all([timestamp, nonce, signature]):
        raise GatewayError("缺少签名相关请求头", 401, "signature_missing")

    # 1. 时间戳防篡改有效期
    try:
        ts = float(timestamp)
    except (TypeError, ValueError):
        raise GatewayError("时间戳格式非法", 401, "bad_timestamp") from None
    # nan / inf 不会触发 > 比较（nan 比较恒为 False），必须显式拒绝
    if not math.isfinite(ts) or abs(time.time() - ts) > MAX_SKEW_SECONDS:
        raise GatewayError("请求时间戳过期或非法", 401, "timestamp_expired")

    # 2. 签名比对（先验签，避免未持有密钥的请求抢注/烧掉他人 nonce）
    message = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body}"
    expected = _sign(secret, message)
    if not hmac.compare_digest(expected, signature):
        raise GatewayError("请求签名校验失败", 401, "bad_signature")

    # 3. 原子占用 nonce 防重放：SET NX 成功才算首次请求
    nonce_key = f"nonce:{nonce}"
    if not await kv_store.set_nx(nonce_key, "1", NONCE_TTL):
        raise GatewayError("请求已提交，请勿重放", 401, "replay_detected")
