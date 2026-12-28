"""L0 离线回归：gateway.security.signature HMAC 签名校验与 nonce 防重放。

只使用进程内 MemoryBackend（未配置 Redis）与本机时钟；每个用例使用随机 nonce，
不访问网络、不读写真实密钥。
"""
import asyncio
import time
import uuid

import pytest

from gateway.errors import GatewayError
from gateway.security.signature import (
    MAX_SKEW_SECONDS,
    NONCE_TTL,
    _sign,
    verify_request,
)
from gateway.store import kv_store

SECRET = "coverage-signing-secret"
PATH = "/v1/chat/completions"


def _nonce():
    return "cov-" + uuid.uuid4().hex


def _params(
    secret=SECRET,
    method="POST",
    path=PATH,
    body="{}",
    *,
    timestamp=None,
    nonce=None,
    sign_method=None,
):
    ts = str(int(time.time())) if timestamp is None else timestamp
    n = _nonce() if nonce is None else nonce
    signature = _sign(
        secret,
        f"{(sign_method or method).upper()}\n{path}\n{ts}\n{n}\n{body}",
    )
    return {
        "secret": secret,
        "method": method,
        "path": path,
        "body": body,
        "timestamp": ts,
        "nonce": n,
        "signature": signature,
    }


def _verify(params):
    return asyncio.run(verify_request(**params))


def _expect_error(params, error_code, message_part):
    with pytest.raises(GatewayError) as excinfo:
        _verify(params)
    err = excinfo.value
    assert err.status_code == 401
    assert err.error_code == error_code
    assert message_part in err.message
    return err


def test_valid_signature_is_accepted_and_nonce_is_recorded():
    params = _params(
        body='{"messages": [{"role": "user", "content": "你好"}]}',
        path="/v1/messages",
    )

    assert _verify(params) is None
    assert asyncio.run(kv_store.exists(f"nonce:{params['nonce']}")) is True


def test_lowercase_http_method_is_signed_as_uppercase():
    params = _params(method="post", sign_method="POST")
    assert _verify(params) is None


@pytest.mark.parametrize("offset", [-250, 250])
def test_timestamp_within_skew_is_accepted(offset):
    params = _params(timestamp=str(int(time.time() + offset)))
    assert _verify(params) is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", None),
        ("timestamp", ""),
        ("nonce", None),
        ("nonce", ""),
        ("signature", None),
        ("signature", ""),
    ],
)
def test_missing_signature_headers_are_rejected(field, value):
    params = _params()
    params[field] = value
    _expect_error(params, "signature_missing", "缺少签名相关请求头")


@pytest.mark.parametrize("timestamp", ["abc", "2026-12-28T00:00:00Z", "12.3.4"])
def test_non_numeric_timestamp_is_rejected(timestamp):
    _expect_error(_params(timestamp=timestamp), "bad_timestamp", "时间戳格式非法")


@pytest.mark.parametrize("offset", [-(MAX_SKEW_SECONDS + 30), MAX_SKEW_SECONDS + 30])
def test_stale_or_future_timestamp_is_rejected(offset):
    params = _params(timestamp=str(int(time.time() + offset)))
    _expect_error(params, "timestamp_expired", "请求时间戳过期或非法")


def test_replaying_the_same_nonce_is_rejected():
    params = _params()
    _verify(params)
    _expect_error(params, "replay_detected", "请求已提交，请勿重放")


def test_existing_nonce_is_rejected_even_with_valid_signature():
    nonce = _nonce()
    asyncio.run(kv_store.set(f"nonce:{nonce}", "1", NONCE_TTL))

    _expect_error(_params(nonce=nonce), "replay_detected", "请求已提交，请勿重放")


@pytest.mark.parametrize(
    "tamper", ["secret", "path", "body", "method", "nonce", "timestamp"]
)
def test_tampered_request_is_rejected(tamper):
    params = _params(body='{"amount": 10}', path="/v1/chat/completions")
    if tamper == "secret":
        params["secret"] = "other-secret"
    elif tamper == "path":
        params["path"] = "/v1/chat/completions/extra"
    elif tamper == "body":
        params["body"] = '{"amount": 1000}'
    elif tamper == "method":
        params["method"] = "GET"
    elif tamper == "nonce":
        params["nonce"] = _nonce()
    else:
        # 仍在允许偏差内，但签名内容中的时间戳已改变
        params["timestamp"] = str(int(params["timestamp"]) + 1)

    _expect_error(params, "bad_signature", "请求签名校验失败")


def test_empty_body_is_valid_and_body_is_signed_verbatim():
    params = _params(body="")
    assert _verify(params) is None

    body = '{\n  "messages": [{"content": "你好"}]\n}'
    original = _params(body=body)
    assert _verify(original) is None
    tampered = dict(original, body=body + " ", nonce=_nonce())
    _expect_error(tampered, "bad_signature", "请求签名校验失败")
