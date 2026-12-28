"""MCP 机器客户端短时令牌：OAuth 2.0 Client Credentials + HS256 JWT。

设计目标：
- 与 MCP 2025-06-18 授权规范对齐：受保护资源元数据（RFC 9728 形状）、
  Bearer 令牌、401 时返回 ``WWW-Authenticate: Bearer resource_metadata=...``；
- 不引入外部 IdP 依赖，使用主密钥派生的 HS256 签名密钥；令牌 1 小时过期，
  支持 jti 撤销列表（KV 存储，Redis 多副本共享）；
- 作用域最小化：``mcp:read`` 仅可列出工具，``mcp:tools`` 才可调用工具。
- 该实现是面向机器客户端的 client_credentials 授权流；用户级 OAuth 2.1
  Authorization Code + PKCE 可在此基础上对接企业 IdP。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Optional

from gateway.config import settings
from gateway.security.crypto import purpose_key

_ISSUER = "ai-gateway"
_AUDIENCE = "ai-gateway-mcp"
_VALID_SCOPES = {"mcp:read", "mcp:tools"}
_DEFAULT_SCOPE = "mcp:read mcp:tools"


class OAuthError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _sign(signing_input: str) -> str:
    key = purpose_key("oauth")
    digest = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return _b64e(digest)


def normalize_scope(scope: str) -> str:
    parts = {p for p in (scope or "").replace(",", " ").split() if p}
    bad = parts - _VALID_SCOPES
    if bad:
        raise OAuthError("invalid_scope", f"不支持的 scope: {', '.join(sorted(bad))}")
    if not parts:
        parts = set(_DEFAULT_SCOPE.split())
    return " ".join(sorted(parts))


def issue_access_token(
    tenant_id: str,
    scope: str = _DEFAULT_SCOPE,
    ttl: Optional[int] = None,
    extra: Optional[dict] = None,
) -> dict:
    now = int(time.time())
    ttl = int(ttl or settings.oauth_token_ttl or 3600)
    scope = normalize_scope(scope)
    claims = {
        "iss": _ISSUER,
        "sub": tenant_id,
        "aud": _AUDIENCE,
        "iat": now,
        "exp": now + ttl,
        "jti": secrets.token_hex(16),
        "scope": scope,
    }
    if extra:
        for key in ("tenant_name", "agent_id", "client_id"):
            if extra.get(key) is not None:
                claims[key] = extra[key]
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64e(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p = _b64e(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    signature = _sign(f"{h}.{p}")
    token = f"{h}.{p}.{signature}"
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "scope": scope,
        "jti": claims["jti"],
        "issued_at": now,
        "expires_at": now + ttl,
    }


def _decode_unverified(token: str) -> dict:
    parts = (token or "").split(".")
    if len(parts) != 3:
        raise OAuthError("invalid_token", "令牌格式错误", 401)
    try:
        return json.loads(_b64d(parts[1]).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise OAuthError("invalid_token", "令牌载荷无法解析", 401) from exc


async def verify_access_token(token: str, required_scope: str = "") -> dict:
    """验证签名、有效期、受众与撤销状态；失败抛 OAuthError。"""
    parts = (token or "").split(".")
    if len(parts) != 3:
        raise OAuthError("invalid_token", "令牌格式错误", 401)
    h, p, sig = parts
    expected = _sign(f"{h}.{p}")
    if not hmac.compare_digest(sig, expected):
        raise OAuthError("invalid_token", "令牌签名无效", 401)
    try:
        header = json.loads(_b64d(h).decode("utf-8"))
        claims = json.loads(_b64d(p).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise OAuthError("invalid_token", "令牌载荷无法解析", 401) from exc
    if header.get("alg") != "HS256":
        raise OAuthError("invalid_token", "不支持的签名算法", 401)
    now = int(time.time())
    if int(claims.get("exp") or 0) < now:
        raise OAuthError("expired_token", "令牌已过期", 401)
    if claims.get("iss") != _ISSUER or claims.get("aud") != _AUDIENCE:
        raise OAuthError("invalid_token", "令牌签发方或受众不匹配", 401)
    # 撤销列表：jti -> 1（TTL 覆盖令牌剩余寿命）
    try:
        from gateway.store import kv_store

        revoked = await kv_store.get(f"oauth:revoked:{claims.get('jti', '')}")
        if revoked:
            raise OAuthError("invalid_token", "令牌已撤销", 401)
    except OAuthError:
        raise
    except Exception:  # noqa: BLE001 - KV 不可用时降级为无状态校验
        pass
    if required_scope:
        scopes = set(str(claims.get("scope") or "").split())
        if required_scope not in scopes:
            raise OAuthError(
                "insufficient_scope",
                f"缺少权限 scope：{required_scope}",
                403,
            )
    return claims


async def revoke_token(token: str) -> bool:
    """撤销令牌：校验签名后把 jti 写入带 TTL 的撤销列表。"""
    claims = _decode_unverified(token)
    parts = (token or "").split(".")
    if len(parts) != 3 or not hmac.compare_digest(parts[2], _sign(f"{parts[0]}.{parts[1]}")):
        raise OAuthError("invalid_token", "令牌签名无效", 401)
    exp = int(claims.get("exp") or 0)
    ttl = max(1, exp - int(time.time()))
    try:
        from gateway.store import kv_store

        await kv_store.set(f"oauth:revoked:{claims.get('jti', '')}", "1", ttl)
    except Exception:  # noqa: BLE001
        pass
    return True


def protected_resource_metadata(base_url: str) -> dict:
    base = (base_url or "").rstrip("/")
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": sorted(_VALID_SCOPES),
        "resource_name": "AI Gateway MCP",
    }


def authorization_server_metadata(base_url: str) -> dict:
    base = (base_url or "").rstrip("/")
    return {
        "issuer": base,
        "token_endpoint": f"{base}/oauth/token",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "grant_types_supported": ["client_credentials"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "scopes_supported": sorted(_VALID_SCOPES),
        "response_types_supported": [],
    }
