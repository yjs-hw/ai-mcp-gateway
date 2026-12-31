"""连接期 IP 钉扎的 httpx 传输层。

在 DNS 解析阶段完成 SSRF 校验后，把校验通过的 IP 直接交给底层网络后端
建立 TCP 连接（TLS SNI/证书校验仍使用原域名），避免“校验时是公网 IP、
连接时 DNS 被重绑定到内网”的 TOCTOU 绕过。
"""
from __future__ import annotations

from typing import Any, Optional

import httpcore
import httpx

from gateway.config import settings
from gateway.security.ssrf import (
    SsrfBlocked,
    _allowlisted,
    resolve_host_allowed_ips,
)


def _resolve_target(host: str, port: int) -> Optional[list[str]]:
    """返回需要钉扎的 IP 列表；None 表示无需改写（保护关闭/白名单/IP 直连）。"""
    if not getattr(settings, "ssrf_protection_enabled", True):
        return None
    if not host or _allowlisted(host):
        return None
    # 域名或 IP 字面量：统一解析并校验；IP 字面量返回自身（被拦截则抛错）
    return resolve_host_allowed_ips(host, port or 0)


class _PinnedAsyncBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, inner: httpcore.AsyncNetworkBackend) -> None:
        self._inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            ips = _resolve_target(host, port)
        except SsrfBlocked as exc:
            raise SsrfBlocked(host, str(exc)) from exc
        if ips is None:
            return await self._inner.connect_tcp(
                host, port, timeout=timeout, local_address=local_address,
                socket_options=socket_options,
            )
        last_error: Optional[Exception] = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:  # noqa: BLE001 - 尝试下一个已校验 IP
                last_error = exc
        if last_error is not None:
            raise last_error
        raise httpcore.ConnectError("no allowed address")

    async def connect_unix_socket(
        self, path: str, timeout: Optional[float] = None, socket_options: Any = None
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _PinnedSyncBackend(httpcore.NetworkBackend):
    def __init__(self, inner: httpcore.NetworkBackend) -> None:
        self._inner = inner

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Any = None,
    ) -> httpcore.NetworkStream:
        try:
            ips = _resolve_target(host, port)
        except SsrfBlocked as exc:
            raise SsrfBlocked(host, str(exc)) from exc
        if ips is None:
            return self._inner.connect_tcp(
                host, port, timeout=timeout, local_address=local_address,
                socket_options=socket_options,
            )
        last_error: Optional[Exception] = None
        for ip in ips:
            try:
                return self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:  # noqa: BLE001 - 尝试下一个已校验 IP
                last_error = exc
        if last_error is not None:
            raise last_error
        raise httpcore.ConnectError("no allowed address")

    def connect_unix_socket(
        self, path: str, timeout: Optional[float] = None, socket_options: Any = None
    ) -> httpcore.NetworkStream:
        return self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class PinnedAsyncTransport(httpx.AsyncHTTPTransport):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        # fail-closed：若底层 httpcore 结构变化导致无法接入钉扎后端，
        # 宁可让出站请求失败，也不能静默退化为未钉扎连接。
        if not hasattr(self._pool, "_network_backend"):
            raise RuntimeError("SSRF 钉扎传输不可用：httpcore 连接池缺少 _network_backend")
        self._pool._network_backend = _PinnedAsyncBackend(self._pool._network_backend)


class PinnedSyncTransport(httpx.HTTPTransport):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        if not hasattr(self._pool, "_network_backend"):
            raise RuntimeError("SSRF 钉扎传输不可用：httpcore 连接池缺少 _network_backend")
        self._pool._network_backend = _PinnedSyncBackend(self._pool._network_backend)


def pinned_async_client(**kwargs) -> httpx.AsyncClient:
    kwargs.setdefault("follow_redirects", False)
    transport = PinnedAsyncTransport()
    return httpx.AsyncClient(transport=transport, **kwargs)


def pinned_sync_client(**kwargs) -> httpx.Client:
    kwargs.setdefault("follow_redirects", False)
    transport = PinnedSyncTransport()
    return httpx.Client(transport=transport, **kwargs)
