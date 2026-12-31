"""适配器抽象基类与异常定义。"""
import abc
import asyncio
import time
from typing import Any, AsyncIterator, Optional
from urllib.parse import urljoin, urlparse

import httpx

from gateway.config import settings
from gateway.security.crypto import decrypt_token
from gateway.security.pinned_http import pinned_async_client
from gateway.security.ssrf import assert_url_allowed, SsrfBlocked


class AdapterError(Exception):
    """上游调用统一异常，携带状态码与上游错误信息。"""

    def __init__(self, message: str, status_code: int = 502, raw: Any = None):
        super().__init__(message)
        self.status_code = status_code
        self.raw = raw


# 全局复用异步客户端（连接池复用，避免每请求新建的开销）
_client: Optional[httpx.AsyncClient] = None
_client_loop: Any = None


def _get_client() -> httpx.AsyncClient:
    """按事件循环复用客户端。

    httpx.AsyncClient 绑定创建时的事件循环；测试或多事件循环进程里
    复用旧客户端会报 "Event loop is closed"。这里检测循环变化并重建。
    """
    global _client, _client_loop
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if _client is None or loop is not _client_loop:
        # 默认超时防止未显式传 timeout 的调用无限等待；单次调用仍可覆盖。
        # 出站统一不自动跟随 3xx：重定向目标可能指向内网，必须由网关逐跳校验后拒绝。
        _client = pinned_async_client(
            timeout=httpx.Timeout(settings.upstream_timeout), follow_redirects=False
        )
        _client_loop = loop
    return _client


def _redirect_error(resp: httpx.Response, original_url: str) -> AdapterError:
    """把上游 3xx 明确转换为错误，并对 Location 目标执行 SSRF 校验。

    - Location 指向回环 / 私网 / 链路本地 / CGNAT 等黑名单地址：403（SSRF 拦截）；
    - Location 为公网允许地址：仍不自动跟随，502（保守策略，避免被跳板利用）；
    - 缺失 Location 或非 http(s) 协议：直接拒绝。

    错误信息不包含目标 URL 或解析到的内部 IP，避免把探测结果回显给调用方。
    """
    status = resp.status_code
    location = (resp.headers.get("location") or "").strip()
    if not location:
        return AdapterError(f"上游返回重定向 HTTP {status} 但缺少 Location，已拒绝跟随", 502)
    target = urljoin(original_url, location)
    if urlparse(target).scheme not in ("http", "https"):
        return AdapterError("出站 SSRF 防护拦截: 重定向目标协议不允许", 403)
    if settings.ssrf_protection_enabled:
        try:
            assert_url_allowed(target)
        except SsrfBlocked:
            return AdapterError(
                "出站 SSRF 防护拦截: 重定向目标命中内网/回环/链路本地黑名单，已拒绝跟随",
                403,
            )
    return AdapterError(f"上游返回重定向 HTTP {status}，安全策略不自动跟随", 502)


class BaseAdapter(abc.ABC):
    """所有厂商适配器的统一契约。

    负责把网关的标准请求转换为厂商私有格式，并把厂商响应归一化为
    OpenAI 风格的统一结构。
    """

    provider: str = "base"
    default_base_url: str = ""

    def __init__(self, channel) -> None:
        self.channel = channel
        self.base_url = (channel.base_url or self.default_base_url).rstrip("/")
        # 运行时动态解密：数据库存储密文，仅在内存中还原明文 key
        self.api_key = decrypt_token(channel.api_key)
        self.model = channel.model

    def build_headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        # W3C trace 上下文透传：上游 APM 能把网关 span 与模型调用串起来
        try:
            from gateway.observability import traceparent_for_upstream

            traceparent = traceparent_for_upstream()
            if traceparent:
                headers["traceparent"] = traceparent
        except Exception:  # noqa: BLE001
            pass
        return headers

    async def _post_json(
        self, path: str, payload: dict, timeout: float
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if settings.ssrf_protection_enabled:
            try:
                assert_url_allowed(url)
            except SsrfBlocked as exc:
                # 不把解析到的内网 IP / 完整 URL 回显给调用方
                raise AdapterError("出站 SSRF 防护拦截: 目标命中内网/回环/链路本地黑名单", 403) from exc
        try:
            resp = await _get_client().post(
                url, json=payload, headers=self.build_headers(), timeout=timeout
            )
        except SsrfBlocked as exc:
            raise AdapterError("出站 SSRF 防护拦截: 连接期解析地址命中黑名单", 403) from exc
        except httpx.TimeoutException as exc:
            raise AdapterError(f"上游请求超时: {self.provider}", 504) from exc
        except httpx.HTTPError as exc:
            raise AdapterError(f"上游网络错误: {exc}", 502) from exc

        if 300 <= resp.status_code < 400:
            raise _redirect_error(resp, url)
        if resp.status_code >= 400:
            raise AdapterError(
                f"上游返回错误 {resp.status_code}: {resp.text[:500]}",
                502 if resp.status_code >= 500 else 422,
                raw=resp.text,
            )
        return resp.json()

    async def chat_stream(
        self, payload: dict, timeout: float
    ) -> AsyncIterator[dict[str, Any]]:
        """SSE 流式对话透传（默认实现：降级为非流式一次性返回）。

        每个产出项结构：
          {"event": "chunk", "data": <原始字节>, "ttft_ms": <首字延迟>}
          {"event": "done", "data": <归一化完整响应>, "ttft_ms": <首字延迟>}
          {"event": "error", "data": <错误信息>, "status_code": <状态码>}

        默认实现不解析 SSE，直接以非流式结果作为单个 chunk 返回，
        便于无流式能力的适配器（如图像接口）复用。
        """
        start = time.perf_counter()
        data = await self.chat(payload, timeout)
        ttft = (time.perf_counter() - start) * 1000
        # 统一成 OpenAI SSE 形状，避免上层把 dict 当字符串拼接
        import json as _json

        line = "data: " + _json.dumps(data, ensure_ascii=False)
        yield {"event": "chunk", "data": line, "ttft_ms": ttft}
        yield {"event": "done", "data": data, "ttft_ms": ttft}

    @abc.abstractmethod
    async def chat(self, payload: dict, timeout: float) -> dict[str, Any]:
        """对话补全（含多模态图像输入）。"""

    @abc.abstractmethod
    async def embeddings(self, payload: dict, timeout: float) -> dict[str, Any]:
        """文本向量。"""

    @abc.abstractmethod
    async def image(self, payload: dict, timeout: float) -> dict[str, Any]:
        """图像生成。"""

    @staticmethod
    def extract_usage(data: dict[str, Any]) -> tuple[int, int, int]:
        """从归一化响应中提取 (输入tokens, 输出tokens, 总tokens)。"""
        usage = data.get("usage") or {}
        prompt = int(usage.get("prompt_tokens", 0) or 0)
        completion = int(
            usage.get("completion_tokens", usage.get("total_tokens", 0) or 0)
        )
        total = int(usage.get("total_tokens", prompt + completion) or (prompt + completion))
        return prompt, completion, total
