"""OpenAI 风格通用适配器。

DeepSeek、通义千问（兼容模式）、文心（千帆 v2）、智谱、Moonshot 等
主流厂商均提供 OpenAI 兼容端点，因此该适配器是系统的默认实现。
实现 SSE 流式透传：逐行转发 data 事件，精确记录首字延迟（TTFT）。
"""
import time
from typing import Any, AsyncIterator, Optional

import httpx

from gateway.adapters.base import AdapterError, BaseAdapter, _get_client, _redirect_error
from gateway.adapters.registry import register
from gateway.config import settings
from gateway.security.ssrf import assert_url_allowed, SsrfBlocked


@register("openai")
class OpenAICompatibleAdapter(BaseAdapter):
    """统一遵循 OpenAI RESTful 约定：/chat/completions、/embeddings、/images/generations。"""

    default_base_url = "https://api.openai.com/v1"

    def _with_model(self, payload: dict) -> dict:
        """强制使用通道配置的模型，避免业务侧填错上游模型名。"""
        body = dict(payload)
        body["model"] = self.channel.model
        return body

    async def chat(self, payload: dict, timeout: float) -> dict[str, Any]:
        data = await self._post_json(
            "/chat/completions", self._with_model(payload), timeout
        )
        return self._normalize(data)

    async def chat_stream(
        self, payload: dict, timeout: float
    ) -> AsyncIterator[dict[str, Any]]:
        """SSE 流式透传：异步生成器逐行转发，精确记录首字延迟（TTFT）。

        请求发出后，上游首行数据返回的耗时即 TTFT；转发过程中不做全量
        缓存（避免大响应内存溢出），仅聚合 usage 用于计费与审计。
        """
        url = f"{self.base_url}/chat/completions"
        if settings.ssrf_protection_enabled:
            try:
                assert_url_allowed(url)
            except SsrfBlocked as exc:
                raise AdapterError(
                    "出站 SSRF 防护拦截: 目标命中内网/回环/链路本地黑名单", 403
                ) from exc
        body = self._with_model(payload)
        body["stream"] = True
        start = time.perf_counter()
        ttft_ms: Optional[float] = None
        try:
            async with _get_client().stream(
                "POST",
                url,
                json=body,
                headers=self.build_headers(),
                timeout=timeout,
            ) as resp:
                if 300 <= resp.status_code < 400:
                    raise _redirect_error(resp, url)
                if resp.status_code >= 400:
                    text = (await resp.aread()).decode("utf-8", "replace")[:500]
                    raise AdapterError(
                        f"上游返回错误 {resp.status_code}: {text}",
                        502 if resp.status_code >= 500 else 422,
                        raw=text,
                    )
                async for line in resp.aiter_lines():
                    if ttft_ms is None:
                        ttft_ms = (time.perf_counter() - start) * 1000
                    if not line:
                        continue
                    yield {"event": "chunk", "data": line, "ttft_ms": ttft_ms}
        except SsrfBlocked as exc:
            raise AdapterError("出站 SSRF 防护拦截: 连接期解析地址命中黑名单", 403) from exc
        except httpx.TimeoutException as exc:
            raise AdapterError(f"上游请求超时: {self.provider}", 504) from exc
        except httpx.HTTPError as exc:
            raise AdapterError(f"上游网络错误: {exc}", 502) from exc
        if ttft_ms is None:
            ttft_ms = (time.perf_counter() - start) * 1000
        yield {"event": "done", "data": None, "ttft_ms": ttft_ms}

    async def embeddings(self, payload: dict, timeout: float) -> dict[str, Any]:
        data = await self._post_json("/embeddings", self._with_model(payload), timeout)
        return self._normalize(data)

    async def image(self, payload: dict, timeout: float) -> dict[str, Any]:
        data = await self._post_json(
            "/images/generations", self._with_model(payload), timeout
        )
        return data

    def _normalize(self, data: dict[str, Any]) -> dict[str, Any]:
        """响应归一化：保证含统一的 model 名与 usage 字段。"""
        data.setdefault("model", self.channel.model)
        if "usage" not in data:
            data["usage"] = {
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
            }
        return data
