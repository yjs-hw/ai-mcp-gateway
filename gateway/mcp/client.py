"""MCP 客户端侧：注册外部 MCP Server、发现工具、转发调用。

支持两种传输：
- http ：JSON-RPC over HTTP POST（Streamable HTTP 的 JSON 模式），保持原有行为；
- stdio：启动本机子进程（官方 ``npx`` / ``uvx`` 服务等），逐行 JSON-RPC 2.0，
  依次 ``initialize`` -> ``notifications/initialized`` -> ``tools/list`` / ``tools/call``。

外部工具以 `前缀+原名` 注册进 ToolRegistry（server 字段记 `mcp:<server_id>`）。
执行时由 executor 通过本模块的 `route_of()` 按 transport 转发，
外部工具同样受网关策略/预算/审计/密级约束（执行前已判定）。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import httpx
from sqlalchemy.orm import Session

from gateway import __version__
from gateway.timeutil import utcnow
from gateway.config import settings
from gateway.errors import GatewayError
from gateway.models import McpServer, SystemSetting, ToolPolicy, ToolRegistry
from gateway.security.crypto import decrypt_token
from gateway.security.desc_pinning import compute_def_hash

logger = logging.getLogger(__name__)

# 网关作为 MCP 客户端时声明支持的协议版本（与服务端协商一致）
PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
CLIENT_INFO = {"name": "ai-gateway", "version": __version__}

# stdio 单行响应上限：官方工具描述/schema 可能较大，但必须有界（防内存耗尽）
_STDIO_STREAM_LIMIT = 8 * 1024 * 1024

# 外部 MCP 工具默认策略：只读工具允许默认 query；高风险工具扩大可识别动作，
# 但配合 require_confirmation=True，任何动作都会先进入人工确认（见 policy.authorize）。
LOW_RISK_MCP_ACTIONS = "query"
HIGH_RISK_MCP_ACTIONS = (
    "query,get,list,search,read,status,describe,"
    "write,create,update,delete,execute,run"
)


@dataclass(frozen=True)
class McpRoute:
    """一条外部工具路由：HTTP 地址或 stdio 启动配置。"""

    transport: str  # http / stdio
    server_id: str
    remote_name: str
    url: str = ""
    token: str = field(default="", repr=False)
    command: str = ""
    args: tuple[str, ...] = ()
    # 解密后的自定义环境变量，可能含密钥；repr 不输出
    env: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    cwd: str = ""


# name -> McpRoute
_ROUTES: dict[str, McpRoute] = {}
_ROUTES_VERSION: str = ""
_ROUTES_SYNC_AT: float = 0.0
_ROUTES_VERSION_KEY = "mcp_routes_version"


def route_of(name: str) -> Optional[McpRoute]:
    return _ROUTES.get(name)


def _headers(token: str) -> dict:
    h = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _assert_mcp_url_allowed(url: str) -> None:
    """HTTP MCP 出站前做 SSRF 校验；错误信息不暴露 URL / 解析到的内部地址。"""
    if not getattr(settings, "ssrf_protection_enabled", True):
        return
    from gateway.security.ssrf import SsrfBlocked, assert_url_allowed

    try:
        assert_url_allowed(url)
    except SsrfBlocked as exc:
        raise GatewayError(
            "外部 MCP 出站目标被 SSRF 防护拦截（仅允许公网可达地址或显式白名单主机）",
            403, "ssrf_blocked",
        ) from exc


def _http_session_headers(token: str, session_id: str = "") -> dict:
    """Streamable HTTP MCP 请求头：声明可接收 JSON 或 SSE，并携带会话 id。"""
    h = _headers(token)
    h["Accept"] = "application/json, text/event-stream"
    if session_id:
        h["Mcp-Session-Id"] = session_id
    return h


def _sse_data_payloads(text: str) -> list[str]:
    """按 SSE 规范收集 data 事件（多行 data 以换行拼接，空行分隔事件）。"""
    payloads: list[str] = []
    data: list[str] = []
    for line in str(text or "").splitlines():
        if line == "":
            if data:
                payloads.append("\n".join(data))
                data = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
    if data:
        payloads.append("\n".join(data))
    return payloads


def _rpc_error_detail(item: dict, token: str) -> str:
    err = item.get("error")
    if isinstance(err, dict):
        detail = str(err.get("message") or err.get("code") or "")
    else:
        detail = str(err or "")
    if token:
        detail = _redact(detail, (token,))
    return detail or "未知错误"


def _select_rpc_response(data: Any, expected_id: Any, token: str) -> Any:
    items = data if isinstance(data, list) else [data]
    fallback: Optional[dict] = None
    for item in items:
        if not isinstance(item, dict):
            continue
        item_id = item.get("id")
        if expected_id is not None and item_id is not None:
            matches = item_id == expected_id or str(item_id) == str(expected_id)
        else:
            # 兼容极简旧服务：响应省略 id 或调用方未提供 id 时，只有唯一结果对象可用
            matches = False
        if matches:
            if "error" in item:
                raise GatewayError(
                    f"外部 MCP 错误：{_rpc_error_detail(item, token)}",
                    502, "mcp_upstream_error",
                )
            return item.get("result") if item.get("result") is not None else {}
        if item_id is None and ("result" in item or "error" in item) and fallback is None:
            fallback = item
    if fallback is not None:
        if "error" in fallback:
            raise GatewayError(
                f"外部 MCP 错误：{_rpc_error_detail(fallback, token)}",
                502, "mcp_upstream_error",
            )
        return fallback.get("result") if fallback.get("result") is not None else {}
    raise GatewayError("外部 MCP 响应缺少匹配的 JSON-RPC 响应", 502, "mcp_bad_response")


def _extract_http_rpc_result(resp: "httpx.Response", expected_id: Any, token: str) -> Any:
    """解析 JSON 或 text/event-stream 响应，返回匹配 id 的 result。"""
    ctype = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ctype:
        parsed: list[Any] = []
        for payload in _sse_data_payloads(resp.text):
            text = payload.strip()
            if not text or text == "[DONE]":
                continue
            try:
                parsed.append(json.loads(text))
            except (ValueError, TypeError):
                continue
        if not parsed:
            raise GatewayError(
                "外部 MCP SSE 响应为空或不是 JSON-RPC 事件", 502, "mcp_bad_response"
            )
        return _select_rpc_response(parsed, expected_id, token)
    try:
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        raise GatewayError(f"外部 MCP 响应不是 JSON：{exc}", 502, "mcp_bad_response") from exc
    return _select_rpc_response(data, expected_id, token)


async def _post_http_rpc(
    client: "httpx.AsyncClient",
    url: str,
    token: str,
    session_id: str,
    payload: dict,
    timeout: float,
    *,
    expect_result: bool,
) -> tuple[Any, str]:
    from gateway.security.ssrf import SsrfBlocked

    try:
        resp = await client.post(
            url,
            json=payload,
            headers=_http_session_headers(token, session_id),
            timeout=timeout,
        )
    except SsrfBlocked as exc:
        raise GatewayError(
            "外部 MCP 出站目标被 SSRF 防护拦截（连接期固定解析地址命中黑名单）",
            403, "ssrf_blocked",
        ) from exc
    except httpx.HTTPError as exc:
        raise GatewayError("外部 MCP 网络请求失败", 502, "mcp_upstream_unreachable") from exc
    sid = str(resp.headers.get("mcp-session-id") or session_id or "")
    if resp.status_code in (202, 204):
        if expect_result:
            raise GatewayError(
                "外部 MCP 返回空响应，缺少 JSON-RPC 结果", 502, "mcp_bad_response"
            )
        return None, sid
    if resp.status_code >= 300:
        raise GatewayError(
            f"外部 MCP 返回 HTTP {resp.status_code}", 502, "mcp_upstream_error"
        )
    if not expect_result:
        # 通知通常返回 202；若服务端以 200 JSON-RPC error 拒绝，仍然暴露错误
        ctype = (resp.headers.get("content-type") or "").lower()
        if resp.content and "application/json" in ctype:
            try:
                data = resp.json()
            except Exception:  # noqa: BLE001
                return None, sid
            items = data if isinstance(data, list) else [data]
            for item in items:
                if isinstance(item, dict) and "error" in item:
                    raise GatewayError(
                        f"外部 MCP 错误：{_rpc_error_detail(item, token)}",
                        502, "mcp_upstream_error",
                    )
        return None, sid
    return _extract_http_rpc_result(resp, payload.get("id"), token), sid


class _HttpMcpSession:
    """一次 Streamable HTTP MCP 会话：initialize → initialized → tools/*。

    - 兼容旧版 JSON-only、不支持 initialize 的服务（initialize 返回空 result 或
      方法错误时退化为直接 tools/list / tools/call）；
    - 支持 initialize 响应中的 Mcp-Session-Id，并在后续请求携带；
    - 响应可为 application/json 或 text/event-stream，SSE 中匹配请求 id 后才返回；
    - 所有出站仍经过 DNS/SSRF 校验与连接期 IP 钉扎（pinned_async_client）。
    """

    def __init__(self, url: str, token: str = "", timeout: float = 10.0) -> None:
        self.url = url
        self.token = token
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None
        self._session_id = ""
        self._next_id = 0
        self._legacy = False

    @property
    def legacy(self) -> bool:
        return self._legacy

    async def __aenter__(self) -> "_HttpMcpSession":
        _assert_mcp_url_allowed(self.url)
        from gateway.security.pinned_http import pinned_async_client

        self._client = pinned_async_client(timeout=self.timeout, follow_redirects=False)
        try:
            await self._initialize()
        except BaseException:
            await self._client.aclose()
            self._client = None
            raise
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        if self._client is not None:
            try:
                await self._client.aclose()
            finally:
                self._client = None

    def _new_id(self) -> int:
        self._next_id += 1
        return self._next_id

    async def _post(self, payload: dict, *, expect_result: bool = True) -> Any:
        if self._client is None:
            raise GatewayError("外部 MCP 会话尚未启动", 502, "mcp_upstream_unreachable")
        result, sid = await _post_http_rpc(
            self._client, self.url, self.token, self._session_id,
            payload, self.timeout, expect_result=expect_result,
        )
        if sid:
            self._session_id = sid
        return result

    async def _initialize(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": self._new_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        }
        try:
            result = await self._post(payload, expect_result=True)
        except GatewayError as exc:
            # 旧版 JSON-only MCP 服务不实现 initialize：退回原有直接调用行为
            if exc.error_code in ("mcp_upstream_error", "mcp_bad_response"):
                self._legacy = True
                return
            raise
        if not isinstance(result, dict) or not isinstance(result.get("protocolVersion"), str):
            self._legacy = True
            return
        version = result["protocolVersion"]
        if version not in SUPPORTED_PROTOCOL_VERSIONS:
            raise GatewayError(
                f"外部 MCP 协议版本不受支持：{_redact(version, (self.token,))[:80]}",
                502, "mcp_protocol_mismatch",
            )
        try:
            await self.notify("notifications/initialized")
        except GatewayError as exc:
            if exc.error_code not in ("mcp_upstream_error", "mcp_bad_response"):
                raise

    async def request(self, method: str, params: Optional[dict] = None) -> Any:
        payload: dict[str, Any] = {
            "jsonrpc": "2.0", "id": self._new_id(), "method": method,
        }
        if params is not None:
            payload["params"] = params
        return await self._post(payload, expect_result=True)

    async def notify(self, method: str, params: Optional[dict] = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._post(payload, expect_result=False)


def normalize_call_result(result: Any) -> dict:
    """把 MCP tools/call 的 result 归一化为网关工具结果。

    优先级沿用原有 call_remote 逻辑：
    structuredContent -> content[0].text（尝试 JSON 解析）-> result 本身。
    """
    if isinstance(result, dict) and "structuredContent" in result:
        return result["structuredContent"]
    content = result.get("content") if isinstance(result, dict) else None
    if isinstance(content, list) and content:
        first = content[0]
        if isinstance(first, dict) and first.get("type") == "text":
            text = first.get("text", "")
            try:
                return json.loads(text)
            except Exception:  # noqa: BLE001
                return {"text": text}
    return result if isinstance(result, dict) else {"result": result}


async def fetch_tools(url: str, token: str = "") -> list[dict]:
    """拉取完整 tools/list（处理 nextCursor 分页，最多 20 页）。"""
    out: list[dict] = []
    async with _HttpMcpSession(url, token) as session:
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()
        for _ in range(20):
            params = {"cursor": cursor} if cursor else {}
            result = await session.request("tools/list", params)
            tools = (result.get("tools") or []) if isinstance(result, dict) else []
            out.extend(t for t in tools if isinstance(t, dict) and t.get("name"))
            next_cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not next_cursor:
                return out
            cursor = str(next_cursor)
            if cursor in seen_cursors:
                raise GatewayError("外部 MCP tools/list 分页游标重复", 502, "mcp_bad_response")
            seen_cursors.add(cursor)
    raise GatewayError("外部 MCP tools/list 分页超过上限", 502, "mcp_bad_response")


async def call_remote(url: str, token: str, name: str, arguments: dict) -> dict:
    async with _HttpMcpSession(url, token) as session:
        result = await session.request("tools/call", {
            "name": name, "arguments": arguments or {},
        })
    return normalize_call_result(result)


# ----------------------------------------------------------------------
# stdio 传输：真实子进程 + 逐行 JSON-RPC 2.0
# ----------------------------------------------------------------------
def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _resolve_stdio_command(command: str) -> str:
    """按 PATH / PATHEXT 解析命令（Windows 下 npx -> npx.CMD），不使用 shell。"""
    raw = str(command or "").strip()
    if not raw:
        raise GatewayError("stdio MCP 缺少 command", 400, "bad_mcp_stdio_command")
    found = shutil.which(raw)
    if not found:
        raise GatewayError(
            f"找不到 stdio MCP 可执行命令：{raw}", 502, "mcp_stdio_command_not_found"
        )
    return found


def _resolve_stdio_cwd(cwd: Optional[str]) -> Optional[str]:
    raw = str(cwd or "").strip()
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        path = _project_root() / path
    if not path.is_dir():
        raise GatewayError(
            f"stdio MCP 工作目录不存在或不是目录：{raw}", 400, "bad_mcp_stdio_cwd"
        )
    return str(path)


def _stdio_timeout(timeout: Optional[float] = None) -> float:
    raw = timeout if timeout is not None else getattr(settings, "mcp_stdio_timeout", 60.0)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = 60.0
    return max(0.1, value)


def _secret_values(env: dict[str, str], token: str = "") -> tuple[str, ...]:
    values = {str(v) for v in env.values() if str(v)}
    if token:
        values.add(str(token))
    return tuple(sorted(values, key=len, reverse=True))


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    """把 env 值 / token 从即将返回给调用方的错误文本中抹掉。"""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(secret, "***")
    return out


async def _drain_stderr(stream: Optional[asyncio.StreamReader]) -> None:
    """持续读取并丢弃子进程 stderr，防止管道写满阻塞服务端。"""
    if stream is None:
        return
    try:
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                return
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - 子进程退出时读管道失败可忽略
        return


async def _kill_process_tree(proc: asyncio.subprocess.Process) -> None:
    """超时/清理时杀死子进程；Windows 用 taskkill /T 连同 npx 启动的 node 子进程。"""
    if proc.returncode is not None:
        return
    if os.name == "nt":
        try:
            killer = await asyncio.create_subprocess_exec(
                "taskkill", "/PID", str(proc.pid), "/T", "/F",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                await asyncio.wait_for(killer.wait(), timeout=5)
            except asyncio.TimeoutError:
                try:
                    killer.kill()
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001 - taskkill 不可用时回退单进程 kill
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    except Exception:  # noqa: BLE001
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        pass


_STDIO_ENV_ALLOWLIST = (
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "LC_ALL", "TZ",
    "TMPDIR", "TMP", "TEMP",
    "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "NODE_PATH", "NPM_CONFIG_PREFIX",
)


def _minimal_stdio_env() -> dict[str, str]:
    """最小环境变量白名单：启动第三方 MCP 子进程时不继承宿主敏感配置。"""
    return {k: os.environ[k] for k in _STDIO_ENV_ALLOWLIST if k in os.environ}


class _StdioSession:
    """一次 stdio MCP 会话：启动子进程、握手、收发 JSON-RPC、清理。

    安全约束：
    - 只用 create_subprocess_exec（禁止 shell=True）；命令经 PATH/PATHEXT 解析；
    - env 仅继承最小白名单变量（PATH/HOME/临时目录等）+ 管理员显式配置的 env，
      不向第三方 MCP 子进程泄漏 ADMIN_MASTER_KEY / 模型 Key / DATABASE_URL 等宿主机密；
    - stderr 由后台任务读取丢弃，不写入日志/异常；
    - 错误信息只包含状态/退出码，不包含 stderr / env / token。
    """

    def __init__(
        self,
        command: str,
        args: Optional[list[str] | tuple[str, ...]] = None,
        env: Optional[dict[str, str]] = None,
        cwd: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self._command = command
        self._args = [str(a) for a in (args or [])]
        self._env = {str(k): str(v) for k, v in (env or {}).items()}
        self._cwd = cwd
        self._timeout = _stdio_timeout(timeout)
        self._secrets = _secret_values(self._env)
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._next_id = 0
        self._deadline = 0.0

    @property
    def process(self) -> Optional[asyncio.subprocess.Process]:
        return self._proc

    async def __aenter__(self) -> "_StdioSession":
        try:
            await self._start()
        except BaseException:
            await self.close()
            raise
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        await self.close()

    async def _start(self) -> None:
        executable = _resolve_stdio_command(self._command)
        cwd = _resolve_stdio_cwd(self._cwd)
        env = _minimal_stdio_env()
        env.update(self._env)
        kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "env": env,
            "cwd": cwd,
            "limit": _STDIO_STREAM_LIMIT,
        }
        if os.name == "posix":
            # 独立进程组：超时时可连同子进程（如 npx 启动的 node）一起终止
            kwargs["start_new_session"] = True
        try:
            self._proc = await asyncio.create_subprocess_exec(executable, *self._args, **kwargs)
        except FileNotFoundError as exc:
            raise GatewayError(
                f"找不到 stdio MCP 可执行命令：{self._command}", 502, "mcp_stdio_command_not_found"
            ) from exc
        except OSError as exc:
            # 不拼接 OSError 原文（其中可能包含命令行/CreateProcess 细节）
            raise GatewayError(
                f"无法启动 stdio MCP 进程（{type(exc).__name__}）", 502, "mcp_stdio_unavailable"
            ) from exc
        except ValueError as exc:
            raise GatewayError(
                "stdio MCP 启动参数或环境变量不合法", 400, "bad_mcp_stdio_config"
            ) from exc
        self._deadline = time.monotonic() + self._timeout
        self._stderr_task = asyncio.create_task(_drain_stderr(self._proc.stderr))
        await self._initialize()

    async def _initialize(self) -> None:
        result = await self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
            rid=1,
        )
        if not isinstance(result, dict):
            raise GatewayError(
                "外部 stdio MCP initialize 响应格式不正确", 502, "mcp_bad_response"
            )
        version = result.get("protocolVersion")
        if not isinstance(version, str) or version not in SUPPORTED_PROTOCOL_VERSIONS:
            shown = _redact(str(version or ""), self._secrets)[:80]
            raise GatewayError(
                f"外部 stdio MCP 协议版本不受支持：{shown or '(缺失)'}",
                502, "mcp_protocol_mismatch",
            )
        await self.notify("notifications/initialized")

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise self._timeout_error()
        return remaining

    def _timeout_error(self) -> GatewayError:
        return GatewayError(
            f"外部 stdio MCP 调用超时（{self._timeout:g}s），已终止子进程",
            504, "mcp_stdio_timeout",
        )

    async def _write(self, payload: dict) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise GatewayError("外部 stdio MCP 进程尚未启动", 502, "mcp_stdio_exited")
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            proc.stdin.write(data)
            await asyncio.wait_for(proc.stdin.drain(), timeout=self._remaining())
        except asyncio.TimeoutError as exc:
            raise self._timeout_error() from exc
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise GatewayError(
                "外部 stdio MCP 进程已退出（管道关闭）", 502, "mcp_stdio_exited"
            ) from exc
        except OSError as exc:
            raise GatewayError(
                "写入 stdio MCP 进程失败", 502, "mcp_stdio_exited"
            ) from exc

    async def notify(self, method: str, params: Optional[dict] = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._write(payload)

    async def request(self, method: str, params: Optional[dict] = None,
                      rid: Optional[int] = None) -> Any:
        self._next_id += 1
        request_id = self._next_id if rid is None else rid
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        await self._write(payload)
        return await self._read_result(request_id)

    async def _read_line(self) -> bytes:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise GatewayError("外部 stdio MCP 进程尚未启动", 502, "mcp_stdio_exited")
        try:
            line = await asyncio.wait_for(proc.stdout.readline(), timeout=self._remaining())
        except asyncio.TimeoutError as exc:
            raise self._timeout_error() from exc
        except ValueError as exc:
            raise GatewayError(
                "外部 stdio MCP 响应超过大小上限", 502, "mcp_bad_response"
            ) from exc
        if not line:
            code = proc.returncode
            suffix = f"（退出码 {code}）" if code is not None else ""
            raise GatewayError(f"外部 stdio MCP 进程提前退出{suffix}", 502, "mcp_stdio_exited")
        return line

    async def _read_result(self, expected_id: int) -> Any:
        while True:
            raw = await self._read_line()
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                # npx 等包装器偶发向 stdout 输出提示文本：忽略非 JSON 行，
                # 继续等待匹配 id 的 JSON-RPC 响应（整体仍受超时约束）。
                continue
            items = message if isinstance(message, list) else [message]
            for item in items:
                if not isinstance(item, dict) or item.get("id") != expected_id:
                    continue
                if "error" in item:
                    err = item.get("error")
                    if isinstance(err, dict):
                        detail = str(err.get("message") or err.get("code") or "")
                    else:
                        detail = str(err or "")
                    detail = _redact(detail, self._secrets)[:300]
                    raise GatewayError(
                        f"外部 MCP 错误：{detail or '未知错误'}", 502, "mcp_upstream_error"
                    )
                result = item.get("result")
                return result if result is not None else {}

    async def close(self) -> None:
        proc = self._proc
        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:  # noqa: BLE001
                    pass
            if proc.returncode is None:
                # 先给服务端一点时间在 stdin EOF 后自行退出；否则强杀整棵进程树
                try:
                    await asyncio.wait_for(proc.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    await _kill_process_tree(proc)
            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2)
                except asyncio.TimeoutError:
                    pass
        task = self._stderr_task
        if task is not None:
            if not task.done():
                task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception:  # noqa: BLE001
                pass


async def _stdio_rpc(
    command: str,
    args: Optional[list[str] | tuple[str, ...]],
    env: Optional[dict[str, str]],
    cwd: Optional[str],
    timeout: Optional[float],
    action,  # noqa: ANN001 - async callable(session) -> result
) -> Any:
    env_map = {str(k): str(v) for k, v in (env or {}).items()}
    session = _StdioSession(command, args, env_map, cwd, timeout)
    async with session:
        return await action(session)


async def fetch_tools_stdio(
    command: str,
    args: Optional[list[str] | tuple[str, ...]] = None,
    env: Optional[dict[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: Optional[float] = None,
) -> list[dict]:
    """启动 stdio MCP Server，完成真实握手后返回 tools/list 的原始工具定义。"""

    async def _run(session: _StdioSession) -> list[dict]:
        out: list[dict] = []
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()
        for _ in range(20):
            params = {"cursor": cursor} if cursor else {}
            result = await session.request("tools/list", params)
            tools = result.get("tools") if isinstance(result, dict) else None
            out.extend(t for t in (tools or []) if isinstance(t, dict) and t.get("name"))
            next_cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not next_cursor:
                return out
            cursor = str(next_cursor)
            if cursor in seen_cursors:
                raise GatewayError("外部 stdio MCP tools/list 分页游标重复", 502, "mcp_bad_response")
            seen_cursors.add(cursor)
        raise GatewayError("外部 stdio MCP tools/list 分页超过上限", 502, "mcp_bad_response")

    return await _stdio_rpc(command, args, env, cwd, timeout, _run)


async def call_stdio(
    command: str,
    args: Optional[list[str] | tuple[str, ...]] = None,
    env: Optional[dict[str, str]] = None,
    cwd: Optional[str] = None,
    name: str = "",
    arguments: Optional[dict] = None,
    timeout: Optional[float] = None,
) -> dict:
    """启动 stdio MCP Server，握手后调用 tools/call 并归一化结果。"""

    async def _run(session: _StdioSession) -> dict:
        result = await session.request("tools/call", {
            "name": name, "arguments": arguments or {},
        })
        return normalize_call_result(result)

    return await _stdio_rpc(command, args, env, cwd, timeout, _run)


# ----------------------------------------------------------------------
# Server 配置解码（env 解密；错误信息不携带密文/明文）
# ----------------------------------------------------------------------
def _server_transport(server: McpServer) -> str:
    raw = getattr(server, "transport", None) or "http"
    return str(raw).strip().lower() or "http"


def _load_server_args(server: McpServer) -> list[str]:
    raw = getattr(server, "args_json", "") or "[]"
    try:
        args = json.loads(raw)
    except Exception as exc:  # noqa: BLE001
        raise GatewayError(
            "stdio MCP 参数配置损坏，请重新保存该 Server", 500, "mcp_bad_config"
        ) from exc
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise GatewayError(
            "stdio MCP 参数配置损坏，请重新保存该 Server", 500, "mcp_bad_config"
        )
    return list(args)


def _load_server_env(server: McpServer) -> dict[str, str]:
    raw = getattr(server, "env_json", "") or ""
    if not raw:
        return {}
    try:
        plain = decrypt_token(raw)
        env = json.loads(plain)
    except Exception as exc:  # noqa: BLE001
        raise GatewayError(
            "stdio MCP 环境变量配置无法解密或解析，请重新保存该 Server",
            500, "mcp_bad_config",
        ) from exc
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env.items()
    ):
        raise GatewayError(
            "stdio MCP 环境变量配置格式不正确，请重新保存该 Server",
            500, "mcp_bad_config",
        )
    return dict(env)


def _stdio_server_config(server: McpServer) -> dict:
    command = str(getattr(server, "command", "") or "").strip()
    if not command:
        raise GatewayError("stdio MCP Server 缺少 command", 400, "bad_mcp_stdio_command")
    return {
        "command": command,
        "args": _load_server_args(server),
        "env": _load_server_env(server),
        "cwd": str(getattr(server, "cwd", "") or "").strip(),
    }


def _server_token(server: McpServer) -> str:
    try:
        return decrypt_token(server.auth_token or "")
    except Exception as exc:  # noqa: BLE001
        raise GatewayError(
            "外部 MCP 认证令牌无法解密，请重新保存该 Server", 500, "mcp_bad_config"
        ) from exc


def _risk_from_annotations(tool: dict) -> str:
    """按 MCP tool annotations 判定风险（fail-closed：未声明只读即高风险）。

    - 明确 destructiveHint=true -> high（优先级最高，即使同时声称只读）；
    - 明确 readOnlyHint=true（且非破坏性）-> low，默认无需确认；
    - 未声明 / readOnlyHint 非 true -> high，需人工确认。
    """
    annotations = tool.get("annotations")
    if not isinstance(annotations, dict):
        return "high"
    if annotations.get("destructiveHint") is True:
        return "high"
    if annotations.get("readOnlyHint") is True:
        return "low"
    return "high"


@dataclass
class _ToolPlan:
    local_name: str
    remote_name: str
    description: str
    schema_json: str
    def_hash: str
    risk: str
    existing: Optional[ToolRegistry] = None


def _mark_routes_changed(db: Session) -> None:
    """路由表变更后写入共享库版本号，通知其它 worker 在下次调用前刷新。"""
    global _ROUTES_VERSION, _ROUTES_SYNC_AT
    import uuid as _uuid

    version = _uuid.uuid4().hex
    row = db.get(SystemSetting, _ROUTES_VERSION_KEY)
    if row is None:
        db.add(SystemSetting(key=_ROUTES_VERSION_KEY, value=version))
    else:
        row.value = version
    db.commit()
    _ROUTES_VERSION = version
    _ROUTES_SYNC_AT = time.monotonic()


def refresh_routes_if_stale(
    db: Optional[Session] = None, force: bool = False, min_interval: float = 1.0
) -> bool:
    """多副本路由表同步：共享库版本号变化时重新 load_routes（默认 1s 节流）。"""
    global _ROUTES_SYNC_AT
    now = time.monotonic()
    if not force and now - _ROUTES_SYNC_AT < min_interval:
        return False
    owned = db is None
    if owned:
        from gateway.database import SessionLocal

        db = SessionLocal()
    try:
        row = db.get(SystemSetting, _ROUTES_VERSION_KEY)
        remote_version = str(row.value) if row is not None else ""
        if not force and remote_version == _ROUTES_VERSION:
            _ROUTES_SYNC_AT = now
            return False
        load_routes(db)
        _ROUTES_SYNC_AT = now
        return True
    except Exception:  # noqa: BLE001 - 同步失败保留本进程旧路由，不阻断主调用
        _ROUTES_SYNC_AT = now
        return False
    finally:
        if owned:
            db.close()


def _replace_routes(server_id: str, routes: dict[str, McpRoute]) -> None:
    _drop_routes(server_id)
    _ROUTES.update(routes)


def _drop_routes(server_id: str) -> None:
    for key in [k for k, v in _ROUTES.items() if v.server_id == server_id]:
        _ROUTES.pop(key, None)


async def sync_server(db: Session, server: McpServer) -> dict:
    """拉取 tools/list，注册为本地工具（前缀命名），并刷新路由表。

    安全语义（HTTP / stdio 一致）：
    - 先完整拉取并校验，再改动数据库；任一已存在工具的描述/schema/名称与
      已有 def_hash（或旧数据的已存定义）不一致时，整个同步 fail-closed 拒绝，
      已有工具、策略与路由保持不变；
    - 未变化的工具沿用原 ToolRegistry 行与 ToolPolicy（保留自定义规则），
      并刷新风险等级；远端已移除的工具会清理；
    - 高风险工具（非 read-only）写入 require_confirmation=True，且至少允许
      默认 query，确保 MCP 客户端不传 action 时也进入人工确认；
    - 已登记为 high 的工具不会因 annotations 变化被自动降级（fail-closed）。
    """
    transport = _server_transport(server)
    prefix = (server.prefix or "").strip()
    token = ""
    stdio_cfg: Optional[dict] = None

    if transport == "stdio":
        stdio_cfg = _stdio_server_config(server)
        tools = await fetch_tools_stdio(
            stdio_cfg["command"],
            args=stdio_cfg["args"],
            env=stdio_cfg["env"],
            cwd=stdio_cfg["cwd"],
        )
    elif transport == "http":
        if not server.url or not str(server.url).startswith(("http://", "https://")):
            raise GatewayError("url 必须以 http:// 或 https:// 开头", 400, "bad_url")
        token = _server_token(server)
        tools = await fetch_tools(server.url, token)
    else:
        raise GatewayError(f"不支持的 MCP transport：{transport}", 400, "bad_transport")

    server_key = f"mcp:{server.id}"
    all_rows = db.query(ToolRegistry).all()
    by_name = {row.name: row for row in all_rows}
    server_rows = {row.name: row for row in all_rows if row.server == server_key}

    remote_tools: list[dict] = []
    seen_remote: set[str] = set()
    for tool in tools:
        remote_name = str(tool.get("name") or "")
        if not remote_name or remote_name in seen_remote:
            continue
        seen_remote.add(remote_name)
        remote_tools.append(tool)

    # 空列表保护：远端异常/偶发空结果不能把该服务器下全部工具与策略清空
    if not remote_tools and server_rows:
        raise GatewayError(
            "外部 MCP 返回空工具列表；为保护既有工具与策略，拒绝清空，请确认远端状态后重试",
            409, "mcp_empty_tool_list",
        )

    row_by_remote = {
        row.remote_name: row for row in server_rows.values() if row.remote_name
    }
    plans: list[_ToolPlan] = []
    reserved: set[str] = set()
    for tool in remote_tools:
        remote_name = str(tool["name"])
        base = f"{prefix}{remote_name}" if prefix else remote_name
        fallback = f"{server.id[:6]}_{base}"
        existing = (
            row_by_remote.get(remote_name)
            or server_rows.get(base)
            or server_rows.get(fallback)
        )
        if existing is not None:
            local_name = existing.name
        else:
            local_name = base
            if local_name in by_name or local_name in reserved:
                local_name = fallback
                suffix = 2
                while local_name in by_name or local_name in reserved:
                    local_name = f"{server.id[:6]}_{suffix}_{base}"
                    suffix += 1
            reserved.add(local_name)

        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            schema = {"type": "object", "properties": {}}
        description = str(tool.get("description") or "")
        new_hash = compute_def_hash(local_name, description, schema)
        computed_risk = _risk_from_annotations(tool)

        if existing is not None:
            if existing.def_hash:
                if existing.def_hash != new_hash:
                    raise GatewayError(
                        "外部 MCP 工具定义已变更（描述/schema/def_hash 指纹不一致），"
                        "拒绝同步（已保留原工具与策略）："
                        f"{local_name[:80]}",
                        409, "mcp_tool_def_changed",
                    )
            else:
                # 旧数据没有 def_hash：以数据库中已登记的定义为基线做比对
                baseline = compute_def_hash(
                    existing.name,
                    existing.description or "",
                    existing.input_schema or "{}",
                )
                if baseline != new_hash:
                    raise GatewayError(
                        "外部 MCP 工具定义已变更（描述/schema/def_hash 指纹不一致），"
                        "拒绝同步（已保留原工具与策略）："
                        f"{local_name[:80]}",
                        409, "mcp_tool_def_changed",
                    )
            risk = "high" if (existing.risk_level or "").lower() == "high" else computed_risk
        else:
            risk = computed_risk

        plans.append(_ToolPlan(
            local_name=local_name,
            remote_name=remote_name,
            description=description,
            schema_json=json.dumps(schema, ensure_ascii=False),
            def_hash=new_hash,
            risk=risk,
            existing=existing,
        ))

    # 名称指纹：若某工具只是改了名字、描述/schema 原样不动，按“已移除 + 新增”看
    # 会绕过 def_hash；这里对比与名称无关的 body 指纹并拒绝，保留原工具与策略。
    matched_ids = {p.existing.id for p in plans if p.existing is not None}
    removed_rows = [row for row in server_rows.values() if row.id not in matched_ids]
    new_plans = [p for p in plans if p.existing is None]
    if removed_rows and new_plans:
        removed_bodies = {
            compute_def_hash("", row.description or "", row.input_schema or "{}"): row.name
            for row in removed_rows
        }
        for p in new_plans:
            body = compute_def_hash("", p.description, p.schema_json)
            if body in removed_bodies:
                raise GatewayError(
                    "外部 MCP 工具名称已变更（描述/schema 与已移除工具相同），"
                    "拒绝同步（已保留原工具与策略）："
                    f"{removed_bodies[body][:60]} -> {p.local_name[:60]}",
                    409, "mcp_tool_def_changed",
                )

    if transport == "stdio":
        assert stdio_cfg is not None
        new_routes = {
            p.local_name: McpRoute(
                transport="stdio",
                server_id=server.id,
                remote_name=p.remote_name,
                command=stdio_cfg["command"],
                args=tuple(stdio_cfg["args"]),
                env=tuple(sorted(stdio_cfg["env"].items())),
                cwd=stdio_cfg["cwd"],
            )
            for p in plans
        }
    else:
        new_routes = {
            p.local_name: McpRoute(
                transport="http",
                server_id=server.id,
                remote_name=p.remote_name,
                url=server.url,
                token=token,
            )
            for p in plans
        }

    kept_names = {p.local_name for p in plans}
    removed = [name for name in server_rows if name not in kept_names]

    try:
        for name in removed:
            row = server_rows[name]
            db.query(ToolPolicy).filter(ToolPolicy.tool_id == row.id).delete()
            db.delete(row)

        for p in plans:
            if p.existing is None:
                row = ToolRegistry(
                    id=uuid.uuid4().hex,
                    name=p.local_name,
                    server=server_key,
                    description=p.description,
                    input_schema=p.schema_json,
                    risk_level=p.risk,
                    default_action="query",
                    remote_name=p.remote_name,
                    def_hash=p.def_hash,
                )
                db.add(row)
                db.flush()
                if p.risk == "high":
                    db.add(ToolPolicy(
                        tool_id=row.id, tenant_id=None,
                        allowed_actions=HIGH_RISK_MCP_ACTIONS,
                        rate_limit=60, require_confirmation=True,
                    ))
                else:
                    db.add(ToolPolicy(
                        tool_id=row.id, tenant_id=None,
                        allowed_actions=LOW_RISK_MCP_ACTIONS,
                        rate_limit=60,
                    ))
            else:
                row = p.existing
                row.description = p.description
                row.input_schema = p.schema_json
                row.risk_level = p.risk
                row.default_action = "query"
                row.remote_name = p.remote_name
                row.def_hash = p.def_hash
                if p.risk == "high":
                    # 高风险工具：所有生效策略（含租户专属）都必须人工确认，
                    # 且至少允许默认 action=query，避免“默认动作被拒”绕过审批界面。
                    policies = (
                        db.query(ToolPolicy).filter(ToolPolicy.tool_id == row.id).all()
                    )
                    if not policies:
                        db.add(ToolPolicy(
                            tool_id=row.id, tenant_id=None,
                            allowed_actions=HIGH_RISK_MCP_ACTIONS,
                            rate_limit=60, require_confirmation=True,
                        ))
                    for policy in policies:
                        policy.require_confirmation = True
                        actions = [
                            a.strip() for a in (policy.allowed_actions or "").split(",")
                            if a.strip()
                        ]
                        if "query" not in actions:
                            policy.allowed_actions = ",".join(["query", *actions])

        server.tools_json = json.dumps(remote_tools, ensure_ascii=False)
        server.last_sync_at = utcnow()
        db.commit()
    except Exception:
        db.rollback()
        raise

    _replace_routes(server.id, new_routes)
    try:
        _mark_routes_changed(db)
    except Exception:  # noqa: BLE001 - 版本广播失败不掩盖同步结果，下次同步会再次写入
        db.rollback()
    registered = [p.local_name for p in plans]
    return {"server": server.name, "tools": registered, "count": len(registered)}


def load_routes(db: Session) -> int:
    """启动时从库恢复外部工具路由（避免每次重启都重新 sync）。

    HTTP 路由恢复 url + 解密后的 token；stdio 路由恢复 command/args/解密后的 env/cwd。
    """
    global _ROUTES_VERSION
    _ROUTES.clear()
    count = 0

    for server in db.query(McpServer).filter(McpServer.enabled.is_(True)).all():
        transport = _server_transport(server)
        if transport not in ("http", "stdio"):
            continue
        try:
            tools = json.loads(server.tools_json or "[]")
        except Exception:  # noqa: BLE001
            tools = []
        if not isinstance(tools, list):
            tools = []
        prefix = (server.prefix or "").strip()
        server_key = f"mcp:{server.id}"
        rows = db.query(ToolRegistry).filter(ToolRegistry.server == server_key).all()
        rows_by_name = {row.name: row for row in rows}

        try:
            if transport == "stdio":
                cfg = _stdio_server_config(server)
                token = ""
            else:
                cfg = {}
                try:
                    token = decrypt_token(server.auth_token or "")
                except Exception:  # noqa: BLE001 - 与旧行为一致：token 解密失败仍恢复路由
                    token = ""
        except GatewayError:
            # 配置损坏（如 env 无法解密）：不恢复该 Server 路由，fail-closed
            continue

        rows_by_remote = {
            row.remote_name: row for row in rows if row.remote_name
        }
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            remote_name = str(tool.get("name") or "")
            if not remote_name:
                continue
            base = f"{prefix}{remote_name}" if prefix else remote_name
            row = rows_by_remote.get(remote_name)
            if row is None:
                row = rows_by_name.get(base) or rows_by_name.get(f"{server.id[:6]}_{base}")
            if row is None:
                # 兼容旧数据（无 remote_name）：匹配冲突回退命名 {sid6}_{n}_{base}
                sid6 = server.id[:6]
                candidates = [
                    r for r in rows
                    if r.name.startswith(f"{sid6}_") and r.name.endswith(f"_{base}")
                ]
                if len(candidates) == 1:
                    row = candidates[0]
            local_name = row.name if row is not None else base
            # 绝不覆盖已属于其他 MCP Server 的本地工具名（避免调用 A 实际路由到 B）
            existing_route = _ROUTES.get(local_name)
            if existing_route is not None and existing_route.server_id != server.id:
                logger.error(
                    "[mcp] 跳过冲突的本地路由名 %s（已属于 server %s，当前 server %s）",
                    local_name, existing_route.server_id, server.id,
                )
                continue
            if transport == "stdio":
                _ROUTES[local_name] = McpRoute(
                    transport="stdio",
                    server_id=server.id,
                    remote_name=remote_name,
                    command=cfg["command"],
                    args=tuple(cfg["args"]),
                    env=tuple(sorted(cfg["env"].items())),
                    cwd=cfg["cwd"],
                )
            else:
                _ROUTES[local_name] = McpRoute(
                    transport="http",
                    server_id=server.id,
                    remote_name=remote_name,
                    url=server.url,
                    token=token,
                )
            count += 1
    try:
        _vrow = db.get(SystemSetting, _ROUTES_VERSION_KEY)
        _ROUTES_VERSION = str(_vrow.value) if _vrow is not None else ""
    except Exception:  # noqa: BLE001
        _ROUTES_VERSION = ""
    return count
