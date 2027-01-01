"""Streamable HTTP MCP 会话、SSE 响应与旧版 JSON-only 兼容回归。"""
from __future__ import annotations

import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from gateway import __version__
from gateway.errors import GatewayError
from gateway.mcp import client as mcp_client

SESSION_ID = "sess-http-mcp-test"


class _State:
    def __init__(self) -> None:
        self.mode = "json"  # json / sse / legacy / bad-version
        self.calls: list[dict] = []
        self.initialize_params: dict = {}
        self.initialized_seen = False
        self.tools_headers: dict = {}
        self.call_headers: dict = {}


@pytest.fixture()
def http_mcp_server():
    state = _State()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _json(self, payload: dict, extra: dict | None = None, status: int = 200):
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json", extra)

        def _sse(self, events: list[dict]):
            text = "".join(
                "event: message\ndata: " + json.dumps(ev) + "\n\n" for ev in events
            )
            self._send(200, text.encode("utf-8"), "text/event-stream")

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            method = payload.get("method")
            rid = payload.get("id")
            session = self.headers.get("Mcp-Session-Id") or ""
            state.calls.append({"method": method, "session": session})

            if method == "initialize":
                state.initialize_params = payload.get("params") or {}
                if state.mode == "http-error":
                    self._json({"error": "boom"}, status=500)
                    return
                if state.mode == "sse-bad":
                    self._send(200, b": comment\ndata: not-json\n\n", "text/event-stream")
                    return
                if state.mode == "legacy-error":
                    self._json({
                        "jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32601, "message": "method not found"},
                    })
                    return
                if state.mode == "legacy":
                    # 旧版服务：不识别 initialize，返回空 result
                    self._json({"jsonrpc": "2.0", "id": rid, "result": {}})
                    return
                if state.mode == "bad-version":
                    self._json({
                        "jsonrpc": "2.0", "id": rid,
                        "result": {"protocolVersion": "1999-01-01", "capabilities": {}},
                    }, {"Mcp-Session-Id": SESSION_ID})
                    return
                self._json({
                    "jsonrpc": "2.0", "id": rid,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "session-test", "version": "1.0"},
                    },
                }, {"Mcp-Session-Id": SESSION_ID})
                return

            if method == "notifications/initialized":
                assert session == SESSION_ID, session
                state.initialized_seen = True
                if state.mode == "notification-error":
                    self._json({
                        "jsonrpc": "2.0", "id": None,
                        "error": {"code": -32601, "message": "not supported"},
                    })
                    return
                self._send(202, b"", "application/json")
                return

            if method == "tools/list":
                state.tools_headers = dict(self.headers)
                if state.mode == "http-error":
                    self._json({"error": "boom"}, status=500)
                    return
                if state.mode == "sse-bad":
                    self._send(200, b": comment\ndata: not-json\n\n", "text/event-stream")
                    return
                if state.mode in ("json", "sse") and session != SESSION_ID:
                    self._json({
                        "jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32000, "message": "missing session"},
                    })
                    return
                result = {"tools": [{
                    "name": "session_echo",
                    "description": "Echo with session and SSE",
                    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
                    "annotations": {"readOnlyHint": True},
                }]}
                if state.mode == "sse":
                    self._sse([
                        {"jsonrpc": "2.0", "method": "notifications/progress",
                         "params": {"progressToken": "p1", "progress": 1, "total": 2}},
                        {"jsonrpc": "2.0", "id": rid, "result": result},
                    ])
                else:
                    self._json({"jsonrpc": "2.0", "id": rid, "result": result})
                return

            if method == "tools/call":
                state.call_headers = dict(self.headers)
                if state.mode == "sse-error":
                    self._sse([
                        {"jsonrpc": "2.0", "id": rid,
                         "error": {"code": -32000, "message": "boom test-token"}},
                    ])
                    return
                if state.mode in ("json", "sse") and session != SESSION_ID:
                    self._json({
                        "jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32000, "message": "missing session"},
                    })
                    return
                args = ((payload.get("params") or {}).get("arguments") or {})
                result = {
                    "structuredContent": {"echo": args.get("text", ""), "session": session},
                    "isError": False,
                }
                if state.mode == "sse":
                    self._sse([
                        {"jsonrpc": "2.0", "method": "notifications/message",
                         "params": {"level": "info", "data": "working"}},
                        {"jsonrpc": "2.0", "id": rid, "result": result},
                    ])
                else:
                    self._json({"jsonrpc": "2.0", "id": rid, "result": result})
                return

            self._json({
                "jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "method not found"},
            })

        def log_message(self, fmt, *args):  # noqa: A003
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, f"http://127.0.0.1:{server.server_address[1]}/mcp"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_mcp_initialize_session_headers_and_client_version(http_mcp_server):
    state, url = http_mcp_server
    tools = asyncio.run(mcp_client.fetch_tools(url, "test-token"))
    assert [t["name"] for t in tools] == ["session_echo"]
    assert state.initialized_seen is True
    assert state.initialize_params.get("protocolVersion") == mcp_client.PROTOCOL_VERSION
    assert state.initialize_params.get("clientInfo", {}).get("version") == __version__
    assert state.tools_headers.get("Mcp-Session-Id") == SESSION_ID
    assert state.tools_headers.get("Authorization") == "Bearer test-token"
    assert state.tools_headers.get("Accept") == "application/json, text/event-stream"
    # 会话流程：initialize → notifications/initialized → tools/list
    assert [c["method"] for c in state.calls] == [
        "initialize", "notifications/initialized", "tools/list",
    ]


def test_http_mcp_json_and_sse_tool_call_with_session(http_mcp_server):
    state, url = http_mcp_server
    result = asyncio.run(
        mcp_client.call_remote(url, "test-token", "session_echo", {"text": "hello"})
    )
    assert result == {"echo": "hello", "session": SESSION_ID}
    assert state.call_headers.get("Mcp-Session-Id") == SESSION_ID
    assert state.initialized_seen is True

    state.mode = "sse"
    result2 = asyncio.run(
        mcp_client.call_remote(url, "test-token", "session_echo", {"text": "sse"})
    )
    assert result2 == {"echo": "sse", "session": SESSION_ID}
    assert state.initialized_seen is True


def test_http_mcp_sse_tools_list_skips_notifications(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "sse"
    tools = asyncio.run(mcp_client.fetch_tools(url))
    assert [t["name"] for t in tools] == ["session_echo"]
    assert state.tools_headers.get("Mcp-Session-Id") == SESSION_ID


def test_http_mcp_legacy_json_only_server_still_works(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "legacy"
    tools = asyncio.run(mcp_client.fetch_tools(url))
    assert [t["name"] for t in tools] == ["session_echo"]
    assert state.initialized_seen is False
    # 旧版服务只收到 initialize 尝试 + 直接 tools/list
    assert [c["method"] for c in state.calls] == ["initialize", "tools/list"]


def test_http_mcp_rejects_unsupported_protocol_version(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "bad-version"
    with pytest.raises(GatewayError) as exc:
        asyncio.run(mcp_client.fetch_tools(url))
    assert exc.value.error_code == "mcp_protocol_mismatch"
    assert exc.value.status_code == 502


def test_http_mcp_initialize_method_error_falls_back_legacy(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "legacy-error"
    tools = asyncio.run(mcp_client.fetch_tools(url))
    assert [t["name"] for t in tools] == ["session_echo"]
    assert state.initialized_seen is False
    assert [c["method"] for c in state.calls] == ["initialize", "tools/list"]


def test_http_mcp_http_error_is_reported_without_leaking_target(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "http-error"
    with pytest.raises(GatewayError) as exc:
        asyncio.run(mcp_client.fetch_tools(url))
    assert exc.value.error_code == "mcp_upstream_error"
    assert "HTTP 500" in str(exc.value)
    assert url not in str(exc.value)


def test_http_mcp_sse_bad_response_rejected(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "sse-bad"
    with pytest.raises(GatewayError) as exc:
        asyncio.run(mcp_client.fetch_tools(url))
    assert exc.value.error_code == "mcp_bad_response"


def test_http_mcp_sse_error_redacts_token(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "sse-error"
    with pytest.raises(GatewayError) as exc:
        asyncio.run(mcp_client.call_remote(url, "test-token", "session_echo", {"text": "x"}))
    assert exc.value.error_code == "mcp_upstream_error"
    assert "boom" in str(exc.value)
    assert "test-token" not in str(exc.value)


def test_http_mcp_notification_error_is_tolerated(http_mcp_server):
    state, url = http_mcp_server
    state.mode = "notification-error"
    tools = asyncio.run(mcp_client.fetch_tools(url))
    assert [t["name"] for t in tools] == ["session_echo"]
    assert state.initialized_seen is True


def test_http_mcp_helpers_cover_edge_cases():
    assert mcp_client._sse_data_payloads(
        ": ping\ndata: a\ndata: b\n\ndata: [DONE]\n"
    ) == ["a\nb", "[DONE]"]
    # 极简旧服务：响应省略 id 时接受唯一结果对象
    assert mcp_client._select_rpc_response({"result": {"x": 1}}, 5, "") == {"x": 1}
    with pytest.raises(GatewayError) as exc:
        mcp_client._select_rpc_response([{"id": 1, "error": "boom"}], 1, "tok")
    assert exc.value.error_code == "mcp_upstream_error"
    assert "boom" in str(exc.value)

    session = mcp_client._HttpMcpSession("http://example.invalid/mcp")
    with pytest.raises(GatewayError) as exc2:
        asyncio.run(session.request("tools/list"))
    assert exc2.value.error_code == "mcp_upstream_unreachable"
