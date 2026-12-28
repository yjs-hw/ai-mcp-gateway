"""L0 离线回归：gateway.mcp_bridge 的 stdio JSON-RPC -> HTTP 转发。

使用 127.0.0.1 上由测试临时启动的真实 HTTP 服务（端口由内核分配）验证转发、
SSE 解包、通知、非 JSON/空响应、鉴权头与连接失败；不访问外网，不使用真实 Key。
"""
import io
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from gateway import mcp_bridge


@pytest.fixture(autouse=True)
def _bridge_env(monkeypatch):
    """清空桥接配置与代理环境变量，保证请求只发往测试进程内的回环地址。"""
    for name in (
        "GW_MCP_URL",
        "GW_MCP_API_KEY",
        "GW_MCP_TIMEOUT",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


def _make_handler(requests, lock):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002 - 覆盖基类签名
            return

        def _send(self, status, body=b"", content_type="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            try:
                message = json.loads(raw.decode("utf-8"))
            except ValueError:
                message = None
            with lock:
                requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "raw": raw,
                        "json": message,
                    }
                )
            method = message.get("method") if isinstance(message, dict) else None
            msg_id = message.get("id") if isinstance(message, dict) else None

            if method in ("notify", "notify200", "empty"):
                self._send(202 if method == "notify" else 200)
            elif method == "nonjson":
                self._send(200, b"<html>gateway unavailable</html>", "text/html")
            elif method == "unauth":
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32001, "message": "invalid api key"},
                    }
                ).encode("utf-8")
                self._send(401, body)
            elif method == "sse":
                first = json.dumps(
                    {"jsonrpc": "2.0", "id": msg_id, "result": {"step": 1}}
                )
                second = json.dumps(
                    {"jsonrpc": "2.0", "id": msg_id, "result": {"step": 2}}
                )
                body = (
                    "event: message\n"
                    f"data: {first}\n"
                    "\n"
                    ": keep-alive comment\n"
                    "data: definitely-not-json\n"
                    "\n"
                    f"data:{second}\n"
                    "\n"
                ).encode("utf-8")
                self._send(200, body, "text/event-stream")
            elif method == "sse-empty":
                self._send(200, b": ping\n\n", "text/event-stream")
            else:
                result = {
                    "serverInfo": {"name": "coverage-bridge"},
                    "tools": [{"name": "echo"}],
                }
                body = json.dumps(
                    {"jsonrpc": "2.0", "id": msg_id, "result": result}
                ).encode("utf-8")
                self._send(200, body)

    return Handler


@pytest.fixture
def bridge_server():
    requests = []
    lock = threading.Lock()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(requests, lock))
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{httpd.server_address[1]}/mcp",
            requests=requests,
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _jsonl(*messages):
    return "".join(json.dumps(message) + "\n" for message in messages)


def _run(monkeypatch, capsys, argv, stdin_text):
    monkeypatch.setattr(sys, "argv", ["mcp_bridge", *argv])
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))
    rc = mcp_bridge.main()
    captured = capsys.readouterr()
    output = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
    return rc, output, captured.err


@pytest.fixture
def abort_server():
    """接受 TCP 连接后立即关闭，模拟真实传输失败（比连接被拒在 Windows 上快得多）。"""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.settimeout(0.2)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = listener.getsockname()[1]
    closed = threading.Event()

    def _accept_and_close():
        while not closed.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.close()

    thread = threading.Thread(target=_accept_and_close, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        closed.set()
        listener.close()
        thread.join(timeout=5)


def test_forwards_jsonrpc_with_bearer_auth_and_protocol_headers(
    bridge_server, monkeypatch, capsys
):
    initialize = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"},
    }
    tools_list = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    stdin_text = (
        "\n"
        + _jsonl(initialize)
        + "   \n"
        + _jsonl(tools_list)
    )

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-bridge-test", "--timeout", "5"],
        stdin_text,
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [1, 2]
    assert output[0]["jsonrpc"] == "2.0"
    assert output[0]["result"]["serverInfo"]["name"] == "coverage-bridge"
    assert output[1]["result"]["tools"] == [{"name": "echo"}]

    assert len(bridge_server.requests) == 2
    for request, expected in zip(
        bridge_server.requests, (initialize, tools_list), strict=True
    ):
        assert request["path"] == "/mcp"
        assert request["json"] == expected
        assert request["headers"]["authorization"] == "Bearer sk-bridge-test"
        assert "application/json" in request["headers"]["content-type"]
        accept = request["headers"]["accept"]
        assert "application/json" in accept
        assert "text/event-stream" in accept


def test_reads_url_key_and_timeout_from_environment(bridge_server, monkeypatch, capsys):
    monkeypatch.setenv("GW_MCP_URL", bridge_server.url + "/env")
    monkeypatch.setenv("GW_MCP_API_KEY", "sk-from-env")
    monkeypatch.setenv("GW_MCP_TIMEOUT", "7.5")

    rc, output, err = _run(
        monkeypatch,
        capsys,
        [],
        _jsonl({"jsonrpc": "2.0", "id": 5, "method": "initialize"}),
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [5]
    request = bridge_server.requests[0]
    assert request["path"] == "/mcp/env"
    assert request["headers"]["authorization"] == "Bearer sk-from-env"


def test_unwraps_multiple_sse_data_payloads_and_skips_bad_events(
    bridge_server, monkeypatch, capsys
):
    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-test"],
        _jsonl({"jsonrpc": "2.0", "id": 11, "method": "sse"}),
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [11, 11]
    assert [m["result"]["step"] for m in output] == [1, 2]
    assert len(bridge_server.requests) == 1


def test_skips_notifications_and_reports_empty_sse_payloads(
    bridge_server, monkeypatch, capsys
):
    stdin_text = _jsonl(
        {"jsonrpc": "2.0", "method": "notify"},
        {"jsonrpc": "2.0", "method": "notify200"},
        {"jsonrpc": "2.0", "id": 22, "method": "sse-empty"},
    )

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-test"],
        stdin_text,
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [22]
    assert [m["error"]["code"] for m in output] == [-32603]
    assert output[0]["error"]["message"] == "网关返回空响应（HTTP 200）"
    assert len(bridge_server.requests) == 3


def test_reports_non_json_body_and_forwards_gateway_auth_error(
    bridge_server, monkeypatch, capsys
):
    stdin_text = _jsonl(
        {"jsonrpc": "2.0", "id": 31, "method": "nonjson"},
        {"jsonrpc": "2.0", "id": 32, "method": "unauth"},
    )

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-invalid"],
        stdin_text,
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [31, 32]
    assert output[0]["error"]["code"] == -32603
    message = output[0]["error"]["message"]
    assert "非 JSON" in message
    assert "HTTP 200" in message
    assert "<html>gateway unavailable</html>" in message

    # 网关返回的 JSON-RPC 鉴权错误由桥原样透传，不再二次包装
    assert output[1] == {
        "jsonrpc": "2.0",
        "id": 32,
        "error": {"code": -32001, "message": "invalid api key"},
    }


def test_parse_error_is_local_and_does_not_hit_server(
    bridge_server, monkeypatch, capsys
):
    stdin_text = "this is not json\n" + _jsonl(
        {"jsonrpc": "2.0", "id": 41, "method": "initialize"}
    )

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-test"],
        stdin_text,
    )

    assert rc == 0
    assert err == ""
    assert output[0]["id"] is None
    assert output[0]["error"]["code"] == -32700
    assert output[0]["error"]["message"].startswith("Parse error:")
    assert output[1]["id"] == 41
    assert output[1]["result"]["serverInfo"]["name"] == "coverage-bridge"
    assert len(bridge_server.requests) == 1
    assert bridge_server.requests[0]["json"]["id"] == 41


def test_transport_failure_returns_jsonrpc_errors_and_continues(
    abort_server, monkeypatch, capsys
):
    stdin_text = _jsonl(
        {"jsonrpc": "2.0", "id": 7, "method": "initialize"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/list"},
    )

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", abort_server, "--key", "sk-test", "--timeout", "3"],
        stdin_text,
    )

    assert rc == 0
    assert [m["id"] for m in output] == [7, 8]
    assert all(m["error"]["code"] == -32000 for m in output)
    assert all(
        m["error"]["message"].startswith("无法连接网关 MCP：") for m in output
    )
    assert err.count("连接失败") == 3


def test_keyboard_interrupt_returns_zero(monkeypatch, capsys):
    class _InterruptingStdin:
        def __iter__(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(
        sys,
        "argv",
        ["mcp_bridge", "--url", "http://127.0.0.1:9/mcp", "--key", "sk-test", "--timeout", "1"],
    )
    monkeypatch.setattr(sys, "stdin", _InterruptingStdin())

    assert mcp_bridge.main() == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_broken_pipe_while_emitting_returns_zero(bridge_server, monkeypatch, capsys):
    def _raise_broken_pipe(*args, **kwargs):
        raise BrokenPipeError

    monkeypatch.setattr(mcp_bridge, "_emit", _raise_broken_pipe)

    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-test"],
        _jsonl({"jsonrpc": "2.0", "id": 51, "method": "initialize"}),
    )

    assert rc == 0
    assert output == []
    assert err == ""
    assert len(bridge_server.requests) == 1


def test_warns_when_api_key_is_missing_without_sending_requests(monkeypatch, capsys):
    rc, output, err = _run(monkeypatch, capsys, [], "")

    assert rc == 0
    assert output == []
    assert "未设置 GW_MCP_API_KEY" in err


def test_empty_200_with_request_id_returns_jsonrpc_error(
    bridge_server, monkeypatch, capsys
):
    """带 id 的请求收到空 body 时不能静默丢弃，否则客户端会一直等到超时。"""
    rc, output, err = _run(
        monkeypatch,
        capsys,
        ["--url", bridge_server.url, "--key", "sk-test"],
        _jsonl({"jsonrpc": "2.0", "id": 21, "method": "empty"}),
    )

    assert rc == 0
    assert err == ""
    assert [m["id"] for m in output] == [21]
    assert output[0]["error"]["code"] == -32603
    assert output[0]["error"]["message"] == "网关返回空响应（HTTP 200）"
