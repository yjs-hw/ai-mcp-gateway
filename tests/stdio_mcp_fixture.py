"""本地真实 stdio MCP Server 夹具（仅测试用，不属于产品代码）。

用法：python stdio_mcp_fixture.py [--config tools.json] [--marker VALUE]

协议：stdin/stdout 逐行 JSON-RPC 2.0（MCP stdio transport）。
- 真正启动子进程，真正读写管道，不使用网络，也不依赖 npx/uvx；
- --config 可覆盖工具描述（用于“改一个字符后重连被拒绝”的指纹测试）、
  删除工具（验证远端移除清理）或强制返回不支持的协议版本；
- 工具工具名、annotations 与官方 MCP Server 语义一致：
  readOnlyHint=true 表示只读，未声明/ destructiveHint=true 表示可能写。
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time

PROTOCOL_VERSION = "2025-06-18"

DEFAULT_TOOLS = [
    {
        "name": "read_note",
        "description": "Read a note from the fixture workspace (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "write_note",
        "description": "Write a note to the fixture workspace (modifies files).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["name", "content"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
    },
    {
        "name": "context",
        "description": "Report fixture cwd, env marker and argv (read-only).",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "echo",
        "description": "Echo the call arguments as structured content (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "nested": {"type": "object"},
            },
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        # 故意不写 annotations：网关必须 fail-closed 判为高风险
        "name": "unannotated",
        "description": "Tool without annotations; gateway must treat it as high risk.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "slow",
        "description": "Sleep for the requested number of seconds (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {"seconds": {"type": "number"}},
            "required": ["seconds"],
        },
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "crash",
        "description": "Write a secret to stderr then exit abnormally (read-only).",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "stderr_flood",
        "description": "Write lots of stderr noise before replying (read-only).",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "text_reply",
        "description": "Return a plain-text content block (read-only).",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
    {
        "name": "error_with_secret",
        "description": "Return a JSON-RPC error containing the fixture env secret.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    },
]


def _load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {}


def _build_tools(config: dict) -> list[dict]:
    if isinstance(config.get("tools"), list):
        return [t for t in config["tools"] if isinstance(t, dict) and t.get("name")]
    tools = copy.deepcopy(DEFAULT_TOOLS)
    descriptions = config.get("descriptions")
    if isinstance(descriptions, dict):
        for tool in tools:
            if tool.get("name") in descriptions:
                tool["description"] = str(descriptions[tool["name"]])
    removed = set(str(x) for x in (config.get("remove_tools") or []))
    return [t for t in tools if t.get("name") not in removed]


def _write(message: dict) -> None:
    sys.stdout.buffer.write(
        (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
    )
    sys.stdout.buffer.flush()


def _error(req_id, code: int, message: str) -> None:
    _write({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def _ok(req_id, result: dict) -> None:
    _write({"jsonrpc": "2.0", "id": req_id, "result": result})


def _content_result(payload: dict) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": False,
    }


def _notes_dir() -> str:
    path = os.path.join(os.getcwd(), "notes")
    os.makedirs(path, exist_ok=True)
    return path


def _handle_tool(name: str, arguments: dict) -> dict:
    if name == "read_note":
        note_name = str(arguments.get("name") or "")
        path = os.path.join(_notes_dir(), note_name + ".txt")
        if not os.path.isfile(path):
            return {
                "content": [{"type": "text", "text": f"note not found: {note_name}"}],
                "isError": True,
            }
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        return _content_result({"note": text, "name": note_name})

    if name == "write_note":
        note_name = str(arguments.get("name") or "")
        content = str(arguments.get("content") or "")
        path = os.path.join(_notes_dir(), note_name + ".txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        payload = {"written": "notes/" + note_name + ".txt", "chars": len(content)}
        # 故意只返回 content[0].text（无 structuredContent），验证文本归一化
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": False,
        }

    if name == "context":
        return _content_result({
            "cwd": os.getcwd(),
            "marker": os.environ.get("STDIO_FIXTURE_MARKER", ""),
            "inherited": os.environ.get("STDIO_INHERITED_MARKER", ""),
            "argv": sys.argv[1:],
            "arg_marker": ARGS.marker or "",
        })

    if name == "echo":
        return _content_result({"echo": arguments, "name": "echo"})

    if name == "unannotated":
        return _content_result({"ok": True, "tool": name})

    if name == "slow":
        seconds = float(arguments.get("seconds") or 5)
        time.sleep(seconds)
        return _content_result({"slept": seconds})

    if name == "crash":
        secret = os.environ.get("STDIO_FIXTURE_SECRET", "")
        sys.stderr.write("fixture crash: secret=" + secret + "\n")
        sys.stderr.flush()
        os._exit(3)

    if name == "stderr_flood":
        secret = os.environ.get("STDIO_FIXTURE_SECRET", "")
        block = ("stderr noise " + secret + "\n").encode("utf-8")
        for _ in range(4096):
            sys.stderr.buffer.write(block)
        sys.stderr.buffer.flush()
        return _content_result({"flooded": True, "bytes": len(block) * 4096})

    if name == "text_reply":
        return {
            "content": [{"type": "text", "text": "plain text reply"}],
            "isError": False,
        }

    if name == "error_with_secret":
        secret = os.environ.get("STDIO_FIXTURE_SECRET", "")
        raise RuntimeError("upstream failure contains secret=" + secret)

    raise KeyError(name)


def main() -> int:
    global ARGS
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="")
    parser.add_argument("--marker", default="")
    ARGS = parser.parse_args()

    config = _load_config(ARGS.config or None)
    tools = _build_tools(config)
    protocol_version = str(config.get("protocol_version") or PROTOCOL_VERSION)

    for raw in sys.stdin.buffer:
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            _error(None, -32700, "parse error")
            continue
        if not isinstance(request, dict):
            _error(None, -32600, "invalid request")
            continue

        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        is_notification = "id" not in request

        try:
            if method == "initialize":
                _ok(req_id, {
                    "protocolVersion": protocol_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "stdio-fixture", "version": "1.0.0"},
                })
            elif method in ("notifications/initialized", "initialized"):
                continue
            elif method == "ping":
                if not is_notification:
                    _ok(req_id, {})
            elif method == "tools/list":
                _ok(req_id, {"tools": tools})
            elif method == "tools/call":
                name = str(params.get("name") or "")
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    arguments = {}
                try:
                    result = _handle_tool(name, arguments)
                except KeyError:
                    _error(req_id, -32602, f"unknown tool: {name}")
                    continue
                except RuntimeError as exc:
                    # 故意把 env secret 放进错误消息，验证网关会脱敏
                    _error(req_id, -32000, str(exc))
                    continue
                _ok(req_id, result)
            else:
                if not is_notification:
                    _error(req_id, -32601, f"method not found: {method}")
        except Exception as exc:  # noqa: BLE001 - 夹具兜底：返回 JSON-RPC 错误而不是崩溃
            if not is_notification:
                _error(req_id, -32603, f"fixture internal error: {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    ARGS = None
    sys.exit(main())
