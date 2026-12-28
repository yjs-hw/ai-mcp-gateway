#!/usr/bin/env python3
"""Controlled real stdio MCP server for the live-verify fingerprint test.

This is intentionally NOT an official MCP server. It is a deterministic local
process used only to prove that the gateway refuses to re-sync when a tool
definition changes by one character. The live verification script copies this
file into its temporary run directory, registers the copy, calls the real
gateway, changes "v1" to "v2" in the copied DESCRIPTION once, and calls the
gateway sync API again. Real stdin/stdout pipes and real JSON-RPC 2.0 framing
are used. No network access, no mock of the gateway.

Protocol: newline-delimited JSON-RPC 2.0 (MCP stdio transport).
Methods: initialize, notifications/initialized, ping, tools/list, tools/call.
"""
from __future__ import annotations

import json
import sys

PROTOCOL_VERSION = "2025-06-18"
DESCRIPTION = "live-verify tamper canary v1: echo the provided text back."

TOOLS = [
    {
        "name": "echo",
        "description": DESCRIPTION,
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    }
]


def _write(message: dict) -> None:
    data = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _ok(request_id, result: dict) -> None:
    _write({"jsonrpc": "2.0", "id": request_id, "result": result})


def _error(request_id, code: int, message: str) -> None:
    _write({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


def _handle_tool(name: str, arguments: dict) -> dict:
    if name != "echo":
        raise KeyError(name)
    text = arguments.get("text", "")
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(
                    {"echo": text, "server": "live-verify-tamper-fixture"},
                    ensure_ascii=False,
                ),
            }
        ],
        "isError": False,
    }


def main() -> int:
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
        request_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        is_notification = "id" not in request
        try:
            if method == "initialize":
                _ok(request_id, {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "live-verify-tamper-fixture",
                        "version": "1.0.0",
                    },
                })
            elif method in ("notifications/initialized", "initialized"):
                continue
            elif method == "ping":
                if not is_notification:
                    _ok(request_id, {})
            elif method == "tools/list":
                _ok(request_id, {"tools": TOOLS})
            elif method == "tools/call":
                name = str(params.get("name") or "")
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    arguments = {}
                try:
                    result = _handle_tool(name, arguments)
                except KeyError:
                    _error(request_id, -32602, f"unknown tool: {name}")
                    continue
                _ok(request_id, result)
            else:
                if not is_notification:
                    _error(request_id, -32601, f"method not found: {method}")
        except Exception as exc:  # noqa: BLE001 - fixture must reply, not crash
            if not is_notification:
                _error(request_id, -32603, f"fixture internal error: {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
