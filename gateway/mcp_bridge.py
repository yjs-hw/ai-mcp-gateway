#!/usr/bin/env python3
"""MCP stdio 桥：让只支持 command/stdio 的 MCP 客户端也能使用本网关。

用法（由客户端配置调用，不需要手动运行）：

    python -m gateway.mcp_bridge --url http://127.0.0.1:8046/mcp --key <你的Key>
    # 或通过环境变量：
    GW_MCP_URL=http://127.0.0.1:8046/mcp GW_MCP_API_KEY=<你的Key> python gateway/mcp_bridge.py

它从 stdin 读取一行一条 JSON-RPC 消息，POST 到网关的 Streamable HTTP
``/mcp`` 端点，再把响应写回 stdout。日志只写 stderr，不污染 MCP 协议流。
这是真实代理，不做任何模拟响应；连接失败会返回 JSON-RPC error。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import httpx

# 允许直接 `python gateway/mcp_bridge.py` 执行
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def _emit(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _error(req_id, code: int, message: str) -> None:
    _emit({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def main() -> int:
    parser = argparse.ArgumentParser(description="AI Gateway MCP stdio bridge")
    parser.add_argument("--url", default=os.environ.get("GW_MCP_URL", "http://127.0.0.1:8046/mcp"))
    parser.add_argument("--key", default=os.environ.get("GW_MCP_API_KEY", ""))
    parser.add_argument("--timeout", type=float, default=float(os.environ.get("GW_MCP_TIMEOUT", "60")))
    args = parser.parse_args()

    if not args.key:
        print("[mcp-bridge] 未设置 GW_MCP_API_KEY，读取工具时会被网关拒绝（401）", file=sys.stderr)
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if args.key:
        headers["Authorization"] = f"Bearer {args.key}"

    try:
        with httpx.Client(timeout=httpx.Timeout(args.timeout)) as client:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception as exc:  # noqa: BLE001
                    _error(None, -32700, f"Parse error: {exc}")
                    continue
                req_id = msg.get("id") if isinstance(msg, dict) else None
                try:
                    resp = client.post(args.url, json=msg, headers=headers)
                except Exception as exc:  # noqa: BLE001
                    if req_id is not None:
                        _error(req_id, -32000, f"无法连接网关 MCP：{exc}")
                    print(f"[mcp-bridge] 连接失败：{exc}", file=sys.stderr)
                    continue
                if resp.status_code == 202:
                    # 通知类消息：MCP 规范不返回内容
                    continue
                if not resp.content:
                    # 带 id 的请求收到空响应时必须回 JSON-RPC error，否则客户端会一直等；
                    # 通知（无 id）则按规范静默跳过。
                    if req_id is not None:
                        _error(req_id, -32603, f"网关返回空响应（HTTP {resp.status_code}）")
                    continue
                ctype = resp.headers.get("content-type", "").lower()
                payloads = []
                if "text/event-stream" in ctype:
                    for event_line in resp.text.splitlines():
                        if event_line.startswith("data:"):
                            try:
                                payloads.append(json.loads(event_line[5:].strip()))
                            except Exception:  # noqa: BLE001
                                continue
                else:
                    try:
                        payloads.append(resp.json())
                    except Exception:  # noqa: BLE001
                        if req_id is not None:
                            _error(req_id, -32603, f"网关返回非 JSON 响应（HTTP {resp.status_code}）：{resp.text[:300]}")
                        continue
                if not payloads and req_id is not None:
                    _error(req_id, -32603, f"网关返回空响应（HTTP {resp.status_code}）")
                for payload in payloads:
                    _emit(payload)
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
