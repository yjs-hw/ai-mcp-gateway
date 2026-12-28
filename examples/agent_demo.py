"""最小真实 Agent 示例：用网关发的智能体 Key 调用网关。

它证明三件事：
1. Agent 程序只认「网关地址 + 智能体 Key」，不接触任何上游模型 Key；
2. 每次调用都真实经过网关（鉴权 → 策略 → 预算 → 路由 → 审计）；
3. Agent 被暂停 / Key 失效 / 动作越权时，网关会当场拒绝。

用法：
    set GATEWAY_URL=http://127.0.0.1:8046
    set AGENT_KEY=<智能体页创建时显示的那串>
    .gwenv\\Scripts\\python.exe examples\\agent_demo.py
"""
import json
import os
import sys

import httpx

GATEWAY = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8046").rstrip("/")
AGENT_KEY = os.environ.get("AGENT_KEY", "").strip()
MODEL = os.environ.get("MODEL", "mock-chat")


def show(title: str, status: int, body) -> None:
    print(f"\n=== {title} ===")
    print("HTTP", status)
    if isinstance(body, dict):
        err = body.get("error")
        if err:
            print("错误码:", err.get("code"), "|", err.get("message"))
            return
        choices = body.get("choices") or []
        if choices:
            print("回答:", str(choices[0].get("message", {}).get("content", ""))[:160])
            print("usage:", body.get("usage"))
            return
        print(json.dumps(body, ensure_ascii=False)[:300])
    else:
        print(str(body)[:200])


def main() -> int:
    if not AGENT_KEY:
        print("请先设置 AGENT_KEY（智能体页创建时只显示一次的那串）")
        return 2

    headers = {"X-Agent-Key": AGENT_KEY, "Content-Type": "application/json"}

    with httpx.Client(timeout=20) as client:
        r = client.post(
            f"{GATEWAY}/v1/chat/completions",
            headers=headers,
            json={"model": MODEL, "messages": [{"role": "user", "content": "你好，我是真实 Agent"}]},
        )
        try:
            body = r.json()
        except Exception:  # noqa: BLE001
            body = r.text
        show("1) 正常对话（经网关转发到上游）", r.status_code, body)

        r2 = client.post(
            f"{GATEWAY}/v1/tools/call",
            headers=headers,
            json={"tool": "create_order", "action": "delete", "params": {"amount": 1}},
        )
        try:
            body2 = r2.json()
        except Exception:  # noqa: BLE001
            body2 = r2.text
        show("2) 越权工具动作（应被策略拒绝）", r2.status_code, body2)

    return 0


if __name__ == "__main__":
    sys.exit(main())
