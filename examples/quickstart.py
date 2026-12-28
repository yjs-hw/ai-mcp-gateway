"""接入后的最小使用示例（复制到你的项目里改两处即可）。

只改两个环境变量：
    GATEWAY_URL   网关地址，例如 http://127.0.0.1:8046
    AGENT_KEY     智能体页创建时只显示一次的那串凭证

跑：
    .gwenv\\Scripts\\python.exe examples\\quickstart.py
"""
import json
import os

import httpx

GATEWAY = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8046").rstrip("/")
AGENT_KEY = os.environ.get("AGENT_KEY", "").strip()
MODEL = os.environ.get("MODEL", "mock-chat")
H = {"X-Agent-Key": AGENT_KEY, "Content-Type": "application/json"}


def call(client, path, payload):
    r = client.post(f"{GATEWAY}{path}", headers=H, json=payload)
    try:
        body = r.json()
    except Exception:  # noqa: BLE001
        body = r.text
    return r.status_code, body


def main():
    if not AGENT_KEY:
        print("先设置 AGENT_KEY")
        return 1
    with httpx.Client(timeout=30) as c:
        # 1) 对话：和直接调 OpenAI/DeepSeek 的写法完全一样，只换了地址和 Key
        code, body = call(c, "/v1/chat/completions", {
            "model": MODEL,
            "messages": [{"role": "user", "content": "用一句话介绍你自己"}],
        })
        print(f"[chat] HTTP {code}")
        if code == 200:
            print("  ", body["choices"][0]["message"]["content"][:120])
            print("   usage:", body.get("usage"))
        else:
            print("  ", json.dumps(body, ensure_ascii=False)[:200])

        # 2) 工具调用：走网关的策略引擎（动作/金额/频率/密级）
        code, body = call(c, "/v1/tools/call", {
            "tool": "calculator", "action": "calc", "params": {"expression": "1+2*3"},
        })
        print(f"[tool ok] HTTP {code}")
        print("  ", json.dumps(body, ensure_ascii=False)[:200])

        # 3) 越权动作：策略会拒绝
        code, body = call(c, "/v1/tools/call", {
            "tool": "create_order", "action": "delete", "params": {"amount": 1},
        })
        print(f"[tool denied] HTTP {code}")
        print("  ", json.dumps(body, ensure_ascii=False)[:200])

        # 4) 伪造 Key：401
        r = httpx.post(f"{GATEWAY}/v1/chat/completions",
                       headers={"X-Agent-Key": "sk-fake", "Content-Type": "application/json"},
                       json={"model": MODEL, "messages": [{"role": "user", "content": "hi"}]})
        print(f"[bad key] HTTP {r.status_code}  {r.text[:120]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
