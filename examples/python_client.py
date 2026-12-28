# -*- coding: utf-8 -*-
"""网关接入示例：对话 + 工具调用（中小企业可直接抄用）。

用法：
1. 把 GATEWAY_BASE 改成你的网关地址（默认 http://127.0.0.1:8046/v1）
2. 把 API_KEY 换成管理后台生成的智能体 Key（只显示一次）
3. pip install requests 后直接运行：python python_client.py
"""
import json

import requests

GATEWAY_BASE = "http://127.0.0.1:8046/v1"
API_KEY = "请替换为你的智能体Key"

HEADERS = {"X-API-Key": API_KEY, "Content-Type": "application/json"}


def chat(text: str, stream: bool = False) -> None:
    """对话（model=auto 自动调度；语义缓存会自动复用相似请求的响应）。"""
    payload = {
        "model": "auto",
        "scenario": "realtime",
        "temperature": 0,
        "messages": [{"role": "user", "content": text}],
        "stream": stream,
    }
    if stream:
        with requests.post(
            f"{GATEWAY_BASE}/chat/completions", headers=HEADERS,
            json=payload, stream=True, timeout=60,
        ) as resp:
            resp.raise_for_status()
            for line in resp.iter_lines(decode_unicode=True):
                if line and line.startswith("data:"):
                    chunk = line[5:].strip()
                    if chunk == "[DONE]":
                        break
                    try:
                        delta = json.loads(chunk)["choices"][0].get("delta", {})
                        if delta.get("content"):
                            print(delta["content"], end="", flush=True)
                    except (KeyError, IndexError, json.JSONDecodeError):
                        continue
        print()
        return
    resp = requests.post(
        f"{GATEWAY_BASE}/chat/completions", headers=HEADERS, json=payload, timeout=60,
    )
    resp.raise_for_status()
    print(resp.json()["choices"][0]["message"]["content"])


def call_tool(tool: str, action: str, params: dict, confirm_token: str = "") -> None:
    """工具调用：金额超限会返回 human_confirmation_required + confirm_token。"""
    payload = {"tool": tool, "action": action, "params": params}
    if confirm_token:
        # 带人工确认令牌重新提交
        payload["confirm_token"] = confirm_token
        resp = requests.post(f"{GATEWAY_BASE}/tools/confirm", headers=HEADERS, json=payload, timeout=30)
    else:
        resp = requests.post(f"{GATEWAY_BASE}/tools/call", headers=HEADERS, json=payload, timeout=30)
    resp.raise_for_status()
    data = resp.json()
    if data.get("status") == "human_confirmation_required":
        print("需要人工确认：", data["message"])
        print("确认令牌：", data["confirm_token"])
        # 人工核对无误后，带令牌再次调用 call_tool(..., confirm_token=令牌)
    else:
        print("工具结果：", json.dumps(data["result"], ensure_ascii=False))


if __name__ == "__main__":
    print("== 对话（自动调度 + 语义缓存）==")
    chat("帮我推荐一款千元以内的跑鞋")
    print("\n== 工具调用（库存查询）==")
    call_tool("query_stock", "query", {"code": "000001"})
