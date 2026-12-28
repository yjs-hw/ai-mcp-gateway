"""本地演示用上游模型（OpenAI 兼容）。

用途：在没有真实模型 Key 的环境里，把「Agent → 网关 → 上游模型」整条链路
真实跑通（HTTP、鉴权、路由、计费、审计都是真的，只有模型回答是假的）。

启动：
    .gwenv\\Scripts\\python.exe examples\\mock_upstream.py
监听：http://127.0.0.1:9000/v1
"""
import time

from fastapi import FastAPI, Request

app = FastAPI(title="Mock Upstream", version="1.0.0")


@app.get("/v1/models")
async def models():
    return {"object": "list", "data": [{"id": "mock-chat", "object": "model"}]}


@app.post("/v1/chat/completions")
async def chat(request: Request):
    body = await request.json()
    messages = body.get("messages") or []
    last = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            last = str(msg.get("content") or "")
            break
    answer = f"[mock-upstream] 这是真实经过网关路由的响应，收到你的话：{last[:80]}"
    prompt_tokens = max(1, len(last) // 2)
    completion_tokens = max(1, len(answer) // 2)
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body.get("model") or "mock-chat",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": answer},
            "finish_reason": "stop",
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }
