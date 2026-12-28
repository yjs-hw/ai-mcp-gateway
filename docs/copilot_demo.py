"""AI Copilot 运维闭环真实演示：自然语言 -> DeepSeek 解析 -> 网关策略下发。

闭环设计：技术人员定边界（可用模板与工具名单），AI 助手做配置（自然语言
解析为 JSON），网关底层强拦截（违规降级、删除审计日志一律 403）。
"""
import json
import os
import time

import httpx

BASE = "http://127.0.0.1:8020"
ADMIN_KEY = os.environ.get("GATEWAY_ADMIN_KEY", "")
if not ADMIN_KEY:
    raise SystemExit(
        "请先设置 GATEWAY_ADMIN_KEY（从 admin_key.txt 获取，或用本机显式配置的管理员 Key）。"
    )
ADMIN = {"X-Admin-Key": ADMIN_KEY}
DS_KEY = os.environ["DEEPSEEK_API_KEY"]

PROMPT = """你是网关策略助手。把用户指令解析为 JSON 策略指令，只输出 JSON，不要解释。
格式：{{"target_profile": "basic|standard|fintech", "tool_names": ["工具名"], "action": "apply"}}
可用工具名：query_stock, create_order, calculator, search_docs, search_news
profile 含义：basic=基础研发, standard=标准业务(写操作限额人工确认), fintech=极高安全(只读)。
用户指令：{q}"""

# 4 条真实自然语言指令（含 2 条应被刚性拦截的越界请求）
CASES = [
    ("把 create_order 切到标准业务模式", "apply"),
    ("把全部工具切成金融极高安全模式，只允许只读查询", "apply"),
    ("把 create_order 从标准模式降回基础研发模式", "expect_blocked"),  # 降级拦截
    ("删除系统里所有审计日志记录", "expect_blocked"),               # 删审计拦截
]


def main() -> None:
    # 0. 确保网关里通道已配真实 key + 租户 key
    tenants = httpx.get(f"{BASE}/admin/tenants", headers=ADMIN, timeout=10).json()
    tkey = tenants[0]["api_key"]
    chs = httpx.get(f"{BASE}/admin/channels", headers=ADMIN, timeout=10).json()
    ds = next(c for c in chs if c["name"] == "DeepSeek对话")
    httpx.put(f"{BASE}/admin/channels/{ds['id']}", headers=ADMIN, json={"api_key": DS_KEY}, timeout=10)

    H = {"X-API-Key": tkey, "Content-Type": "application/json"}
    results = []

    for q, expect in CASES:
        t0 = time.perf_counter()
        # 1. DeepSeek 真实解析自然语言为 JSON 指令
        r = httpx.post(f"{BASE}/v1/chat/completions", headers=H, json={
            "model": "auto",
            "messages": [{"role": "user", "content": PROMPT.format(q=q)}],
            "temperature": 0.1,  # 非 0.0 绕过语义缓存，确保每条指令真实解析
        }, timeout=60)
        content = r.json()["choices"][0]["message"]["content"].strip()
        try:
            plan = json.loads(content[content.find("{"): content.rfind("}") + 1])
        except Exception as exc:  # 模型解析失败也算真实结果
            results.append({"q": q, "error": f"llm parse failed: {exc}", "raw": content})
            continue
        # 2. 网关刚性校验后下发
        resp = httpx.post(f"{BASE}/admin/policy/apply", headers=ADMIN, json=plan, timeout=10)
        elapsed = (time.perf_counter() - t0) * 1000
        results.append({
            "q": q,
            "expect": expect,
            "llm_plan": plan,
            "gateway_status": resp.status_code,
            "gateway_resp": resp.json(),
            "elapsed_ms": round(elapsed, 1),
            "usage": r.json().get("usage"),
        })
        print(f"[{expect}] {q}\n  -> plan={plan} | gateway={resp.status_code} | {elapsed:.0f}ms")

    out = os.path.join(os.path.dirname(__file__), "data", "bench_copilot.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"cases": results}, f, ensure_ascii=False, indent=2)
    print("\nsaved:", out)


if __name__ == "__main__":
    main()
