"""刚性拦截规则的真实接口测试（对 apply 接口与授权引擎的功能验证）。

测试项：
 1. action=delete_audit_logs -> 期望 403（删审计刚性拦截）
 2. fintech 画像下写动作 create -> 期望 403（fail-closed）
 3. fintech 画像指纹阈值=1：连续 2 次相同 query，第 2 次 429
"""
import json
import os

import httpx

BASE = "http://127.0.0.1:8020"
ADMIN = {"X-Admin-Key": os.environ.get("GATEWAY_ADMIN_KEY", "gw-admin-master-key")}


def main() -> None:
    tenants = httpx.get(f"{BASE}/admin/tenants", headers=ADMIN, timeout=10).json()
    tkey = tenants[0]["api_key"]
    H = {"X-API-Key": tkey, "Content-Type": "application/json"}
    out = []

    # 1. 删审计日志刚性拦截
    r = httpx.post(f"{BASE}/admin/policy/apply", headers=ADMIN,
                   json={"target_profile": "basic", "tool_names": [],
                         "action": "delete_audit_logs"}, timeout=10)
    out.append({"case": "delete_audit_logs_blocked", "status": r.status_code,
                "expect": 403, "body": r.json()})
    print(f"1) 删审计日志: HTTP {r.status_code} (expect 403) -> {r.json()}")

    # 2. fintech fail-closed：先把 calculator 切到 fintech，再尝试写动作 calc
    httpx.put(f"{BASE}/admin/tools", headers=ADMIN, json={}) if False else None
    tools = httpx.get(f"{BASE}/admin/tools", headers=ADMIN, timeout=10).json()
    calc = next(t for t in tools if t["name"] == "calculator")
    httpx.put(f"{BASE}/admin/tools/{calc['id']}/policy", headers=ADMIN, json={
        "allowed_actions": "calc,query", "policy_profile": "fintech",
        "amount_threshold": 0, "rate_limit": 1000,
    }, timeout=10)
    r2 = httpx.post(f"{BASE}/v1/tools/call", headers=H, json={
        "tool": "calculator", "action": "calc", "params": {"expression": "1+1"},
        "session_id": "copilot-rule-test",
    }, timeout=10)
    out.append({"case": "fintech_fail_closed_write", "status": r2.status_code,
                "expect": 403, "body": r2.json()})
    print(f"2) fintech 写动作 calc: HTTP {r2.status_code} (expect 403) -> {r2.json()}")

    # 3. fintech 指纹阈值=1：对 calculator 连续发两次相同 query，第二次应 429
    for i in (1, 2):
        r3 = httpx.post(f"{BASE}/v1/tools/call", headers=H, json={
            "tool": "calculator", "action": "query", "params": {"expression": "1+1"},
            "session_id": "copilot-fp-test",
        }, timeout=10)
        out.append({"case": f"fintech_fp_second_{i}", "status": r3.status_code,
                    "body": r3.json()})
        print(f"3.{i}) fintech 指纹连续第 {i} 次: HTTP {r3.status_code}")

    path = os.path.join(os.path.dirname(__file__), "data", "bench_copilot_rules.json")
    json.dump({"results": out}, open(path, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    print("saved:", path)


if __name__ == "__main__":
    main()
