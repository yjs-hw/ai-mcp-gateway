"""三层授权结构真实测试：硬底线 + 模板基线 + 自定义覆盖。
跑 7 个用例，结果落 docs/data/bench_custom_rules.json。"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx

BASE = "http://127.0.0.1:8043"
ADMIN = {"X-Admin-Key": os.environ.get("GATEWAY_ADMIN_KEY", "gw-admin-master-key")}


def req(method, path, json_body=None, headers=None):
    h = dict(ADMIN if headers is None else headers)
    data = json.dumps(json_body).encode() if json_body is not None else None
    r = httpx.request(method, BASE + path, content=data, headers=h, timeout=15)
    return r.status_code, r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text


def main():
    results = []

    # 前置：seed 默认 profile 为 fintech（最高安全），直接 SQL 把 create_order 设为 standard 基线
    import sqlite3
    conn = sqlite3.connect("custom_rules_demo.db")
    conn.execute("UPDATE tool_policies SET policy_profile='standard', amount_threshold=500, rate_limit=60, custom_rules='[]', strictness_mode='tighten_only' WHERE tool_id IN (SELECT id FROM tool_registry WHERE name='create_order')")
    conn.commit()
    conn.close()

    # 用例1：standard 模板下自定义 create_order 金额阈值 200 元
    s, r = req("POST", "/admin/policy/custom_rule", {
        "tool_name": "create_order",
        "rule": {"rule_id": "r1", "tool_name": "create_order", "action": "create",
                 "field": "amount_threshold", "value": 200, "effect": "human_confirm",
                 "priority": 10, "created_by": "admin", "version": 1},
    })
    results.append({"case": "standard 自定义金额阈值 200 元", "status": s,
                    "result": r.get("status") == "ok", "detail": r})

    # 验证：合并后阈值应为 200（比模板 500 更严）
    from gateway.database import SessionLocal, init_db
    from gateway.models import ToolPolicy, ToolRegistry
    from gateway.mcp.policy import merge_with_custom
    init_db()
    db = SessionLocal()
    tool = db.query(ToolRegistry).filter(ToolRegistry.name == "create_order").first()
    pol = db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).first()
    m = merge_with_custom(pol, tool, "create", {"amount": 300})
    results.append({"case": "300 元请求触发人工确认（合并后阈值 200）",
                    "status": 200 if m["amount_threshold"] == 200 else 500,
                    "result": m["amount_threshold"] == 200,
                    "detail": f"合并后金额阈值={m['amount_threshold']}"})
    db.close()

    # 用例2：fintech 模板下试图放行写操作 → 被拒（直接调校验函数，不污染 create_order 基线）
    from gateway.mcp.policy import validate_custom_rule as vcr
    ok, msg = vcr({"rule_id": "r2", "tool_name": "create_order", "action": "create",
                   "effect": "allow", "created_by": "admin", "version": 1},
                  "fintech", "tighten_only")
    results.append({"case": "fintech 下自定义放行写操作", "status": 400 if not ok else 200,
                    "result": not ok and "fintech" in msg, "detail": msg})
    s, r = req("POST", "/admin/policy/custom_rule", {
        "tool_name": "create_order",
        "rule": {"rule_id": "r3", "tool_name": "create_order", "action": "create",
                 "field": "amount_threshold", "value": 1000, "effect": "human_confirm",
                 "created_by": "admin", "version": 1},
    })
    results.append({"case": "tighten_only 下金额阈值放宽到 1000", "status": s,
                    "result": s == 400, "detail": r})

    # 用例4：字段名非法的规则（缺 effect）→ 校验器拒绝
    s, r = req("POST", "/admin/policy/custom_rule", {
        "tool_name": "create_order",
        "rule": {"rule_id": "r4", "tool_name": "create_order", "action": "create"},
    })
    results.append({"case": "字段缺失（无 effect）校验拒绝", "status": s,
                    "result": s == 400, "detail": r})

    # 用例5：管理员确认优化建议后新规则生效（收紧到 100 元）
    s, r = req("POST", "/admin/policy/custom_rule", {
        "tool_name": "create_order",
        "rule": {"rule_id": "r5", "tool_name": "create_order", "action": "create",
                 "field": "amount_threshold", "value": 100, "effect": "human_confirm",
                 "priority": 20, "created_by": "admin", "version": 2},
    })
    results.append({"case": "管理员确认后收紧规则生效（100 元）", "status": s,
                    "result": s == 200 and r.get("status") == "ok", "detail": r})

    # 用例6：低权限用户（审计员 key）切换 strictness_mode → 403
    s = httpx.put(BASE + "/admin/policy/strictness_mode",
                  content=json.dumps({"tool_name": "create_order",
                                      "mode": "allow_relax_with_confirm", "confirmed": True}).encode(),
                  headers={"X-Admin-Key": "gw-admin-auditor-key",
                           "Content-Type": "application/json"},
                  timeout=15).status_code
    results.append({"case": "低权限审计员切换模式", "status": s,
                    "result": s == 403, "detail": "403 拒绝" if s == 403 else f"实际 {s}"})

    # 用例7：自定义规则与模板冲突且更严格时取更严格一方（模板 500 vs 自定义 100）
    db = SessionLocal()
    tool = db.query(ToolRegistry).filter(ToolRegistry.name == "create_order").first()
    pol = db.query(ToolPolicy).filter(ToolPolicy.tool_id == tool.id).first()
    m = merge_with_custom(pol, tool, "create", {"amount": 150})
    results.append({"case": "冲突取更严格一方（模板 500 vs 自定义 100）",
                    "status": 200 if m["amount_threshold"] == 100 else 500,
                    "result": m["amount_threshold"] == 100,
                    "detail": f"合并后金额阈值={m['amount_threshold']}（取小）"})
    db.close()

    passed = sum(1 for x in results if x["result"])
    out = {"summary": f"{passed}/{len(results)} 通过", "cases": results}
    os.makedirs(os.path.join(os.path.dirname(__file__), "data"), exist_ok=True)
    with open(os.path.join(os.path.dirname(__file__), "data", "bench_custom_rules.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(out["summary"])
    for x in results:
        flag = "PASS" if x["result"] else "FAIL"
        print(f"  [{flag}] {x['case']} -> {x['status']}")


if __name__ == "__main__":
    main()
