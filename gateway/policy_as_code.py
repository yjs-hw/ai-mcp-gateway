"""策略即代码：把策略导出成可进 Git 的 bundle，支持 plan（diff）与 apply。

bundle 是纯 JSON（也接受 YAML——装了 PyYAML 时），结构：
{
  "version": 1,
  "classified": {"enabled": false, "default_level": "internal"},
  "tools":    [{"name","allowed_actions","amount_threshold","rate_limit","policy_profile","max_level"}],
  "channels": [{"name","max_level"}]
}
"""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from gateway.errors import GatewayError
from gateway.models import ModelChannel, ToolPolicy, ToolRegistry
from gateway.security.classification import LEVELS, normalize


def _policy_of(db: Session, tool: ToolRegistry) -> ToolPolicy | None:
    return (
        db.query(ToolPolicy)
        .filter(ToolPolicy.tool_id == tool.id, ToolPolicy.tenant_id.is_(None))
        .first()
    )


def export_bundle(db: Session) -> dict:
    from gateway import classified

    tools = []
    for tool in db.query(ToolRegistry).all():
        pol = _policy_of(db, tool)
        tools.append({
            "name": tool.name,
            "allowed_actions": (pol.allowed_actions if pol else "query"),
            "amount_threshold": float(pol.amount_threshold if pol else 0.0),
            "rate_limit": int(pol.rate_limit if pol else 60),
            "policy_profile": (pol.policy_profile if pol else "basic"),
            "max_level": normalize(tool.max_level, "public"),
        })
    channels = [
        {"name": c.name, "max_level": normalize(c.max_level, "public")}
        for c in db.query(ModelChannel).all()
    ]
    return {
        "version": 1,
        "classified": {
            "enabled": classified.is_enabled(db),
            "default_level": classified.default_level(db),
        },
        "tools": tools,
        "channels": channels,
    }


def load_bundle_text(text: str) -> dict:
    text = (text or "").strip()
    if not text:
        raise GatewayError("策略文件为空", 400, "bad_bundle")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    try:  # 可选 YAML
        import yaml  # type: ignore

        data = yaml.safe_load(text)
        if isinstance(data, dict):
            return data
    except Exception:  # noqa: BLE001
        pass
    raise GatewayError("策略文件既不是合法 JSON 也不是 YAML", 400, "bad_bundle")


def _norm_tool_entry(entry: dict) -> dict:
    name = str(entry.get("name") or "").strip()
    if not name:
        raise GatewayError("tools 里存在缺少 name 的条目", 400, "bad_bundle")
    level = normalize(entry.get("max_level"), "public")
    if level not in LEVELS:
        raise GatewayError(f"{name}: max_level 非法", 400, "bad_bundle")
    profile = str(entry.get("policy_profile") or "basic")
    if profile not in ("basic", "standard", "fintech"):
        raise GatewayError(f"{name}: policy_profile 非法", 400, "bad_bundle")
    return {
        "name": name,
        "allowed_actions": str(entry.get("allowed_actions") or "query"),
        "amount_threshold": float(entry.get("amount_threshold") or 0),
        "rate_limit": int(entry.get("rate_limit") or 60),
        "policy_profile": profile,
        "max_level": level,
    }


def diff_bundle(db: Session, bundle: dict) -> list[dict]:
    current = export_bundle(db)
    changes: list[dict] = []

    cur_tools = {t["name"]: t for t in current["tools"]}
    for raw in bundle.get("tools") or []:
        want = _norm_tool_entry(raw)
        have = cur_tools.get(want["name"])
        if have is None:
            changes.append({"kind": "tool", "name": want["name"], "field": "*", "old": None, "new": "新增"})
            continue
        for key in ("allowed_actions", "amount_threshold", "rate_limit", "policy_profile", "max_level"):
            if have[key] != want[key]:
                changes.append({"kind": "tool", "name": want["name"], "field": key,
                                "old": have[key], "new": want[key]})

    cur_ch = {c["name"]: c for c in current["channels"]}
    for raw in bundle.get("channels") or []:
        name = str(raw.get("name") or "")
        level = normalize(raw.get("max_level"), "public")
        have = cur_ch.get(name)
        if have is None:
            changes.append({"kind": "channel", "name": name, "field": "*", "old": None, "new": "新增"})
        elif have["max_level"] != level:
            changes.append({"kind": "channel", "name": name, "field": "max_level",
                            "old": have["max_level"], "new": level})

    cls = bundle.get("classified") or {}
    if "enabled" in cls and bool(cls["enabled"]) != current["classified"]["enabled"]:
        changes.append({"kind": "classified", "name": "mode", "field": "enabled",
                        "old": current["classified"]["enabled"], "new": bool(cls["enabled"])})
    if "default_level" in cls:
        level = normalize(cls["default_level"], "internal")
        if level != current["classified"]["default_level"]:
            changes.append({"kind": "classified", "name": "mode", "field": "default_level",
                            "old": current["classified"]["default_level"], "new": level})
    return changes


def apply_bundle(db: Session, bundle: dict, *, allow_create: bool = False) -> dict:
    """按 bundle 落库；默认只更新已存在资源，避免配置里一个笔误就建出新工具。"""
    from gateway import classified

    changes = diff_bundle(db, bundle)
    applied: list[str] = []

    for raw in bundle.get("tools") or []:
        want = _norm_tool_entry(raw)
        tool = db.query(ToolRegistry).filter(ToolRegistry.name == want["name"]).first()
        if tool is None:
            if not allow_create:
                continue
            tool = ToolRegistry(name=want["name"], server="local",
                                input_schema=json.dumps({"type": "object"}))
            db.add(tool)
            db.flush()
        pol = _policy_of(db, tool)
        if pol is None:
            pol = ToolPolicy(tool_id=tool.id, tenant_id=None)
            db.add(pol)
        pol.allowed_actions = want["allowed_actions"]
        pol.amount_threshold = want["amount_threshold"]
        pol.rate_limit = want["rate_limit"]
        pol.policy_profile = want["policy_profile"]
        tool.max_level = want["max_level"]
        applied.append(f"tool:{want['name']}")

    for raw in bundle.get("channels") or []:
        name = str(raw.get("name") or "")
        channel = db.query(ModelChannel).filter(ModelChannel.name == name).first()
        if channel is None:
            continue
        channel.max_level = normalize(raw.get("max_level"), "public")
        applied.append(f"channel:{name}")

    cls = bundle.get("classified") or {}
    if "enabled" in cls:
        classified.set_enabled(db, bool(cls["enabled"]))
        applied.append("classified:mode")
    if "default_level" in cls:
        classified.set_default_level(db, normalize(cls["default_level"], "internal"))
        applied.append("classified:default_level")

    db.commit()
    return {"applied": applied, "changes": changes}
