"""工具级授权策略引擎。

对 Agent 工具调用实施细粒度约束：允许的动作集合、参数范围、金额阈值
（超限需人工确认）、调用频率。判定结果：allow / deny / human_confirm。
"""
import json
import secrets
from typing import Any, Optional

from sqlalchemy.orm import Session

from gateway.config import settings
from gateway.db_offload import run_db
from gateway.errors import GatewayError
from gateway.models import ToolPolicy, ToolRegistry
from gateway.store import kv_store

ALLOW = "allow"
DENY = "deny"
HUMAN_CONFIRM = "human_confirm"

# 只读动作集合（fintech 极高安全画像下仅允许此类动作）
READONLY_ACTIONS = {"query", "get", "list", "search", "read", "status", "describe"}

# 处置效果由严到宽的排序：冲突时取更严格一方
EFFECT_ORDER = {"deny": 0, "human_confirm": 1, "redact": 2, "allow": 3}

# 硬底线：系统内置，任何自定义规则都不可覆盖（触碰即拒绝）
HARD_BASELINE = {
    "secrets_readable": False,      # 密钥不可读
    "audit_deletable": False,       # 审计日志不可删
    "security_checkoff": False,     # 安全检测不可关
    "fintech_write_deny": True,    # fintech 模式下写操作 fail-closed
}

# 自定义规则必填字段
CUSTOM_RULE_REQUIRED = ["rule_id", "tool_name", "action", "effect"]

# 动态授权模板（方案一/二/三）：技术人员在控制台做选择题即可一键切换管控强度
PROFILE_TEMPLATES: dict[str, dict] = {
    "basic": {   # 方案一：基础研发模式，基本放行仅限流
        "allowed_actions": "query,get,list,search,create,update,delete",
        "amount_threshold": 0.0,
        "rate_limit": 120,
        "fingerprint_threshold": 3,
    },
    "standard": {  # 方案二：标准业务（电商/办公），写操作超 500 元人工确认
        "allowed_actions": "query,get,list,search,create,update,refund,modify_price",
        "amount_threshold": 500.0,
        "rate_limit": 60,
        "fingerprint_threshold": 3,
    },
    "fintech": {  # 方案三：极高安全（金融/医疗/工控），只读 + fail-closed + 指纹第二次即熔断
        "allowed_actions": "query,get,list",
        "amount_threshold": 0.0,
        "rate_limit": 30,
        "fingerprint_threshold": 2,  # 第一次放行，第二次相同调用即熔断（默认 3 的对称收紧）
    },
}


def get_policy(db: Session, tool: ToolRegistry, tenant_id: Optional[str]) -> ToolPolicy:
    """获取生效策略：优先租户专属策略，其次全局默认策略。"""
    if tenant_id:
        policy = (
            db.query(ToolPolicy)
            .filter(
                ToolPolicy.tool_id == tool.id,
                ToolPolicy.tenant_id == tenant_id,
                ToolPolicy.enabled.is_(True),
            )
            .first()
        )
        if policy:
            return policy
    policy = (
        db.query(ToolPolicy)
        .filter(
            ToolPolicy.tool_id == tool.id,
            ToolPolicy.tenant_id.is_(None),
            ToolPolicy.enabled.is_(True),
        )
        .first()
    )
    return policy


def _within_param_rules(rules_json: str, params: dict) -> tuple[bool, str]:
    """校验参数范围约束：如 {"quantity": {"max": 100}, "amount": {"max": 1000}}。"""
    try:
        rules = json.loads(rules_json or "{}")
    except json.JSONDecodeError:
        return True, ""
    for field, rule in rules.items():
        if field not in params:
            continue
        value = params[field]
        if not isinstance(value, (int, float)):
            continue
        if "min" in rule and value < rule["min"]:
            return False, f"{field} 低于下限"
        if "max" in rule and value > rule["max"]:
            return False, f"{field} 超出上限"
    return True, ""


def validate_custom_rule(rule: dict, profile: str, strictness_mode: str) -> tuple[bool, str]:
    """校验单条自定义规则：字段合法性、数值范围、是否触碰硬底线、是否越权放宽。"""
    for f in CUSTOM_RULE_REQUIRED:
        if f not in rule or rule[f] in (None, ""):
            return False, f"缺少必填字段：{f}"
    if rule["effect"] not in EFFECT_ORDER:
        return False, f"非法处置效果：{rule['effect']}（允许 deny/human_confirm/redact/allow）"
    if rule["effect"] == "redact":
        return False, "自定义 redact 处置尚未接入参数脱敏执行链，请改用 human_confirm 或 deny"

    # 硬底线触碰：任何要求放行 secrets/audit/security 关闭的规则一律拒绝
    if rule.get("category") in ("secrets", "audit", "security") and rule["effect"] == "allow":
        return False, "触碰硬底线：密钥读取、审计删除、安全关闭不可被自定义规则放行"

    # fintech 下任何写操作放行规则均拒绝（fail-closed 不可覆盖）
    if profile == "fintech" and rule["effect"] == "allow" and rule["action"] not in READONLY_ACTIONS:
        return False, "触碰硬底线：fintech 模式下写操作 fail-closed，不可自定义放行"

    # tighten_only 模式：禁止放宽模板基线
    if strictness_mode == "tighten_only":
        tpl = PROFILE_TEMPLATES.get(profile, PROFILE_TEMPLATES["standard"])
        # 动作放宽：模板不允许的动作不能自定义 allow
        if rule["effect"] == "allow" and rule["action"] not in tpl["allowed_actions"].split(","):
            return False, f"禁止放宽动作：{rule['action']} 不在 {profile} 模板允许集合内"
        # 金额阈值：模板阈值为 0 表示"无金额限制"，此时自定义正阈值是收紧（允许）；
        # 仅当模板已有正阈值时，自定义值更大才算放宽
        if "value" in rule and rule.get("field") == "amount_threshold":
            tpl_amount = tpl["amount_threshold"]
            if isinstance(rule["value"], (int, float)):
                if tpl_amount > 0 and rule["value"] > tpl_amount:
                    return False, f"禁止放宽金额阈值：{rule['value']} > 模板基线 {tpl_amount}"
        # 频率：自定义 > 模板才算放宽
        if "value" in rule and rule.get("field") == "rate_limit":
            if isinstance(rule["value"], int) and rule["value"] > tpl["rate_limit"]:
                return False, f"禁止放宽频率：{rule['value']} > 模板基线 {tpl['rate_limit']}"
    return True, "校验通过"


def merge_with_custom(policy, tool: ToolRegistry, action: str, params: dict) -> dict:
    """合并模板基线与自定义规则，冲突取更严格一方。
    返回 dict：{decision, amount_threshold, rate_limit, fingerprint_threshold, reason}。"""
    profile = (policy.policy_profile or "basic").lower()
    tpl = PROFILE_TEMPLATES.get(profile, PROFILE_TEMPLATES["standard"])

    # 基线值
    merged = {
        "decision": ALLOW,
        "amount_threshold": policy.amount_threshold or tpl["amount_threshold"],
        "rate_limit": policy.rate_limit or tpl["rate_limit"],
        "fingerprint_threshold": tpl.get("fingerprint_threshold", 3),
        "profile": profile,
    }

    # 解析自定义规则
    try:
        customs = json.loads(policy.custom_rules or "[]")
    except json.JSONDecodeError:
        customs = []

    for r in customs:
        if r.get("tool_name") not in (tool.name, "*"):
            continue
        if r.get("action") not in (action, "*"):
            continue
        eff = r.get("effect", "allow")
        # 效果取更严
        if EFFECT_ORDER.get(eff, 3) < EFFECT_ORDER[merged["decision"]]:
            merged["decision"] = eff
        # 同效果下数值取更小（更严）
        if r.get("field") == "amount_threshold" and isinstance(r.get("value"), (int, float)):
            merged["amount_threshold"] = min(merged["amount_threshold"], r["value"])
        if r.get("field") == "rate_limit" and isinstance(r.get("value"), int):
            merged["rate_limit"] = min(merged["rate_limit"], r["value"])
        if r.get("field") == "fingerprint_threshold" and isinstance(r.get("value"), int):
            merged["fingerprint_threshold"] = min(merged["fingerprint_threshold"], r["value"])
    return merged


async def authorize(
    db: Session,
    tool: ToolRegistry,
    action: str,
    params: dict,
    tenant_id: Optional[str],
    *,
    issue_token: bool = True,
    app_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> tuple[str, str, Optional[str]]:
    """执行工具级授权判定，返回 (decision, reason, confirm_token)。

    human_confirm 时生成确认 token（存于 kv_store，有效期 settings.tool_confirm_ttl），
    后续通过确认接口携带 token 完成人工放行。
    """
    policy = await run_db(db, get_policy, db, tool, tenant_id)
    if policy is None:
        return DENY, "工具未配置授权策略", None

    # 合并模板基线与自定义规则（冲突取更严）
    merged = merge_with_custom(policy, tool, action, params)

    # fintech 极高安全画像：fail-closed——非只读动作一律拦截（物理写操作/删改不允许）
    if merged["profile"] == "fintech" and action not in READONLY_ACTIONS:
        return DENY, "fintech 画像仅允许只读查询动作，写操作已 fail-closed 拦截", None

    if action not in policy.allowed_actions.split(","):
        return DENY, f"动作不允许：{action}", None

    ok, reason = _within_param_rules(policy.param_rules, params)
    if not ok:
        return DENY, reason, None

    # v1.5：无金额参数的写/发送类工具可通过 require_confirmation 强制人工确认。
    # v1.6：外部 MCP 工具默认 action=query（只读动作名），但若工具被标注为
    # 高风险（未声明 readOnlyHint / destructiveHint=true），仍需人工确认，
    # 不能因为调用方传了默认的 query 就直接放行。
    if getattr(policy, "require_confirmation", False) and (
        action not in READONLY_ACTIONS or (tool.risk_level or "").lower() == "high"
    ):
        return await _confirm_required(
            tool, action, params, tenant_id,
            "该工具动作被策略标记为需要人工确认",
            issue_token=issue_token, app_id=app_id, agent_id=agent_id,
        )

    # 自定义规则收紧为 human_confirm：必须真正挂起审批，不能继续落到 allow。
    if merged["decision"] == HUMAN_CONFIRM:
        return await _confirm_required(
            tool, action, params, tenant_id,
            "命中自定义规则：需要人工确认",
            issue_token=issue_token, app_id=app_id, agent_id=agent_id,
        )
    if merged["decision"] == "redact":
        # 旧数据可能残留 redact 规则；未实现参数脱敏前 fail-closed，不能静默放行。
        return DENY, "自定义 redact 规则尚未接入参数脱敏执行链，已 fail-closed 拒绝", None

    # 自定义规则直接收紧为 deny 时，立即拦截（不进入金额/频率判定）
    if merged["decision"] == DENY:
        return DENY, "命中自定义收紧规则（deny）", None

    amount = params.get("amount", 0) or 0
    if isinstance(amount, bool) or not isinstance(amount, (int, float)):
        return DENY, "amount 必须为数值", None
    if merged["amount_threshold"] > 0 and amount > merged["amount_threshold"]:
        return await _confirm_required(
            tool, action, params, tenant_id,
            f"金额超过阈值（合并后 {merged['amount_threshold']}），需人工确认",
            issue_token=issue_token, app_id=app_id, agent_id=agent_id,
        )

    counter = await kv_store.incr(
        f"toolrate:{tool.name}:{tenant_id or 'global'}", ttl=60
    )
    if counter > merged["rate_limit"]:
        return DENY, "调用频率超过上限", None

    return ALLOW, "", None


def _issue_confirm_token(
    tool: ToolRegistry, action: str, params: dict, tenant_id: Optional[str]
) -> str:
    """高熵随机确认令牌：不再由 tool+params 确定性生成，避免同参数覆盖/被猜测。"""
    _ = (tool, action, params, tenant_id)
    return "cf-" + secrets.token_urlsafe(24)


async def _confirm_required(
    tool: ToolRegistry,
    action: str,
    params: dict,
    tenant_id: Optional[str],
    reason: str,
    *,
    issue_token: bool,
    app_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> tuple[str, str, Optional[str]]:
    """human_confirm 分支：按需签发 token；复核/重验时可只判定不签发。"""
    if not issue_token:
        return HUMAN_CONFIRM, reason, None
    token = _issue_confirm_token(tool, action, params, tenant_id)
    await kv_store.set(
        f"toolconfirm:{token}",
        json.dumps({
            "tool": tool.name, "action": action, "params": params,
            "tenant_id": tenant_id or "",
            "app_id": app_id or "",
            "agent_id": agent_id or "",
        }),
        settings.tool_confirm_ttl,
    )
    return HUMAN_CONFIRM, reason, token


def _parse_confirm_payload(
    raw: Any,
    tenant_id: Optional[str],
    *,
    app_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> tuple[str, str, dict]:
    """校验并解析确认令牌载荷；跨租户/损坏数据一律 invalid_confirm_token。"""
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token") from None
    if not isinstance(data, dict):
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token")
    if tenant_id is not None and str(data.get("tenant_id") or "") != str(tenant_id):
        raise GatewayError("确认令牌不属于当前租户或已失效", 400, "invalid_confirm_token")
    bound_app = str(data.get("app_id") or "")
    bound_agent = str(data.get("agent_id") or "")
    if app_id is not None and bound_app and bound_app != str(app_id):
        raise GatewayError("确认令牌不属于当前应用或已失效", 400, "invalid_confirm_token")
    if agent_id is not None and bound_agent and bound_agent != str(agent_id):
        raise GatewayError("确认令牌不属于当前智能体或已失效", 400, "invalid_confirm_token")
    tool_name = str(data.get("tool") or "")
    action = str(data.get("action") or "")
    params = data.get("params")
    if not tool_name or not isinstance(params, dict):
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token")
    return tool_name, action, params


async def peek_confirm_token(
    db: Session,
    token: str,
    tenant_id: Optional[str] = None,
    *,
    app_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> tuple[ToolRegistry, str, dict]:
    """只读校验确认令牌（不消费），供主链路在消费前重跑策略与双人复核。"""
    raw = await kv_store.get(f"toolconfirm:{token}")
    if raw is None:
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token")
    tool_name, action, params = _parse_confirm_payload(
        raw, tenant_id, app_id=app_id, agent_id=agent_id
    )
    tool = await run_db(
        db,
        lambda: db.query(ToolRegistry)
        .filter(ToolRegistry.name == tool_name, ToolRegistry.enabled.is_(True))
        .first(),
    )
    if tool is None:
        raise GatewayError("工具不存在或已停用", 404, "tool_not_found")
    return tool, action, params


async def confirm_and_execute(
    db: Session,
    token: str,
    tenant_id: Optional[str] = None,
    *,
    app_id: Optional[str] = None,
    agent_id: Optional[str] = None,
) -> tuple[ToolRegistry, str, dict, Optional[str]]:
    """人工确认：校验 token 与租户归属后一次性消费，返回待执行的工具调用。"""
    # 先只读校验租户归属（跨租户请求不消费他人令牌），再原子 GET+DEL。
    raw = await kv_store.get(f"toolconfirm:{token}")
    if raw is None:
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token")
    tool_name, action, params = _parse_confirm_payload(
        raw, tenant_id, app_id=app_id, agent_id=agent_id
    )
    consumed = await kv_store.pop(f"toolconfirm:{token}")
    if consumed is None:
        raise GatewayError("确认令牌无效或已过期", 400, "invalid_confirm_token")
    # 读取与 pop 之间若发生异常替换，以真正被消费的载荷再校验一次。
    tool_name, action, params = _parse_confirm_payload(
        consumed, tenant_id, app_id=app_id, agent_id=agent_id
    )
    tool = await run_db(
        db,
        lambda: db.query(ToolRegistry)
        .filter(ToolRegistry.name == tool_name, ToolRegistry.enabled.is_(True))
        .first(),
    )
    if tool is None:
        raise GatewayError("工具不存在或已停用", 404, "tool_not_found")
    return tool, action, params, token
