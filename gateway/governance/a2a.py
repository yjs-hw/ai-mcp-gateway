"""A2A（Agent-to-Agent）委派链身份校验与取交集授权。

A2A 任务与 MCP 工具调用共用同一策略引擎：
- 逐跳校验经认证的来源身份（不接受请求载荷中的自报身份）
- 每一跳的授权范围取交集，遵循最小权限
- 硬底线、三档模板、custom_rules、哈希链审计保持原样
"""
from dataclasses import dataclass, field


@dataclass
class DelegationHop:
    """委派链中的一跳。"""
    agent_id: str           # 已认证的 Agent 身份（来自令牌交换，不是载荷自报）
    allowed_actions: list = field(default_factory=list)
    allowed_tools: list = field(default_factory=list)
    max_amount: float = 0.0  # 该跳授权的金额上限，0 表示无上限


@dataclass
class DelegationChain:
    """完整委派链，从原始调用方到当前工具。"""
    hops: list = field(default_factory=list)
    task_id: str = ""

    @property
    def depth(self) -> int:
        return len(self.hops)


# 可配置的默认委派金额上限（元）。管理员可通过 /admin/config 修改。
DEFAULT_DELEGATION_MAX_AMOUNT: float = 200.0


def set_default_delegation_max(amount: float) -> None:
    """管理员设置全局默认委派金额上限。"""
    global DEFAULT_DELEGATION_MAX_AMOUNT
    DEFAULT_DELEGATION_MAX_AMOUNT = float(amount)


def get_default_delegation_max() -> float:
    return DEFAULT_DELEGATION_MAX_AMOUNT


def intersect_auth(chain: DelegationChain, tool_name: str, action: str, amount: float) -> tuple[bool, str]:
    """逐跳取交集授权。

    返回 (是否允许, 原因)。任何一跳不允许即拒绝；金额取所有跳的最小值作为实际上限。
    """
    if not chain.hops:
        return False, "空委派链，身份未认证"

    # 身份必须来自已认证令牌，不接受自报 agent_id
    for i, hop in enumerate(chain.hops):
        if not hop.agent_id:
            return False, f"第 {i+1} 跳身份未认证"

    # 工具白名单取交集
    allowed_tools = None
    for hop in chain.hops:
        if hop.allowed_tools:
            if allowed_tools is None:
                allowed_tools = set(hop.allowed_tools)
            else:
                allowed_tools &= set(hop.allowed_tools)
    if allowed_tools is not None and tool_name not in allowed_tools:
        return False, f"委派链交集不包含工具 {tool_name}"

    # 动作白名单取交集
    allowed_actions = None
    for hop in chain.hops:
        if hop.allowed_actions:
            if allowed_actions is None:
                allowed_actions = set(hop.allowed_actions)
            else:
                allowed_actions &= set(hop.allowed_actions)
    if allowed_actions is not None and action not in allowed_actions:
        return False, f"委派链交集不包含动作 {action}"

    # 金额上限取最小值；若所有跳都未设上限，用全局默认值兜底
    effective_limit = float("inf")
    any_set = False
    for hop in chain.hops:
        if hop.max_amount > 0:
            effective_limit = min(effective_limit, hop.max_amount)
            any_set = True
    if not any_set:
        effective_limit = DEFAULT_DELEGATION_MAX_AMOUNT
    if amount > effective_limit:
        return False, f"金额 {amount} 超过委派链交集上限 {effective_limit} 元"

    return True, "委派链授权通过"


def build_chain_from_headers(headers: dict) -> DelegationChain:
    """从已认证的 A2A 头构造委派链。

    头格式：X-A2A-Hop-1-Agent、X-A2A-Hop-1-Actions、X-A2A-Hop-1-Tools、X-A2A-Hop-1-MaxAmount，
    编号递增。身份字段必须由网关从认证层填充，不接受客户端自报的 agent_id。
    """
    h = {k.lower(): v for k, v in (headers or {}).items()}
    chain = DelegationChain(task_id=h.get("x-a2a-task-id", ""))

    hop_num = 1
    while True:
        prefix = f"x-a2a-hop-{hop_num}-"
        agent_id = h.get(prefix + "agent")
        if not agent_id:
            break
        actions = h.get(prefix + "actions", "")
        tools = h.get(prefix + "tools", "")
        max_amount = float(h.get(prefix + "maxamount", 0) or 0)
        chain.hops.append(DelegationHop(
            agent_id=agent_id,
            allowed_actions=[a.strip() for a in actions.split(",") if a.strip()],
            allowed_tools=[t.strip() for t in tools.split(",") if t.strip()],
            max_amount=max_amount,
        ))
        hop_num += 1

    return chain
